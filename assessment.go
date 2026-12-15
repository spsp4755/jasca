package main

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func init() { routeRegistrars = append(routeRegistrars, (*server).assessmentRoutes) }
func (s *server) assessmentRoutes() {
	viewer := permObj("scan", "viewer")
	s.handle("GET /api/v1/scans/{id}/export", viewer, s.scanExport)
	s.handle("GET /api/v1/scans/{id}/compare", viewer, s.compareScans)
	s.handle("GET /api/v1/scans/{id}/impact", viewer, s.impactHistory)
	s.handle("POST /api/v1/scans/{id}/impact", viewer, s.recordImpact)
}

type impactEntry struct {
	State   string    `json:"state"`
	Reason  string    `json:"reason"`
	Author  string    `json:"author"`
	Created time.Time `json:"created_at"`
}

func (s *server) impactHistory(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	finding, err := strconv.ParseInt(r.URL.Query().Get("finding"), 10, 64)
	if err != nil || finding < 1 {
		badRequest(w, "결과 번호를 확인하세요.")
		return
	}
	rows, _ := s.db.Query(r.Context(), `select a.state,a.reason,coalesce(nullif(u.name,''),u.username,'삭제된 계정'),a.created_at
 from scan_assessments a left join users u on u.id=a.author_id where a.scan_id=$1 and a.finding_id=$2 order by a.id desc limit 50`, pathID(r), finding)
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[impactEntry])
	if err != nil {
		writeInternal(w, "impact history", err)
		return
	}
	writeJSON(w, 200, entries)
}

func (s *server) recordImpact(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	if c.Role != "owner" && !isSecurity(c.User) {
		writeErr(w, 403, "forbidden", "프로젝트 소유자 또는 보안 담당자만 기록할 수 있습니다.")
		return
	}
	var in struct {
		Finding int64  `json:"finding"`
		State   string `json:"state"`
		Reason  string `json:"reason"`
	}
	if readJSON(r, 16384, &in) != nil || !slices.Contains([]string{"in_triage", "exploitable", "not_affected", "false_positive", "resolved"}, in.State) || strings.TrimSpace(in.Reason) == "" || len([]rune(in.Reason)) > 2000 || strings.ContainsRune(in.Reason, 0) {
		badRequest(w, "영향 상태와 판단 근거를 2,000자 이내로 입력하세요.")
		return
	}
	cmd, err := s.db.Exec(r.Context(), `insert into scan_assessments(scan_id,finding_id,state,reason,author_id)
 select sf.scan_id,sf.finding_id,$3,$4,$5 from scan_findings sf join findings f on f.id=sf.finding_id
 where sf.scan_id=$1 and sf.finding_id=$2 and f.kind='vuln'`, pathID(r), in.Finding, in.State, strings.TrimSpace(in.Reason), c.User.ID)
	if err != nil {
		writeInternal(w, "impact", err)
		return
	}
	if cmd.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "해당 검사에 취약점이 없습니다.")
		return
	}
	s.audit(r.Context(), c, "scan.impact", &c.Project.ID, fmt.Sprint(pathID(r)), map[string]any{"finding": in.Finding, "state": in.State})
	writeJSON(w, 201, map[string]bool{"saved": true})
}

type comparisonRow struct {
	Change  string `json:"change"`
	Rule    string `json:"rule"`
	Package string `json:"package"`
	Path    string `json:"path"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Fix     string `json:"fix"`
}

func (s *server) compareScans(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ctx := r.Context()
	base, err := strconv.ParseInt(r.URL.Query().Get("base"), 10, 64)
	if err != nil || base < 1 || base == pathID(r) {
		badRequest(w, "비교할 다른 검사를 선택하세요.")
		return
	}
	var incomplete bool
	err = s.db.QueryRow(ctx, `select exists(select 1 from scans s where s.id in(a.id,b.id) and
 (s.summary ? 'warnings' or coalesce(s.summary->>'coverage','') in ('partial','unknown','disabled')))
 from scans a join scans b on b.target_id=a.target_id and b.format=a.format and b.project_id=a.project_id
 where a.id=$1 and b.id=$2 and a.status='done' and b.status='done' and a.source<>'recheck' and b.source<>'recheck' and not (a.summary ? 'details_expired' or b.summary ? 'details_expired')`, pathID(r), base).Scan(&incomplete)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, 404, "not_found", "같은 대상과 형식의 완료된 스캔을 선택하세요.")
		return
	}
	if err != nil {
		writeInternal(w, "compare", err)
		return
	}
	rows, err := s.db.Query(ctx, `with a as(select * from scan_findings where scan_id=$1), b as(select * from scan_findings where scan_id=$2)
 select case when b.finding_id is null then 'added' when a.finding_id is null then 'absent' else 'retained' end,
 f.rule_id,f.pkg_name,coalesce(nullif(f.pkg_path,''),f.location),coalesce(b.observed_version,''),coalesce(a.observed_version,''),coalesce(a.observed_fix,'')
 from a full join b using(finding_id) join findings f on f.id=coalesce(a.finding_id,b.finding_id)
 order by 1,2,3,4,f.id`, pathID(r), base)
	if err != nil {
		writeInternal(w, "compare", err)
		return
	}
	defer rows.Close()
	counts := map[string]int{}
	items := []comparisonRow{}
	for rows.Next() {
		var x comparisonRow
		if err = rows.Scan(&x.Change, &x.Rule, &x.Package, &x.Path, &x.Before, &x.After, &x.Fix); err != nil {
			writeInternal(w, "compare", err)
			return
		}
		counts[x.Change]++
		if counts[x.Change] <= 200 {
			items = append(items, x)
		}
	}
	if rows.Err() != nil {
		writeInternal(w, "compare", rows.Err())
		return
	}
	writeJSON(w, 200, map[string]any{"counts": counts, "items": items, "partial": incomplete})
}
