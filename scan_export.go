package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/spsp4755/jasca/internal/trivy"
)

type exportData struct {
	ID                             int64
	Target, Ref, Digest, Scope, DB string
	Finished                       time.Time
	Warnings                       []string
	Rows                           [][]string
}
type impactReport struct {
	Rule     string              `json:"id"`
	Ref      string              `json:"bom-ref"`
	Affects  []map[string]string `json:"affects"`
	Analysis map[string]string   `json:"analysis"`
}

func (s *server) scanExport(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ctx := r.Context()
	id := pathID(r)
	kind := r.URL.Query().Get("format")
	var d exportData
	d.ID = id
	var summary map[string]any
	err := s.db.QueryRow(ctx, `select t.name,s.ref,s.finished_at,s.summary,coalesce(s.file_review->>'sha256',''),
 coalesce(s.summary->>'coverage',''),coalesce(s.summary->>'db_updated_at','')
 from scans s join targets t on s.target_id=t.id where s.id=$1 and s.status='done' and s.source<>'recheck' and not(s.summary ? 'details_expired')`, id).Scan(&d.Target, &d.Ref, &d.Finished, &summary, &d.Digest, &d.Scope, &d.DB)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, 404, "not_found", "완료된 원본 검사를 선택하세요.")
		return
	}
	if err != nil {
		writeInternal(w, "export scan", err)
		return
	}
	if warnings, ok := summary["warnings"].([]any); ok {
		for _, v := range warnings {
			d.Warnings = append(d.Warnings, fmt.Sprint(v))
		}
	}
	w.Header().Set("Cache-Control", "private, no-store")
	download := func(ext, mime string) {
		w.Header().Set("Content-Type", mime)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="jasca-%d.%s"`, id, ext))
	}
	root := map[string]string{"type": "application", "name": d.Target, "version": d.Ref, "bom-ref": fmt.Sprintf("jasca-scan-%d", id)}
	if kind == "sbom" {
		origins := map[trivy.Package]string{}
		rows, err := s.db.Query(ctx, `select purl,name,version,ecosystem,src_name,src_version,path,min(evidence_source)
    from packages where scan_id=$1 group by 1,2,3,4,5,6,7 order by 4,2,3,7,1,5,6 limit 100001`, id)
		if err != nil {
			writeInternal(w, "export inventory", err)
			return
		}
		pkgs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (trivy.Package, error) {
			var p trivy.Package
			var src string
			err := row.Scan(&p.PURL, &p.Name, &p.Version, &p.Ecosystem, &p.SrcName, &p.SrcVersion, &p.Path, &src)
			origins[p] = src
			return p, err
		})
		if err != nil {
			writeInternal(w, "export inventory", err)
			return
		}
		if len(pkgs) == 0 {
			writeErr(w, 404, "no_inventory", "보관된 구성 요소가 없습니다.")
			return
		}
		if len(pkgs) > 100000 {
			writeErr(w, 413, "large", "구성 요소가 10만 개를 초과해 내보낼 수 없습니다.")
			return
		}
		data, err := trivy.ExportBOM(osForRecheck(summary, pkgs), pkgs, root, d.Scope, origins)
		if err != nil {
			writeInternal(w, "export bom", err)
			return
		}
		download("cdx.json", "application/json")
		w.Write(data)
		return
	}
	if kind != "print" && kind != "xlsx" && kind != "vex" {
		badRequest(w, "sbom, vex, xlsx, print 중 하나를 선택하세요.")
		return
	}
	rows, err := s.db.Query(ctx, `select f.id, f.kind, f.rule_id,coalesce(sf.observed_severity,f.severity),f.pkg_name,
 coalesce(sf.observed_version,''),coalesce(sf.observed_fix,''),coalesce(nullif(f.pkg_path,''),f.location),
 coalesce(a.state,'in_triage'), coalesce(a.reason,'')
 from scan_findings sf join findings f on sf.finding_id=f.id
 left join lateral(select state,reason from scan_assessments where scan_id=sf.scan_id and finding_id=sf.finding_id order by id desc limit 1)a on true
 where sf.scan_id=$1 order by case coalesce(sf.observed_severity,f.severity) when 'CRITICAL' then 1 when 'HIGH' then 2 when 'MEDIUM' then 3 when 'LOW' then 4 else 5 end,f.rule_id,f.id limit 50001`, id)
	if err != nil {
		writeInternal(w, "export findings", err)
		return
	}
	defer rows.Close()
	d.Rows = [][]string{{"심각도", "규칙", "패키지", "검사 버전", "수정 버전", "경로", "영향 상태", "판단 근거"}}
	impacts := []impactReport{}
	components := []map[string]string{}
	for rows.Next() {
		if len(d.Rows) > 50000 {
			writeErr(w, 413, "large", "결과가 5만 건을 초과해 내보낼 수 없습니다.")
			return
		}
		var fid int64
		var typ, rule, sev, name, version, fix, loc, state, reason string
		if err = rows.Scan(&fid, &typ, &rule, &sev, &name, &version, &fix, &loc, &state, &reason); err != nil {
			writeInternal(w, "export row", err)
			return
		}
		if typ != "vuln" {
			state = ""
		} else if kind == "vex" {
			ref := fmt.Sprintf("finding-%d", fid)
			detail := strings.TrimSpace(strings.Join([]string{name, version, loc, reason}, " "))
			target := root["bom-ref"]
			if name != "" {
				target = ref + "-component"
				components = append(components, map[string]string{"type": "library", "bom-ref": target, "name": name, "version": version})
			}
			impacts = append(impacts, impactReport{rule, ref, []map[string]string{{"ref": target}}, map[string]string{"state": state, "detail": detail}})
		}
		d.Rows = append(d.Rows, []string{sev, rule, name, version, fix, loc, state, reason})
	}
	if rows.Err() != nil {
		writeInternal(w, "export rows", rows.Err())
		return
	}
	switch kind {
	case "vex":
		download("vex.cdx.json", "application/json")
		writeJSON(w, 200, map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": map[string]any{"component": root}, "components": components, "vulnerabilities": impacts})
	case "print":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := printReport.Execute(w, d); err != nil {
			return
		}
	case "xlsx":
		data, err := workbook(d)
		if err != nil {
			writeInternal(w, "xlsx", err)
			return
		}
		download("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		w.Write(data)
	}
}

var printReport = template.Must(template.New("report").Parse(`<!doctype html><html lang="ko"><meta charset="utf-8"><title>JASCA 검사 #{{.ID}}</title>
<style>body{font:14px/1.5 system-ui;color:#172238;margin:4%;overflow-wrap:anywhere}h1{border-bottom:3px solid #24665e;padding-bottom:10px}table{border-collapse:collapse;width:100%;font-size:12px;table-layout:fixed}th,td{border-bottom:1px solid #ccd3df;text-align:left;padding:6px}tr{break-inside:avoid}small{color:#516079}@page{size:A4 landscape;margin:14mm}@media print{aside{display:none}body{margin:0}}</style>
<aside>브라우저 인쇄 메뉴에서 PDF로 저장하세요. (Ctrl+P / ⌘P)</aside>
<h1>JASCA 보안 검사 #{{.ID}} · {{.Target}} {{.Ref}}</h1>
<p>완료 {{.Finished.UTC.Format "2006-01-02 15:04 UTC"}} · 검사 범위 {{or .Scope "정보 없음"}} · 기준 DB {{or .DB "정보 없음"}} </p>
<small>SHA-256 {{or .Digest "정보 없음"}} · 과거 검사에서 저장하지 않은 버전은 빈칸입니다. 영향 판단은 내보낸 시점 기준입니다.</small>
{{range .Warnings}}<p>{{.}}</p>{{end}}
<table><thead><tr>{{range index .Rows 0}}<th>{{.}}</th>{{end}}</tr></thead><tbody>{{range slice .Rows 1}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{else}}<tr><td colspan="8">저장된 탐지 결과가 없습니다. 검사 범위를 함께 확인하세요.</td></tr>{{end}}</tbody></table></html>`))

// Inline strings keep even formula-shaped, untrusted package names as inert text.
func workbook(d exportData) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	const ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
	const rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	for _, p := range [][2]string{
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`},
		{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="` + rel + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", `<workbook xmlns="` + ns + `" xmlns:r="` + rel + `"><sheets><sheet name="보안 검사" sheetId="1" r:id="rId1"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="` + rel + `/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`},
	} {
		w, err := z.Create(p[0])
		if err != nil {
			return nil, err
		}
		if _, err = w.Write([]byte(p[1])); err != nil {
			return nil, err
		}
	}
	w, err := z.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		return nil, err
	}
	pre := [][]string{{fmt.Sprintf("JASCA #%d", d.ID), d.Target, d.Ref, d.Scope, d.DB, d.Digest}}
	for _, warning := range d.Warnings {
		pre = append(pre, []string{"검사 주의", warning})
	}
	fmt.Fprintf(w, `<worksheet xmlns="%s"><sheetViews><sheetView workbookViewId="0"><pane ySplit="%d" topLeftCell="A%d" state="frozen"/></sheetView></sheetViews><cols><col min="1" max="5" width="22" customWidth="1"/><col min="6" max="8" width="42" customWidth="1"/></cols><sheetData>`, ns, len(pre)+1, len(pre)+2)
	for _, row := range append(pre, d.Rows...) {
		fmt.Fprint(w, "<row>")
		for _, cell := range row {
			fmt.Fprint(w, `<c t="inlineStr"><is><t xml:space="preserve">`)
			if err := xml.EscapeText(w, []byte(cell)); err != nil {
				return nil, err
			}
			fmt.Fprint(w, "</t></is></c>")
		}
		fmt.Fprint(w, "</row>")
	}
	fmt.Fprintf(w, `</sheetData><autoFilter ref="A%d:H%d"/></worksheet>`, len(pre)+1, len(pre)+len(d.Rows))
	if err = z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
