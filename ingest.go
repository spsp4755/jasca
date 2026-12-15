package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"maps"
	"runtime/debug"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/spsp4755/jasca/internal/formats"
	"github.com/spsp4755/jasca/internal/trivy"
)

type ingestInput struct {
	Review                              *scanReview
	ProjectID                           int64
	TargetKind, TargetName, Ref, Source string
	Report                              *formats.Report
	Raw                                 []byte // the decoded upload; nil = nothing to keep and no duplicate check
	UserID, TokenID                     *int64
	ScanID                              *int64   // pre-created queued scan for server scan jobs: finished instead of inserted
	Warnings                            []string // what the scan could not examine, in Korean (summary.warnings)
	TrivyVulns                          *int
	FileHints                           []fileHint
	Notes                               []string // how the scan came by its result, in Korean (summary.notes)
	NotJudged                           string   // set: the policy fails with this reason whatever the counts are
}

type ingestResult struct {
	ProjectID, ScanID, TargetID int64
	Summary                     map[string]int // open findings of the target: critical high medium low unknown open
	New, Fixed, Reopened        []int64        // finding ids
	Policy                      policyResult
	Duplicate                   bool
}

// errScanCanceled: the pre-created scan (ingestInput.ScanID) was canceled while it ran; nothing was written.
var errScanCanceled = errors.New("scan was canceled")

// afterIngest runs after a new scan is committed and its policy stored (never for a duplicate). Hooks log their
// own errors; they cannot fail the upload. Append from an init().
var afterIngest []func(ctx context.Context, s *server, r *ingestResult)

// ingest stores one parsed report in one transaction: target, scan, packages, catalog, findings, auto-resolve,
// advisory matches and active exceptions.
// Then it evaluates the policy, trims old raw reports and runs the afterIngest hooks.
func (s *server) ingest(ctx context.Context, in ingestInput) (*ingestResult, error) {
	rep := in.Report
	res := &ingestResult{ProjectID: in.ProjectID}
	notEvaluated := in.NotJudged
	if rep.Format == "cyclonedx" { // an SBOM has packages only: evaluate it now, before the transaction
		notEvaluated = s.evalSBOM(ctx, rep)
	}
	var sum, gz []byte
	if in.Raw != nil {
		h := sha256.Sum256(in.Raw)
		sum = h[:]
		// A scanner can include source snippets around a secret. Keep the
		// digest for duplicate detection but never retain that raw document.
		if !slices.ContainsFunc(rep.Findings, func(f formats.Finding) bool { return f.Kind == "secret" }) && (in.Review == nil || in.Review.Counts["secret"] == 0) {
			gz = gzipBytes(in.Raw)
		}
	}
	err := s.tx(ctx, func(tx pgx.Tx) error {
		// the upsert locks the target row until commit, so ingests of one target run one after another. A target the
		// removed Harbor integration left excluded from re-evaluation is included again once a report brings a package list.
		if err := tx.QueryRow(ctx, `insert into targets(project_id, kind, name) values($1, $2, $3)
			on conflict (project_id, kind, name) do update set recheck_excluded = targets.recheck_excluded and not $4 returning id`,
			in.ProjectID, in.TargetKind, in.TargetName, len(rep.Packages) > 0).Scan(&res.TargetID); err != nil {
			return err
		}
		if sum != nil && in.ScanID == nil {
			err := tx.QueryRow(ctx, `select id, summary - '{os,packages,warnings,notes,file_hints,coverage,details_expired,raw_withheld,trivy_vulns,db_updated_at}'::text[] from scans where target_id = $1 and report_sha256 = $2
				and status = 'done' and created_at > now() - interval '10 minutes' order by id desc limit 1`,
				res.TargetID, sum).Scan(&res.ScanID, &res.Summary)
			if err == nil {
				res.Duplicate = true
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		var err error
		if in.ScanID != nil {
			// finished_at must be set here, in this tx: the new_only policy rule compares it with first_seen_at
			err = tx.QueryRow(ctx, `update scans set target_id = $3, format = $4, ref = $5, report_sha256 = $6, raw = $7,
				status = 'done', error = '', finished_at = now()
				where id = $1 and project_id = $2 and status in ('queued', 'running') returning id`,
				*in.ScanID, in.ProjectID, res.TargetID, rep.Format, in.Ref, sum, gz).Scan(&res.ScanID)
			if errors.Is(err, pgx.ErrNoRows) {
				var status string
				if err := tx.QueryRow(ctx, `select status from scans where id = $1 and project_id = $2`, *in.ScanID, in.ProjectID).Scan(&status); err != nil {
					return fmt.Errorf("pre-created scan %d: %w", *in.ScanID, err)
				}
				if status == "canceled" {
					return errScanCanceled
				}
				return fmt.Errorf("pre-created scan %d is %s, not queued or running", *in.ScanID, status)
			}
		} else {
			err = tx.QueryRow(ctx, `insert into scans(project_id, target_id, source, format, ref, report_sha256, raw, status,
					created_by_user, created_by_token, finished_at)
				values($1, $2, $3, $4, $5, $6, $7, 'done', $8, $9, now()) returning id`,
				in.ProjectID, res.TargetID, in.Source, rep.Format, in.Ref, sum, gz, in.UserID, in.TokenID).Scan(&res.ScanID)
		}
		if err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"packages"}, []string{"scan_id", "purl", "name", "version", "ecosystem", "path", "src_name", "src_version", "evidence_source"},
			pgx.CopyFromSlice(len(rep.Packages), func(i int) ([]any, error) {
				p := rep.Packages[i]
				source := "scanner"
				if rep.Format == "cyclonedx" {
					source = "sbom"
				} else if in.Review != nil {
					if origin := in.Review.sources[packageKey(p.Ecosystem, p.Name, p.Version)]; origin != "" {
						source = origin
					}
					if in.Review.bomPaths[p.Path] {
						source = "sbom"
					}
				}
				return []any{res.ScanID, p.PURL, p.Name, p.Version, p.Ecosystem, p.Path, p.SrcName, p.SrcVersion, source}, nil
			})); err != nil {
			return err
		}
		if res.New, err = s.upsertFindings(ctx, tx, in.ProjectID, res.TargetID, res.ScanID, rep.Findings, "scan"); err != nil {
			return err
		}
		// back in this scan after being fixed: open again (accepted / false_positive keep their status)
		rows, _ := tx.Query(ctx, `update findings set status = 'open', fixed_at = null, reopened_at = now(), open_since = now(),
				reopened_count = reopened_count + 1
			where status = 'fixed' and id in (select finding_id from scan_findings where scan_id = $1) returning id`, res.ScanID)
		if res.Reopened, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		// a complete scan of kind:tool fixes this target's open findings of that kind and tool that it no longer has
		rows, _ = tx.Query(ctx, `update findings f set status = 'fixed', fixed_at = now()
			where f.target_id = $1 and f.status = 'open' and f.kind || ':' || f.tool = any($2)
			and not exists (select 1 from scan_findings sf where sf.scan_id = $3 and sf.finding_id = f.id) returning f.id`,
			res.TargetID, slices.Collect(maps.Keys(rep.Complete)), res.ScanID)
		if res.Fixed, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		// advisories and exceptions before the counts, so the summary and the policy see their result
		advs, err := loadAdvisories(ctx, tx, true)
		if err != nil {
			return err
		}
		if len(advs) > 0 {
			if _, err := s.syncAdvisories(ctx, tx, advs, "", res.TargetID); err != nil {
				return err
			}
		}
		if err := reapplyExceptions(ctx, tx, "f.target_id = $1", res.TargetID); err != nil {
			return err
		}
		// every status and severity of the target is final: its deadlines, in one statement
		if _, err := applyDue(ctx, tx, "f.target_id = $1", res.TargetID); err != nil {
			return err
		}
		// what this scan re-opened and resolved, advisory findings included: now() is the transaction start, so
		// only this ingest's changes carry it (the scan page and its lists read these, see scanDiff)
		if _, err := tx.Exec(ctx, `insert into scan_changes(scan_id, finding_id, change)
			select $2, id, case when status = 'fixed' then 'fixed' else 'reopened' end from findings
			where target_id = $1 and now() in (fixed_at, reopened_at) on conflict do nothing`, res.TargetID, res.ScanID); err != nil {
			return err
		}
		var c sevCounts
		if err := tx.QueryRow(ctx, openCountsSQL("f.target_id = $1"), res.TargetID).
			Scan(&c.Critical, &c.High, &c.Medium, &c.Low, &c.Unknown, &c.Open); err != nil {
			return err
		}
		res.Summary = map[string]int{"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low, "unknown": c.Unknown, "open": c.Open}
		stored := map[string]any{}
		for k, v := range res.Summary {
			stored[k] = v
		}
		if in.Raw != nil && gz == nil {
			stored["raw_withheld"] = true
		}
		stored["packages"] = len(rep.Packages) // how much was examined: a clean result of 0 packages is no result
		if len(in.Warnings) > 0 {
			stored["warnings"] = in.Warnings
		}
		if in.TrivyVulns != nil {
			stored["trivy_vulns"] = *in.TrivyVulns
		}
		if len(in.FileHints) > 0 {
			stored["file_hints"] = in.FileHints
		}
		if len(in.Notes) > 0 {
			stored["notes"] = in.Notes
		}
		if rep.OS != nil { // the recheck task rebuilds the OS component from this
			stored["os"] = map[string]string{"family": rep.OS.Family, "name": rep.OS.Name}
		}
		// which vulnerability DB this server checked the result against; a report scanned elsewhere (CI) has none,
		// and its inventory is unchecked here until the next re-evaluation
		var dbAt *time.Time
		if in.Source == "server" || (rep.Format == "cyclonedx" && notEvaluated == "") {
			if dbAt = s.vulnDBDate(); dbAt != nil {
				stored["db_updated_at"] = dbAt
			}
		}
		if in.Review != nil {
			stored["coverage"] = in.Review.State
		}
		if _, err := tx.Exec(ctx, `update scans set summary = $2, file_review=$3 where id = $1`, res.ScanID, stored, in.Review); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update targets set last_scan_at = now(),
			db_checked_at = case when $2::timestamptz is not null then $2 when $3 then null else db_checked_at end where id = $1`,
			res.TargetID, dbAt, len(rep.Packages) > 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	// the scan is committed: a client that hangs up now must not leave it without a policy or skip the hooks
	ctx = context.WithoutCancel(ctx)
	res.Policy = s.evaluatePolicy(ctx, in.ProjectID, res.ScanID)
	if notEvaluated != "" { // fail closed: an unevaluated SBOM never passes a CI gate
		res.Policy = policyResult{Reasons: []string{notEvaluated}}
	}
	if res.Duplicate {
		return res, nil
	}
	if _, err := s.db.Exec(ctx, `update scans set policy = $2 where id = $1`, res.ScanID, res.Policy); err != nil {
		log.Printf("ingest: store policy of scan %d: %v", res.ScanID, err)
	}
	if err := s.trimRaw(ctx, res.TargetID); err != nil {
		log.Printf("ingest: trim raw reports of target %d: %v", res.TargetID, err)
	}
	for _, h := range afterIngest {
		runHook(ctx, s, res, h)
	}
	return res, nil
}

// evalSBOM adds the vulnerability findings of a CycloneDX report's packages, found with the installed Trivy DB the
// same way as a recheck. It returns a Korean reason when it could not evaluate (then the policy fails).
func (s *server) evalSBOM(ctx context.Context, rep *formats.Report) string {
	if _, err := trivy.Status(s.trivyCacheDir()); err != nil {
		return "Trivy DB가 없어 평가하지 못했습니다. 관리자가 Trivy DB를 올린 뒤 SBOM을 다시 올리세요."
	}
	summary := map[string]any{}
	if rep.OS != nil {
		summary["os"] = map[string]any{"family": rep.OS.Family, "name": rep.OS.Name}
	}
	found, err := s.sbomFindings(ctx, "sbom-*.json", summary, rep.Packages)
	if err != nil {
		log.Printf("ingest: evaluate SBOM: %v", err)
		return "Trivy로 SBOM을 평가하지 못했습니다. 잠시 후 다시 올리거나 관리자에게 문의하세요."
	}
	rep.Findings = append(rep.Findings, found...)
	rep.Complete["vuln:trivy"] = true // the SBOM is the whole inventory, like a Trivy scan of it
	return ""
}

// runHook runs one afterIngest hook; a panic is logged so the upload, already committed, still succeeds.
func runHook(ctx context.Context, s *server, res *ingestResult, h func(context.Context, *server, *ingestResult)) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("afterIngest hook panicked for scan %d: %v\n%s", res.ScanID, v, debug.Stack())
		}
	}()
	h(ctx, s, res)
}

// trimRaw applies the retention setting to one target's scans (every target when targetID is 0). A scan that is
// neither among its target's newest raw_per_target nor younger than raw_days loses its raw report and, unless it
// is the target's current inventory (latestInventorySQL), its packages, finding links and changes. The scan rows stay.
func (s *server) trimRaw(ctx context.Context, targetID int64) error {
	ret := retention{20, 90}
	if _, err := s.getSetting(ctx, "retention", &ret); err != nil {
		return err
	}
	one := "$3 = 0" // a fixed condition per call shape, so the per-upload trim can use the target index
	if targetID > 0 {
		one = "target_id = $3"
	}
	_, err := s.db.Exec(ctx, `with old as (select sc.id, sc.id = `+latestInventorySQL+` as inventory
			from scans sc join targets t on t.id = sc.target_id
			where `+one+` and sc.created_at < now() - make_interval(days => $2)
			and sc.id not in (select id from (select id, row_number() over (partition by target_id order by created_at desc, id desc) rn
				from scans where `+one+`) x where rn <= $1)),
		raw as (update scans s set raw=null, file_review=null,
           summary=case when old.inventory then s.summary else s.summary || '{"details_expired":true}'::jsonb end
           from old where s.id=old.id and (s.raw is not null or s.file_review is not null
             or (old.inventory is not true and not(s.summary ? 'details_expired')))),
		pk as (delete from packages where scan_id in (select id from old where inventory is not true)),
		ch as (delete from scan_changes where scan_id in (select id from old where inventory is not true))
		delete from scan_findings where scan_id in (select id from old where inventory is not true)`,
		ret.RawPerTarget, ret.RawDays, targetID)
	return err
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b) // a bytes.Buffer never fails
	zw.Close()
	return buf.Bytes()
}
