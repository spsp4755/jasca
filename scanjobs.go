package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/spsp4755/jasca/internal/formats"
	"github.com/spsp4755/jasca/internal/trivy"
)

func init() { routeRegistrars = append(routeRegistrars, (*server).scanJobRoutes) }

func (s *server) scanJobRoutes() {
	s.registerJob("server_scan", s.runServerScan)
	s.handle("POST /api/v1/projects/{key}/scan-jobs", permScanJob, s.handleScanJobCreate)
	s.handle("POST /api/v1/scans/{id}/cancel", permObj("scan", "member"), s.handleScanCancel)
}

type scanJobPayload struct {
	Digest string `json:"digest,omitempty"`
	Kind   string `json:"kind"`           // fs | image
	File   string `json:"file,omitempty"` // the upload's own name: a file that is no archive is scanned under it
	Target string `json:"target"`
	Ref    string `json:"ref,omitempty"` // the version the uploader named; an image's own tag is used without it
}

func (s *server) workDir(scanID int64) string {
	return filepath.Join(s.cfg.DataDir, "work", fmt.Sprint(scanID))
}

// sweepWork removes what a crash, a cancel or a deleted project left in DATA_DIR/work (and half-installed Trivy
// DBs): everything except the uploads of scans whose job is still queued or running. Call it before the HTTP
// server and the workers start, so no upload or job is writing there.
func (s *server) sweepWork(ctx context.Context) {
	rows, _ := s.db.Query(ctx, `select scan_id::text from jobs where scan_id is not null and state in ('queued', 'running')`)
	live, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		log.Printf("sweep work: %v", err)
		return
	}
	root := filepath.Join(s.cfg.DataDir, "work")
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if !slices.Contains(live, e.Name()) {
			os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
	ents, _ = os.ReadDir(s.trivyCacheDir())
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".incoming-") {
			os.RemoveAll(filepath.Join(s.trivyCacheDir(), e.Name()))
		}
	}
}

// handleScanJobCreate streams the multipart file to DATA_DIR/work, then creates a queued scan and its job.
func (s *server) handleScanJobCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ctx := r.Context()
	if !s.trivyDBReady() { // before the body: nobody uploads 2GB to learn this
		writeErr(w, 409, "no_trivy_db", "취약점 DB가 아직 설치되지 않아 스캔할 수 없습니다. 관리자가 관리 → Trivy DB에서 db.tar.gz를 올려야 합니다.")
		return
	}
	max := s.cfg.MaxScanUploadMB << 20
	// Uploads wait on the data volume until their turn (scans run one at a time), so ten large files are ten files
	// on disk. Refused while there is no room for this one plus one unpacked archive: a full volume fails the scan
	// that is running and the next Trivy DB install, not just this upload.
	var fs syscall.Statfs_t
	if size := r.ContentLength; syscall.Statfs(s.cfg.DataDir, &fs) == nil && fs.Blocks > 0 {
		if size < 0 || size > max {
			size = max
		}
		if int64(fs.Bavail)*int64(fs.Bsize) < size+s.cfg.MaxExtractMB<<20 {
			writeErr(w, 507, "no_space", "서버 저장 공간이 부족해 지금은 파일을 받을 수 없습니다. 대기 중인 스캔이 끝나면 공간이 비니 잠시 뒤 다시 올리세요. 계속되면 관리자에게 데이터 볼륨(jasca-data) 확장을 요청하세요.")
			return
		}
	}
	tooLarge := func() {
		writeErr(w, 413, "too_large", fmt.Sprintf("파일은 %dMB 이하만 올릴 수 있습니다.", s.cfg.MaxScanUploadMB))
	}
	r.Body = http.MaxBytesReader(w, r.Body, max+1<<20) // + room for the other form fields
	mr, err := r.MultipartReader()
	if err != nil {
		badRequest(w, "multipart/form-data 형식으로 file, target, kind를 보내세요.")
		return
	}
	root := filepath.Join(s.cfg.DataDir, "work")
	if err := os.MkdirAll(root, 0o755); err != nil {
		writeInternal(w, "scan job: work dir", err)
		return
	}
	tmp, err := os.MkdirTemp(root, "incoming-")
	if err != nil {
		writeInternal(w, "scan job: temp dir", err)
		return
	}
	defer os.RemoveAll(tmp) // gone already once it is renamed to work/<scan>
	var p scanJobPayload
	var size int64 = -1
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			tooLarge()
			return
		}
		if err != nil {
			badRequest(w, "업로드를 읽지 못했습니다.")
			return
		}
		switch part.FormName() {
		case "file":
			if size >= 0 {
				badRequest(w, "파일은 하나만 올리세요.")
				return
			}
			p.File = part.FileName()
			f, err := os.Create(filepath.Join(tmp, "upload"))
			if err != nil {
				writeInternal(w, "scan job: create upload", err)
				return
			}
			h := sha256.New()
			size, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(part, max+1))
			p.Digest = fmt.Sprintf("%x", h.Sum(nil))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok || size > max {
				tooLarge()
				return
			}
			if err != nil {
				badRequest(w, "업로드를 읽지 못했습니다.")
				return
			}
		case "target", "kind", "ref":
			b, err := io.ReadAll(io.LimitReader(part, 4096))
			if err != nil {
				badRequest(w, "업로드를 읽지 못했습니다.")
				return
			}
			switch part.FormName() {
			case "target":
				p.Target = strings.TrimSpace(string(b))
			case "ref":
				p.Ref = strings.TrimSpace(string(b))
			default:
				p.Kind = string(b)
			}
		default:
			io.Copy(io.Discard, part)
		}
	}
	if p.Kind != "fs" && p.Kind != "image" {
		badRequest(w, "kind는 fs(파일 또는 압축 파일) 또는 image(docker save 이미지 tar)로 지정하세요.")
		return
	}
	if p.Target == "" || utf8.RuneCountInString(p.Target) > 512 || len(p.Ref) > 512 {
		badRequest(w, "대상 이름(target)은 1~512자, 버전(ref)은 512자 이하로 지정하세요.")
		return
	}
	if size == 0 {
		badRequest(w, "빈 파일입니다. 내용이 있는 파일을 올리세요.")
		return
	}
	if size < 0 {
		badRequest(w, "스캔할 파일(file)을 올리세요.")
		return
	}
	var scanID, active int64
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var targetID int64
		if err := tx.QueryRow(ctx, `insert into targets(project_id, kind, name) values($1, $2, $3)
			on conflict (project_id, kind, name) do update set kind = excluded.kind returning id`,
			c.Project.ID, p.Kind, p.Target).Scan(&targetID); err != nil {
			return err
		}
		// The target upsert serializes simultaneous submits. Never reuse a completed scan
		// or a different user's job (cancellation, DB and policy semantics).
		if err := tx.QueryRow(ctx, `select coalesce(max(s.id),0) from scans s join jobs j on j.scan_id=s.id
  where s.target_id=$1 and s.created_by_user=$2 and s.status in ('queued','running')
  and j.kind='server_scan' and j.payload->>'digest'=$3 and j.payload->>'file'=$4
  and coalesce(j.payload->>'ref','')=$5`, targetID, c.User.ID, p.Digest, p.File, p.Ref).Scan(&active); err != nil || active != 0 {
			return err
		}
		if err := tx.QueryRow(ctx, `insert into scans(project_id, target_id, source, format, status, created_by_user)
			values($1, $2, 'server', 'trivy', 'queued', $3) returning id`, c.Project.ID, targetID, c.User.ID).Scan(&scanID); err != nil {
			return err
		}
		if _, err := s.enqueue(ctx, tx, "server_scan", &scanID, p, prioScan); err != nil {
			return err
		}
		return os.Rename(tmp, s.workDir(scanID)) // before the commit, so the worker always finds the file
	})
	if err != nil {
		if scanID != 0 {
			os.RemoveAll(s.workDir(scanID))
		}
		writeInternal(w, "scan job: create", err)
		return
	}
	if active != 0 {
		writeJSON(w, 200, map[string]any{"scan_id": active, "duplicate": true})
		return
	}
	s.audit(ctx, c, "scan.job", &c.Project.ID, p.Kind+":"+p.Target, map[string]any{"scan_id": scanID, "bytes": size})
	writeJSON(w, 201, map[string]any{"scan_id": scanID})
}

// handleScanCancel: the requester, a project owner or an admin may cancel a queued or running scan.
func (s *server) handleScanCancel(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ctx := r.Context()
	id := pathID(r)
	var createdBy *int64
	if err := s.db.QueryRow(ctx, `select created_by_user from scans where id = $1`, id).Scan(&createdBy); err != nil {
		writeInternal(w, "scan cancel", err)
		return
	}
	if c.User == nil || (c.Role != "owner" && (createdBy == nil || *createdBy != c.User.ID)) {
		writeErr(w, 403, "forbidden", "스캔을 요청한 사람, 프로젝트 소유자, 관리자만 취소할 수 있습니다.")
		return
	}
	tag, err := s.db.Exec(ctx, `update scans set status = 'canceled', error = '사용자가 취소했습니다.', finished_at = now()
		where id = $1 and status in ('queued', 'running')`, id)
	if err != nil {
		writeInternal(w, "scan cancel", err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 409, "conflict", "이미 끝난 스캔은 취소할 수 없습니다.")
		return
	}
	rows, _ := s.db.Query(ctx, `select id from jobs where scan_id = $1 and state in ('queued', 'running')`, id)
	jobIDs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		writeInternal(w, "scan cancel: jobs", err)
		return
	}
	for _, j := range jobIDs {
		if err := s.cancelJob(ctx, j); err != nil {
			writeInternal(w, "scan cancel: job", err)
			return
		}
	}
	os.RemoveAll(s.workDir(id)) // a queued job never runs its cleanup; a running one is stopping anyway
	s.audit(ctx, c, "scan.cancel", &c.Project.ID, "", map[string]any{"scan_id": id})
	w.WriteHeader(204)
}

// runServerScan runs Trivy on an uploaded file and ingests the report into the pre-created scan.
func (s *server) runServerScan(ctx context.Context, j *job) error {
	if j.ScanID == nil {
		return errors.New("server_scan job without a scan")
	}
	scanID := *j.ScanID
	defer os.RemoveAll(s.workDir(scanID))
	var p scanJobPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return err
	}
	var projectID int64
	err := s.db.QueryRow(ctx, `update scans set status = 'running' where id = $1 and status in ('queued', 'running')
		returning project_id`, scanID).Scan(&projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return errJobCanceled // canceled before it started
	}
	if err != nil {
		return err
	}
	conf, err := s.trivyConf(ctx) // a scan never runs without the admin's filters because they could not be read
	opts := s.trivyOptions(conf)
	if err == nil {
		err = s.serverScan(ctx, j, projectID, p, opts, conf.reviewRules)
	}
	if err == nil || errors.Is(err, errScanCanceled) || errors.Is(context.Cause(ctx), errJobCanceled) {
		if err != nil {
			return errJobCanceled
		}
		return nil
	}
	msg := "스캔에 실패했습니다."
	if ae, ok := errors.AsType[*archiveError](err); ok {
		msg = ae.msg
	} else if errors.Is(err, context.DeadlineExceeded) {
		msg = fmt.Sprintf("제한 시간(%d분)을 넘겨 스캔을 중단했습니다.", int(opts.Timeout.Minutes()))
	} else if errors.Is(err, trivy.ErrInput) {
		msg = "이 파일을 컨테이너 이미지로 읽지 못했습니다. docker save 또는 podman save로 만든 tar가 맞는지, 파일 종류를 맞게 골랐는지 확인하세요."
	} else if errors.Is(err, errTrivyRun) { // the cause is in the server log; it is rarely the file
		msg = "Trivy 실행에 실패했습니다. 다시 시도해도 같으면 관리자에게 서버 로그 확인을 요청하세요."
	} else if ctx.Err() != nil {
		msg = "서버가 재시작되어 스캔이 중단되었습니다. 다시 올려 주세요."
	}
	dbctx := context.WithoutCancel(ctx)
	if _, uerr := s.db.Exec(dbctx, `update scans set status = 'failed', error = $2, finished_at = now()
		where id = $1 and status in ('queued', 'running')`, scanID, msg); uerr != nil {
		log.Printf("server scan %d: mark failed: %v", scanID, uerr)
	}
	s.emit(dbctx, projectID, "scan_failed", map[string]any{"scan_id": scanID, "target": p.Target, "error": msg})
	return err
}

var errTrivyRun = errors.New("trivy failed")

// What a finished scan says it could not examine (summary.warnings), and why a scan that examined nothing does not
// pass the policy.
const (
	warnJavaFiles = "Java DB가 설치되지 않아 JAR/WAR/EAR 파일 %d개는 검사하지 않았습니다. 관리자가 관리 → Trivy DB에서 javadb.tar.gz를 올린 뒤 다시 스캔하세요."
	warnJavaImage = "Java DB가 설치되지 않아 이미지 안의 JAR/WAR/EAR 파일은 검사하지 않았습니다. 관리자가 관리 → Trivy DB에서 javadb.tar.gz를 올린 뒤 다시 스캔하세요."
	warnNested    = "안에 든 압축 파일 %d개는 풀지 못해 검사에서 빠졌습니다(손상, 암호, 용량 초과)."
	// not something left out, but how the list was made (summary.notes)
	noteIdentified = "실행 파일과 스크립트에 남은 표시로 구성 요소 %d개를 알아냈습니다(%s). Trivy가 직접 읽은 목록이 아니어서, 표시가 남지 않은 구성 요소는 빠져 있을 수 있습니다."
	// what Trivy tells a component by; everything else is opaque to it
	readable         = "읽을 수 있는 것은 패키지 목록(package-lock.json, go.mod, pom.xml, requirements.txt 등), 설치된 패키지(node_modules, Python 패키지, JAR/WAR/EAR), Go 실행 파일, SBOM입니다."
	warnNothing      = "검사할 수 있는 패키지나 설정 파일을 찾지 못했습니다. " + readable + " 파일 종류가 맞는지 확인하세요."
	warnNothingFiles = "파일 %d개를 확인했지만 구성 요소를 알려 주는 정보가 없어 취약점을 검사하지 못했습니다. " + readable + " C/C++로 만든 실행 파일(exe, dll)과 머리말이 지워진 JavaScript는 안에 든 라이브러리를 알 수 없습니다."
	warnSetupExe     = " 설치 프로그램이라면 풀 수 없는 형식(Inno Setup, 압축된 NSIS, 내려받기만 하는 설치기 등)입니다. 설치한 폴더를 zip으로 묶어 올리면 그 안의 파일을 검사합니다."
	notJudgedNothing = "검사한 패키지나 설정 파일이 없어 정책을 통과로 판정하지 않았습니다."
)

func (s *server) serverScan(ctx context.Context, j *job, projectID int64, p scanJobPayload, opts trivy.Options, rules reviewRules) error {
	if opts.Timeout > 0 { // the whole scan: unpacking, Trivy (both passes), storing the result
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	work := s.workDir(*j.ScanID)
	input := filepath.Join(work, "upload")
	if _, err := os.Stat(input); os.IsNotExist(err) { // removed when a restart interrupted an earlier run
		return &archiveError{"업로드한 파일이 없습니다(서버 재시작 등). 다시 올려 주세요."}
	}
	review := newReview(rules, slices.Contains(opts.Scanners, "secret"))
	if err := review.hash(ctx, input, p.File, true); err != nil {
		return err
	}
	if p.Digest != "" && p.Digest != review.Digest {
		return &archiveError{"대기 중 파일이 변경되어 검사를 중단했습니다. 원본을 다시 올려 주세요."}
	}
	var up unpacked
	if p.Kind == "fs" {
		src := filepath.Join(work, "src")
		var err error
		if up, err = extractArchive(ctx, input, p.File, src, s.cfg.MaxExtractMB<<20); err != nil {
			return err
		}
		os.Remove(input) // frees the disk before trivy runs
		input = src
	}
	out, err := os.Create(filepath.Join(work, "report.json"))
	if err != nil {
		return err
	}
	defer out.Close()
	// shortcut: no s.trivy.mu here (a scan may take SCAN_TIMEOUT_MIN and would block DB uploads); a scan that opens
	// the DB in the instant between InstallBundle's two renames fails with a Trivy error and is simply retried.
	run := func(o trivy.Options, kind, input string, out *os.File) error {
		err := trivy.Run(ctx, o, kind, input, out)
		if err != nil && ctx.Err() != nil {
			return fmt.Errorf("%w (%v)", context.Cause(ctx), err)
		}
		if err != nil && !errors.Is(err, trivy.ErrNoJavaDB) {
			log.Printf("server scan %d: %v", *j.ScanID, err)
		}
		return err
	}
	var warnings, notes []string
	// an image with Java archives and no Java DB: scan everything else and say what was left out
	runImage := func(input string, out *os.File) error {
		o := opts
		err := run(o, "image", input, out)
		if errors.Is(err, trivy.ErrNoJavaDB) {
			if err = out.Truncate(0); err == nil {
				_, err = out.Seek(0, io.SeekStart)
			}
			if err != nil {
				return err
			}
			if o.NoJavaDB = true; !slices.Contains(warnings, warnJavaImage) {
				warnings = append(warnings, warnJavaImage)
			}
			err = run(o, "image", input, out)
		}
		return err
	}
	if p.Kind == "image" {
		err = runImage(input, out)
	} else {
		err = run(opts, p.Kind, input, out)
	}
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("%w: %w", errTrivyRun, err)
	}
	// trivy fs reads lock files and nothing that is installed or built: a second pass (trivy rootfs) reads the Java
	// archives, node_modules, Python packages and Go binaries of the same tree, for vulnerabilities only. Not when
	// the admin switched library vulnerabilities off: nothing to run, nothing to warn about.
	var jout *os.File
	jopts := opts
	if p.Kind == "fs" && slices.Contains(opts.Scanners, "vuln") && (len(opts.PkgTypes) == 0 || slices.Contains(opts.PkgTypes, "library")) {
		jopts.Scanners = []string{"vuln"}
		if db, _ := trivy.Status(s.trivyCacheDir()); !db.JavaDB {
			if jopts.NoJavaDB = true; up.jars > 0 {
				warnings = append(warnings, fmt.Sprintf(warnJavaFiles, up.jars))
			}
		}
		if jout, err = os.Create(filepath.Join(work, "installed.json")); err != nil {
			return err
		}
		defer jout.Close()
		if err := run(jopts, "rootfs", input, jout); err != nil {
			if ctx.Err() != nil {
				return err
			}
			return fmt.Errorf("%w: %w", errTrivyRun, err)
		}
	}
	// keep the raw report like an upload when it fits the report limit
	var raw []byte
	var rd io.Reader = out
	if fi, err := out.Stat(); err == nil && fi.Size() <= s.cfg.MaxReportMB<<20 {
		if raw, err = os.ReadFile(out.Name()); err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	} else if _, err := out.Seek(0, io.SeekStart); err != nil {
		return err
	}
	parser, _ := formats.Get("trivy")
	rep, err := parser.Parse(rd)
	if err != nil {
		return fmt.Errorf("%w: parse report: %v", errTrivyRun, err)
	}
	// more merges a later pass into the report, and into the raw report while the whole fits the report limit
	var extra [][]byte
	more := func(f *os.File, merge func(*formats.Report) map[string]bool) error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		r, err := parser.Parse(f)
		if err != nil {
			return fmt.Errorf("%w: parse %s: %v", errTrivyRun, filepath.Base(f.Name()), err)
		}
		left := merge(r) // paths the merge left out: the stored report leaves them out too
		size := int64(len(raw))
		for _, e := range extra {
			size += int64(len(e))
		}
		if fi, err := f.Stat(); raw == nil || err != nil || fi.Size()+size > s.cfg.MaxReportMB<<20 {
			raw = nil
			return nil
		}
		b, err := os.ReadFile(f.Name())
		if err == nil {
			b, err = trivy.Without(b, left)
		}
		extra = append(extra, b)
		return err
	}
	if jout != nil {
		if err := more(jout, rep.MergeInstalled); err != nil {
			return err
		}
	}
	var checks fileChecks
	if p.Kind == "fs" {
		// what neither pass can read: JASCA names the components itself and Trivy looks them up, as for an SBOM
		known := map[string]bool{}
		for _, pk := range rep.Packages {
			known[pk.Path] = true
		}
		checks, err = inspectWithReview(ctx, input, jout != nil, known, review, opts.SkipDirs, opts.SkipFiles)
		if err != nil {
			return err
		}
		warnings = append(warnings, checks.warnings()...)
		var found []trivy.Package
		if jout != nil {
			found, err = identify(ctx, input, known)
		}
		if err != nil {
			return err
		}
		review.reconcile(checks.sbom, rep.Packages, found, checks.packages)
		if diff := review.Inventory; diff != nil && diff.Different > 0 {
			warnings = append(warnings, fmt.Sprintf("파일과 SBOM의 패키지 버전이 %d개 다릅니다. 실제 설치 버전을 확인하세요.", diff.Different))
			checks.incompleteInventory = true
		}
		checks.packages = checks.sbom.excludeScanned(rep, checks.packages)
		if len(found) > 0 {
			notes = append(notes, fmt.Sprintf(noteIdentified, len(found), identifiedBy(found)))
		}
		if len(checks.packages) > 0 {
			notes = append(notes, fmt.Sprintf("의존성 파일과 설정에 고정된 패키지 %d개를 추가로 대조했습니다. 선언한 버전은 실제 설치 버전과 다를 수 있습니다.", len(checks.packages)))
		}
		combined, partial := checks.sbom.supplement(rep, append(found, checks.packages...), &notes, &warnings)
		checks.incompleteInventory = checks.incompleteInventory || partial
		if len(combined) > 0 {
			bom, err := trivy.CycloneDX(combined)
			if err != nil {
				return err
			}
			bomPath := filepath.Join(work, "identified.cdx.json")
			if err := os.WriteFile(bomPath, bom, 0o644); err != nil {
				return err
			}
			iout, err := os.Create(filepath.Join(work, "identified.json"))
			if err != nil {
				return err
			}
			defer iout.Close()
			if err := run(jopts, "sbom", bomPath, iout); err != nil {
				if ctx.Err() != nil {
					return err
				}
				return fmt.Errorf("%w: %w", errTrivyRun, err)
			}
			if err := more(iout, func(r *formats.Report) map[string]bool { rep.Merge(r); return nil }); err != nil {
				return err
			}
		}
	}
	// A container image among the files (an offline bundle: the image tar, its scripts, its notes) is scanned as an
	// image, and what is found goes under the tar's path in the upload. One Trivy cannot read is counted like an
	// archive that cannot be opened.
	for i, img := range up.images {
		rel, err := filepath.Rel(input, img)
		if err != nil {
			return err
		}
		// Close each temporary report before opening the next image in a large bundle.
		if err := func() error {
			iout, err := os.Create(filepath.Join(work, fmt.Sprintf("image-%d.json", i)))
			if err != nil {
				return err
			}
			defer iout.Close()
			if err := runImage(img, iout); errors.Is(err, trivy.ErrInput) {
				up.skipped++
				review.mark(filepath.ToSlash(rel), failed)
				review.add("gap", filepath.ToSlash(rel), 0, "이미지 분석 실패", "")
				return nil
			} else if err != nil {
				if ctx.Err() != nil {
					return err
				}
				return fmt.Errorf("%w: %w", errTrivyRun, err)
			}
			// Trivy names its results after the path it was given: the server's work directory stays out of the report
			b, err := os.ReadFile(iout.Name())
			if err == nil {
				err = os.WriteFile(iout.Name(), bytes.ReplaceAll(b, []byte(input+string(filepath.Separator)), nil), 0o644)
			}
			if err != nil {
				return err
			}
			if err := more(iout, func(r *formats.Report) map[string]bool {
				review.mark(filepath.ToSlash(rel), inspected)
				r.Under(filepath.ToSlash(rel))
				// shortcut: one operating system per target, so the recheck looks the OS packages of a second image with
				// another OS up under the first one's; store the OS per package when bundles with mixed images are common.
				if rep.Merge(r); rep.OS == nil {
					rep.OS = r.OS
				}
				return nil
			}); err != nil {
				return err
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	if up.skipped > 0 {
		warnings = append(warnings, fmt.Sprintf(warnNested, up.skipped))
	}
	if raw != nil { // one report for every pass, named after the target instead of the work directory
		if raw, err = trivy.Report(raw, p.Target, extra...); err != nil {
			return fmt.Errorf("%w: rewrite report: %v", errTrivyRun, err)
		}
	}
	// no package, no finding, no result of any kind: nothing was examined, which is not the same as clean.
	// Such a scan is not marked complete either, so a wrong file sent to a target does not resolve its open findings.
	notJudged := ""
	if len(rep.Packages) == 0 && len(rep.Findings) == 0 && len(rep.Complete) == 0 {
		w := warnNothing
		if p.Kind == "fs" {
			if w = fmt.Sprintf(warnNothingFiles, up.files); strings.EqualFold(filepath.Ext(p.File), ".exe") {
				w += warnSetupExe
			}
		}
		warnings, notJudged = append(warnings, w), notJudgedNothing
	} else {
		for _, sc := range opts.Scanners { // trivy JSON does not say which scanners ran
			rep.Complete[sc+":trivy"] = true
		}
	}
	// An unreadable archive can hide every kind of finding. A partial
	// library inventory must not resolve previously reported vulnerabilities.
	if up.skipped > 0 {
		clear(rep.Complete)
	}
	if len(rep.Packages) == 0 || checks.unresolved > 0 || checks.incompleteInventory || (jopts.NoJavaDB && up.jars > 0) || slices.Contains(warnings, warnJavaImage) {
		delete(rep.Complete, "vuln:trivy")
	}
	if jopts.NoJavaDB && up.jars > 0 {
		review.add("gap", "", 0, fmt.Sprintf("Java 아카이브 %d개", up.jars), "Java DB 설치 후 다시 검사하세요.")
	}
	if jopts.NoJavaDB {
		for rel := range review.paths {
			if slices.Contains(javaArchiveExts, strings.ToLower(filepath.Ext(rel))) {
				review.mark(rel, partial)
			}
		}
	}
	review.finish(rep, checks, up, warnings, slices.Contains(opts.Scanners, "vuln"))
	if review.denied {
		notJudged = "차단 해시 일치 또는 기준 파일 불일치로 정책을 통과하지 못했습니다."
	}
	var vulnCount *int
	if slices.Contains(opts.Scanners, "vuln") {
		n := 0
		for _, f := range rep.Findings {
			if f.Kind == "vuln" {
				n++
			}
		}
		if n > 0 || len(rep.Packages) > 0 {
			vulnCount = &n
		}
	}
	ref := p.Ref
	if ref == "" && p.Kind == "image" {
		ref = rep.Ref
	}
	_, err = s.ingest(ctx, ingestInput{ProjectID: projectID, TargetKind: p.Kind, TargetName: p.Target, Ref: ref,
		Source: "server", Report: rep, Raw: raw, UserID: j.CreatedBy, ScanID: j.ScanID, Warnings: warnings, Notes: notes, FileHints: checks.hints, Review: review, TrivyVulns: vulnCount, NotJudged: notJudged})
	return err
}
