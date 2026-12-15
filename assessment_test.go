package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spsp4755/jasca/internal/formats"
	"github.com/spsp4755/jasca/internal/trivy"
)

func init() {
	for _, route := range []string{"impact", "compare", "export"} {
		matrixRoutes = append(matrixRoutes, matrixCase{Method: "GET", Path: "/api/v1/scans/{scan}/" + route})
	}
	matrixRoutes = append(matrixRoutes, matrixCase{Method: "POST", Path: "/api/v1/scans/{scan}/impact"})
}

func TestInventoryAndCoverage(t *testing.T) {
	v := newReview(reviewRules{}, true)
	v.paths = map[string]fileState{"package.json": inspected, "bom.json": inspected, "x": unsupported, "omit": excluded, "bad": unsupported}
	v.bomPaths["bom.json"] = true
	v.Files = len(v.paths)
	b := bundledSBOM{files: 1, packages: []trivy.Package{{Name: "a", Ecosystem: "npm", Version: "1", Path: "bom.json"}, {Name: "b", Ecosystem: "npm", Version: "2", Path: "bom.json"}, {Name: "c", Ecosystem: "npm", Version: "1", Path: "bom.json"}}}
	v.reconcile(b, []formats.Package{{Ecosystem: "npm", Name: "b", Version: "2", Path: "Node.js"}, {Ecosystem: "npm", Name: "b", Version: "2", Path: "bom.json"}}, nil, []trivy.Package{{Name: "a", Ecosystem: "npm", Version: "2", Path: "package.json"}, {Name: "c", Ecosystem: "npm", Version: "1", Path: "package.json"}, {Name: "d", Ecosystem: "npm", Version: "1", Path: "package.json"}})
	v.finish(&formats.Report{}, fileChecks{}, unpacked{skippedPaths: []string{"bad"}, skipped: 1}, nil, true)
	if *v.Inventory != (inventoryCheck{Matched: 1, FileOnly: 1, DeclaredOnly: 1, Different: 1}) || v.Coverage["checked"] != 2 || v.Coverage["unsupported"] != 1 || v.Coverage["failed"] != 1 || v.Coverage["excluded"] != 1 {
		t.Fatalf("%+v %+v", v.Inventory, v.Coverage)
	}
}

func TestAssessmentWorkflow(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	admin := loginAs(t, s, mkUser(t, s, "reviewer", "security"))
	first := mustUpload(t, s, "web", "target=unit", trivyDoc("unit", []tv{{ID: "CVE-2025-1234"}, {ID: "CVE-2025-1235"}}, nil), ck)
	raw := bytes.ReplaceAll(trivyDoc("unit", []tv{{ID: "CVE-2025-1234", Fixed: "3.0"}, {ID: "CVE-2025-1236"}}, nil), []byte(`"1.0"`), []byte(`"2.0"`))
	second := mustUpload(t, s, "web", "target=unit", raw, ck)
	root := "/api/v1/scans/" + itoa(second.ScanID)
	get := func(path string) []byte {
		rec := do(t, s, "GET", root+path, nil, ck)
		if rec.Code != 200 {
			t.Fatalf("%s %d %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	hist := do(t, s, "GET", "/api/v1/scans/"+itoa(first.ScanID)+"/findings", nil, ck)
	if hist.Code != 200 || bytes.Contains(hist.Body.Bytes(), []byte(`"pkg_version":"2.0"`)) || !bytes.Contains(hist.Body.Bytes(), []byte(`"pkg_version":"1.0"`)) {
		t.Fatal(hist.Code, hist.Body)
	}
	diff := string(get("/compare?base=" + itoa(first.ScanID)))
	for _, v := range []string{`"added":1`, `"retained":1`, `"absent":1`, `"before":"1.0"`, `"after":"2.0"`} {
		if !strings.Contains(diff, v) {
			t.Fatal(diff)
		}
	}
	other := mustUpload(t, s, "web", "target=other", trivyDoc("other", nil, nil), ck)
	if rec := do(t, s, "GET", root+"/compare?base="+itoa(other.ScanID), nil, ck); rec.Code != 404 {
		t.Fatal(rec.Code)
	}
	fid := qInt(t, s, "select id from findings where rule_id='CVE-2025-1234'")
	body := map[string]any{"finding": fid, "state": "not_affected", "reason": "=1+2 <script>test</script>"}
	if r := do(t, s, "POST", root+"/impact", body, ck); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if r := do(t, s, "POST", root+"/impact", body, admin); r.Code != 201 {
		t.Fatal(r.Code, r.Body)
	}
	if r := get("/impact?finding=" + itoa(int64(fid))); !bytes.Contains(r, []byte("not_affected")) {
		t.Fatal(string(r))
	}
	if r := get("/export?format=vex"); !json.Valid(r) || !bytes.Contains(r, []byte("not_affected")) || !bytes.Contains(r, []byte("in_triage")) {
		t.Fatal(string(r))
	}
	if r := get("/export?format=print"); bytes.Contains(r, []byte("<script>")) || !bytes.Contains(r, []byte("&lt;script&gt;")) {
		t.Fatal(string(r))
	}
	x := get("/export?format=xlsx")
	if z, e := zip.NewReader(bytes.NewReader(x), int64(len(x))); e != nil || len(z.File) != 5 {
		t.Fatal(e)
	}
	sqlExec(t, s, `insert into packages(scan_id,name,version,ecosystem) values($1,'library','1.0.0','npm')`, second.ScanID)
	data := get("/export?format=sbom")
	if r := parseReport(t, "cyclonedx", data); len(r.Packages) != 2 || r.Packages[1].PURL != "pkg:npm/library@1.0.0" {
		t.Fatal(string(data))
	}
}

func TestReviewQueue(t *testing.T) {
	s := testServer(t)
	pid, ck := memberSession(t, s)
	for _, days := range []int{2, 30, -1} {
		sqlExec(t, s, `insert into exceptions(scope,project_id,vuln_id,resolution,reason,status,expires_at) values('project_vuln',$1,'CVE-2026-1234','false_positive','review','approved',now()+make_interval(days=>$2))`, pid, days)
	}
	rec := do(t, s, "GET", "/api/v1/exceptions?review=false_positive", nil, ck)
	if rec.Code != 200 || len(decode[[]exception](t, rec)) != 1 {
		t.Fatal(rec.Code, rec.Body)
	}
}

func TestQueuedDuplicate(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	id := mustScanJob(t, s, ck, "unit", "fs", []byte("test"))
	req := map[string]string{"target": "unit", "kind": "fs"}
	rec := postScanJob(t, s, ck, "web", req, []byte("test"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"duplicate":true`) || !strings.Contains(rec.Body.String(), `"scan_id":`+itoa(id)) {
		t.Fatal(rec.Code, rec.Body)
	}
	if rec = postScanJob(t, s, ck, "web", req, []byte("other")); rec.Code != 201 {
		t.Fatal(rec.Code)
	}
}
