package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spsp4755/jasca/internal/formats"
)

const sampleBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}]}`

func TestBundledSBOMRealTrivy(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	realTrivy(t, s, false)
	id, sc := runScan(t, s, ck, "bundle", "fs", mkZip(t, arEnt{name: "app.exe", body: "MZ"}, arEnt{name: "reports/vendor.json", body: sampleBOM}))
	if sc.Status != "done" || sc.Summary.Open == 0 || qInt(t, s, `select count(*) from packages where scan_id=$1 and name='lodash' and path='reports/vendor.json'`, id) != 1 || !strings.Contains(strings.Join(sc.Summary.Notes, " "), "CycloneDX") {
		t.Fatalf("SBOM only: %+v", sc)
	}
	id, sc = runScan(t, s, ck, "bundle", "fs", mkZip(t, arEnt{name: "app/package.json", body: `{"dependencies":{"lodash":"4.17.15"}}`}, arEnt{name: "bom.json", body: sampleBOM}, arEnt{name: "another.cdx.json", body: sampleBOM}))
	if sc.Status != "done" || qInt(t, s, `select count(*) from packages where scan_id=$1 and name='lodash'`, id) != 1 || !strings.Contains(strings.Join(sc.Summary.Notes, " "), "중복 2") {
		t.Fatalf("duplicate: %+v", sc)
	}
	_, sc = runScan(t, s, ck, "bundle", "fs", mkZip(t, arEnt{name: "bom.json", body: sampleBOM[:35]}, arEnt{name: "package.json", body: `{"dependencies":{"different":"1.2.3"}}`}))
	if sc.Status != "done" || sc.Summary.Open == 0 || !strings.Contains(strings.Join(sc.Summary.Warnings, " "), "SBOM") {
		t.Fatalf("partial: %+v", sc)
	}
}

func TestSBOMCoordinates(t *testing.T) {
	for _, tc := range []struct{ purl, name, want string }{
		{"pkg:npm/%40scope/name@1.0.0", "name", "@scope/name"},
		{"pkg:maven/org.example/core@1.0.0?type=jar", "core", "org.example:core"},
		{"pkg:npm/name@2.0.0", "name", ""},
		{"pkg:pypi/other@1.0.0", "name", ""},
		{"pkg:deb/debian/foo@1.0.0", "foo", ""},
		{"", "missing", ""},
	} {
		got, ok := sbomLibrary(formats.Package{Name: tc.name, Version: "1.0.0", PURL: tc.purl}, "bom.json")
		if ok != (tc.want != "") || got.Name != tc.want {
			t.Errorf("%s => %+v", tc.purl, got)
		}
	}
}

func TestSPDXAndCycloneDXLicenseReview(t *testing.T) {
	dir := t.TempDir()
	s := `{"spdxVersion":"SPDX-2.3","packages":[{"name":"lodash","versionInfo":"4.17.15","licenseDeclared":"MIT","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.15"}]},{"name":"unknown","licenseDeclared":"NOASSERTION"}]}`
	for name, body := range map[string]string{"vendor.spdx.json": s, "bom.json": strings.Replace(sampleBOM, `"type":"library"`, `"type":"library","licenses":[{"license":{"id":"MIT"}}]`, 1)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := inspectFiles(t.Context(), dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	var notes, warnings []string
	pkgs, partial := c.sbom.supplement(&formats.Report{}, nil, &notes, &warnings)
	if len(pkgs) != 1 || !partial || len(warnings) != 1 || c.review.Counts["license"] != 2 || c.sbom.spdx != 1 {
		t.Fatalf("%+v %v %v", c, notes, warnings)
	}
}
