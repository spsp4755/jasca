package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProjectReferences(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"app.csproj": `<Project><ItemGroup>
 <PackageReference Include="Newtonsoft.Json" Version="[12.0.1]" />
 <PackageReference Include="Floating" Version="4.*" />
 <PackageReference Include="Minimum" Version="1.2.3" />
 <PackageReference Include="Shared" />
 <PackageReference Include="Indirect" Version="$(Version)" />
 </ItemGroup></Project>`,
		"lib.fsproj":    `<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><ItemGroup><PackageReference Include="Example"><Version>[2.0.0-beta.2]</Version></PackageReference></ItemGroup></Project>`,
		"broken.vbproj": `<Project><ItemGroup><PackageReference Include="Missing" Version="[3.0.0]"/>`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := inspectFiles(t.Context(), dir, true, nil)
	if err != nil || len(c.packages) != 2 || c.unresolved != 4 || c.skipped != 1 || !c.incompleteInventory {
		t.Fatalf("%+v %v", c, err)
	}
	if c.packages[0].Name != "Newtonsoft.Json" || c.packages[0].Version != "12.0.1" || c.packages[1].Version != "2.0.0-beta.2" {
		t.Fatalf("%+v", c.packages)
	}
	if err := os.WriteFile(filepath.Join(dir, "packages.lock.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err = inspectFiles(t.Context(), dir, true, map[string]bool{"packages.lock.json": true})
	if err != nil || len(c.packages) != 0 || c.unresolved != 0 {
		t.Fatalf("lock precedence: %+v %v", c, err)
	}
}

func TestProjectReferencesRealTrivy(t *testing.T) {
	s := testServer(t)
	_, ck := memberSession(t, s)
	realTrivy(t, s, false)
	id, sc := runScan(t, s, ck, "dotnet", "fs", mkZip(t, arEnt{name: "app.csproj", body: `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.1]"/></ItemGroup></Project>`}))
	if sc.Status != "done" || qInt(t, s, `select count(*) from findings f join scan_findings sf on sf.finding_id=f.id where sf.scan_id=$1 and f.pkg_path='app.csproj' and lower(f.pkg_name)='newtonsoft.json' and f.kind='vuln'`, id) == 0 {
		t.Fatalf("%+v", sc)
	}
}
