package main

import (
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/spsp4755/jasca/internal/trivy"
)

var nugetID = regexp.MustCompile(`^[A-Za-z0-9_]+([.-][A-Za-z0-9_]+)*$`)
var nugetExact = regexp.MustCompile(`^\[([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?)\]$`)

// NuGet's plain Version="1.2.3" specifies a minimum. Only [1.2.3] pins an
// exact version. Never evaluate MSBuild expressions or follow project imports.
func (c *fileChecks) projectReferences(rel string, data []byte) {
	var project struct {
		XMLName    xml.Name `xml:"Project"`
		References []struct {
			ID      string `xml:"Include,attr"`
			Version string `xml:"Version,attr"`
			Child   string `xml:"Version"`
		} `xml:"ItemGroup>PackageReference"`
	}
	if xml.Unmarshal(data, &project) != nil {
		c.skipped++
		c.incompleteInventory = true
		return
	}
	for _, ref := range project.References {
		version := strings.TrimSpace(ref.Version)
		if version == "" {
			version = strings.TrimSpace(ref.Child)
		}
		m := nugetExact.FindStringSubmatch(version)
		if m == nil || len(version) > 128 || len(ref.ID) > 100 || !nugetID.MatchString(ref.ID) || (ref.Version != "" && ref.Child != "") {
			c.unresolved++
			continue
		}
		if len(c.packages) >= maxExtraPackages {
			c.incompleteInventory = true
			return
		}
		c.packages = append(c.packages, trivy.Package{Name: ref.ID, Version: m[1], Ecosystem: "nuget", Path: rel})
	}
}
