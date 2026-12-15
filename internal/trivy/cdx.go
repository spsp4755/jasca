package trivy

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Package is one inventory entry. SrcName/SrcVersion (the OS source package, full version) are needed for
// Debian/Ubuntu, whose advisories are keyed by source package. Path, when set, is the file the package was found in:
// Trivy reports it back as the package's and its findings' path.
type Package struct{ PURL, Name, Version, Ecosystem, SrcName, SrcVersion, Path string }

var purlType = map[string]string{
	"npm": "npm", "pypi": "pypi", "pip": "pypi", "maven": "maven", "go": "golang", "golang": "golang", "gomod": "golang",
	"cargo": "cargo", "rust": "cargo", "gem": "gem", "rubygems": "gem", "nuget": "nuget", "composer": "composer",
}

func buildPURL(p Package) string {
	t, ok := purlType[strings.ToLower(p.Ecosystem)]
	if !ok || p.Name == "" || p.Version == "" {
		return ""
	}
	n := p.Name
	if t == "maven" {
		n = strings.Replace(n, ":", "/", 1)
	}
	segs := strings.Split(n, "/")
	for i, sg := range segs { // purl spec: escape each segment, keep "/" as the namespace separator
		segs[i] = strings.ReplaceAll(url.PathEscape(sg), "@", "%40")
	}
	n = strings.Join(segs, "/")
	return "pkg:" + t + "/" + n + "@" + url.PathEscape(p.Version)
}

// OSInfo is the operating system of an image, e.g. {alpine 3.12.12} or {debian 11.6}.
type OSInfo struct{ Family, Name string }

// CycloneDX renders a minimal CycloneDX 1.5 BOM. Packages with no purl and no derivable one are skipped.
func CycloneDX(pkgs []Package) ([]byte, error) { return CycloneDXWithOS(nil, pkgs) }

// CycloneDXWithOS adds an operating-system component when osi is set; without it trivy sbom ignores OS packages.
func CycloneDXWithOS(osi *OSInfo, pkgs []Package) ([]byte, error) {
	return ExportBOM(osi, pkgs, nil, "", nil)
}

// ExportBOM includes libraries lacking PURLs in a user export. Internal Trivy input still requires a PURL.
func ExportBOM(osi *OSInfo, pkgs []Package, root map[string]string, coverage string, origins map[Package]string) ([]byte, error) {
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type comp struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl,omitempty"`
		Properties []prop `json:"properties,omitempty"`
	}
	comps := []comp{}
	if osi != nil {
		comps = append(comps, comp{Type: "operating-system", Name: osi.Family, Version: osi.Name})
	}
	for _, p := range pkgs {
		purl := p.PURL
		if purl == "" {
			purl = buildPURL(p)
		}
		if purl == "" && root == nil {
			continue
		}
		c := comp{Type: "library", Name: p.Name, Version: p.Version, PURL: purl}
		if root != nil {
			if src := origins[p]; src != "" {
				c.Properties = append(c.Properties, prop{"jasca:evidence", src})
			}
			if p.Ecosystem != "" {
				c.Properties = append(c.Properties, prop{"jasca:ecosystem", p.Ecosystem})
			}
		}
		if p.SrcName != "" {
			c.Properties = append(c.Properties, prop{"aquasecurity:trivy:SrcName", p.SrcName})
		}
		if p.SrcVersion != "" {
			c.Properties = append(c.Properties, prop{"aquasecurity:trivy:SrcVersion", p.SrcVersion})
		}
		if p.Path != "" {
			c.Properties = append(c.Properties, prop{"aquasecurity:trivy:FilePath", p.Path})
		}
		comps = append(comps, c)
	}
	out := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": comps}
	if root != nil {
		out["metadata"] = map[string]any{"component": root, "properties": []prop{{"jasca:coverage", coverage}, {"jasca:inventory", "Includes supplied declarations; not proof of installation"}}}
	}
	return json.Marshal(out)
}
