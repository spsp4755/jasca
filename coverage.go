package main

import (
	"fmt"
	"github.com/spsp4755/jasca/internal/formats"
	"github.com/spsp4755/jasca/internal/trivy"
	"maps"
	"slices"
	"strings"
)

// Only count files actually enumerated. A hash alone is not evidence of content inspection.
type fileState uint8

const (
	unsupported fileState = iota
	inspected
	partial
	excluded
	failed
)

var coverageLabels = [...]string{"unsupported", "checked", "partial", "excluded", "failed"}

func (v *scanReview) mark(rel string, state fileState) {
	if old, ok := v.paths[rel]; ok && state > old {
		v.paths[rel] = state
	}
}

func (v *scanReview) tally() {
	if len(v.paths) == 0 {
		return
	}
	v.Coverage = map[string]int{}
	for _, s := range v.paths {
		v.Coverage[coverageLabels[s]]++
	}
	for i := range v.Items {
		e := &v.Items[i]
		if e.Kind == "file" {
			if state, ok := v.paths[e.Path]; ok {
				e.Detail = coverageLabels[state]
			}
		}
	}
}

type inventoryCheck struct {
	Matched      int `json:"matched"`
	FileOnly     int `json:"file_only"`
	DeclaredOnly int `json:"declared_only"`
	Different    int `json:"different"`
	Unknown      int `json:"unknown"`
}
type coordinate = [3]string

// Compare the union of bundled declarations before merging them into the scan.
// Count each ecosystem/name once and compare complete version sets, including parallel versions.
func (v *scanReview) reconcile(b bundledSBOM, native []formats.Package, identified, pins []trivy.Package) {
	v.sources = map[coordinate]string{}
	record := func(pkgs []trivy.Package, source string) {
		for _, p := range pkgs {
			v.sources[packageKey(p.Ecosystem, p.Name, p.Version)] = source
			v.mark(p.Path, inspected)
		}
	}
	record(b.packages, "sbom")
	record(pins, "manifest")
	record(identified, "inferred")
	if b.files == 0 {
		return
	}
	check := &inventoryCheck{Unknown: b.skipped + b.unknown}
	v.Inventory = check
	type pair struct {
		file, decl map[string]bool
		rel        string
	}
	pairs := map[[2]string]*pair{}
	add := func(eco, name, ver, rel string, decl bool) {
		k := packageKey(eco, name, ver)
		switch k[0] {
		case "npm", "maven", "golang", "pypi", "nuget", "cargo", "gem", "composer":
		default:
			return
		}
		if name == "" || ver == "" {
			check.Unknown++
			return
		}
		key := [2]string{k[0], k[1]}
		p := pairs[key]
		if p == nil {
			p = &pair{map[string]bool{}, map[string]bool{}, rel}
			pairs[key] = p
		}
		if decl {
			p.decl[ver] = true
		} else {
			p.file[ver] = true
			p.rel = rel
		}
	}
	for _, p := range b.packages {
		add(p.Ecosystem, p.Name, p.Version, p.Path, true)
	}
	for _, p := range native {
		// Trivy can read the SBOM itself and report a synthetic language target.
		if _, ok := v.paths[p.Path]; !ok || v.bomPaths[p.Path] {
			continue
		}
		add(p.Ecosystem, p.Name, p.Version, p.Path, false)
		v.sources[packageKey(p.Ecosystem, p.Name, p.Version)] = "scanner"
	}
	for _, pkgs := range [][]trivy.Package{identified, pins} {
		for _, p := range pkgs {
			add(p.Ecosystem, p.Name, p.Version, p.Path, false)
		}
	}
	versions := func(m map[string]bool) string {
		list := make([]string, 0, len(m))
		for ver := range m {
			list = append(list, ver)
		}
		slices.Sort(list)
		return strings.Join(list, ", ")
	}
	keys := make([][2]string, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[0]+":"+a[1], b[0]+":"+b[1]) })
	for _, k := range keys {
		p := pairs[k]
		f, d := versions(p.file), versions(p.decl)
		name := k[0] + " / " + k[1]
		switch {
		case f == "":
			check.DeclaredOnly++
			v.add("sbom_only", p.rel, 0, name, "SBOM "+d)
		case d == "":
			check.FileOnly++
			v.add("file_only", p.rel, 0, name, "파일 "+f)
		case !maps.Equal(p.file, p.decl):
			check.Different++
			v.add("version_diff", p.rel, 0, name, fmt.Sprintf("파일 %s · SBOM %s", f, d))
		default:
			check.Matched++
		}
	}
}
