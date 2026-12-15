package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/spsp4755/jasca/internal/formats"
	"github.com/spsp4755/jasca/internal/trivy"
)

// A bundled SBOM supplements, never replaces, the scanned inventory.
type bundledSBOM struct {
	spdx                    int
	bytesRead               int64
	files, skipped, unknown int
	packages                []trivy.Package
}

func (b *bundledSBOM) read(file, rel, name string, v *scanReview) error {
	parser, _ := formats.Get("cyclonedx")
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return err
	}
	named := name == "bom.json" || name == "sbom.json" || strings.HasSuffix(name, ".cdx.json") || strings.HasSuffix(name, ".cyclonedx.json")
	spdx := strings.HasSuffix(name, ".spdx.json") || bytes.Contains(head, []byte(`"spdxVersion"`))
	if !spdx && !named && !parser.Detect(head) {
		return nil
	}
	b.files++
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > 16<<20 || b.bytesRead+st.Size() > 32<<20 {
		b.skipped++
		return nil
	}
	b.bytesRead += st.Size()
	data, err := io.ReadAll(io.MultiReader(bytes.NewReader(head), f))
	if err != nil {
		return err
	}
	if !json.Valid(data) {
		b.skipped++
		return nil
	}
	var r *formats.Report
	if spdx {
		var ok bool
		r, ok = spdxInventory(data, rel, v)
		if !ok {
			b.skipped++
			return nil
		}
		b.spdx++
	} else {
		r, err = parser.Parse(bytes.NewReader(data))
		if err == nil {
			for _, id := range r.Licenses {
				v.license(rel, 0, id)
			}
		}
	}
	if err != nil || len(r.Packages) == 0 {
		b.skipped++
		return nil
	}
	for i, p := range r.Packages {
		if len(b.packages) >= maxExtraPackages {
			b.unknown += len(r.Packages) - i
			break
		}
		pkg, ok := sbomLibrary(p, rel)
		if !ok {
			b.unknown++
			continue
		}
		b.packages = append(b.packages, pkg)
	}
	return nil
}

// Use only library coordinates. OS packages need distro context which may
// belong to a different operating system from the uploaded application.
func sbomLibrary(p formats.Package, rel string) (trivy.Package, bool) {
	var zero trivy.Package
	if p.Version == "" || p.Name == "" || !strings.HasPrefix(p.PURL, "pkg:") {
		return zero, false
	}
	raw, _, _ := strings.Cut(p.PURL, "?")
	raw, _, _ = strings.Cut(raw, "#")
	eco, coord, ok := strings.Cut(raw[4:], "/")
	if !ok {
		return zero, false
	}
	i := strings.LastIndexByte(coord, '@')
	if i <= 0 {
		return zero, false
	}
	version, err := url.PathUnescape(coord[i+1:])
	if err != nil || version != p.Version {
		return zero, false
	}
	name, err := url.PathUnescape(coord[:i])
	if err != nil || strings.ContainsAny(name+version, "\x00\r\n\t ") {
		return zero, false
	}
	switch eco {
	case "maven":
		name = strings.Replace(name, "/", ":", 1)
	case "npm", "pypi", "golang", "cargo", "nuget", "gem", "composer":
	default:
		return zero, false
	}
	if name != p.Name && !strings.HasSuffix(name, "/"+p.Name) && !strings.HasSuffix(name, ":"+p.Name) {
		return zero, false
	}
	return trivy.Package{Name: name, Version: version, Ecosystem: eco, Path: rel}, true
}

func (b *bundledSBOM) supplement(r *formats.Report, extra []trivy.Package, notes, warnings *[]string) ([]trivy.Package, bool) {
	if b.files == 0 {
		return extra, false
	}
	seen := map[[3]string]bool{}
	for _, p := range r.Packages {
		seen[packageKey(p.Ecosystem, p.Name, p.Version)] = true
	}
	for _, p := range extra {
		seen[packageKey(p.Ecosystem, p.Name, p.Version)] = true
	}
	added, duplicates := 0, 0
	for _, p := range b.packages {
		k := packageKey(p.Ecosystem, p.Name, p.Version)
		if seen[k] {
			duplicates++
			continue
		}
		if len(extra) >= maxExtraPackages {
			b.unknown++
			continue
		}
		seen[k] = true
		extra = append(extra, p)
		added++
	}
	if b.files > b.skipped {
		format := "CycloneDX"
		if b.spdx > 0 {
			format = "SPDX"
			if b.files-b.skipped > b.spdx {
				format = "CycloneDX·SPDX"
			}
		}
		*notes = append(*notes, fmt.Sprintf("%s SBOM %d개에서 패키지 %d개를 추가했습니다(중복 %d개 제외). 대조 결과는 파일 분석에서 확인하세요.", format, b.files-b.skipped, added, duplicates))
	}
	if b.skipped+b.unknown > 0 {
		*warnings = append(*warnings, fmt.Sprintf("SBOM 파일 %d개와 구성 요소 %d개를 추가 대조하지 못했습니다. CycloneDX 또는 SPDX 2.x JSON 형식과 크기, 라이브러리 이름·버전·패키지 URL(PURL)을 확인하세요.", b.skipped, b.unknown))
		return extra, true
	}
	return extra, false
}

func packageKey(eco, name, version string) [3]string {
	switch eco {
	case "rust":
		eco = "cargo"
	case "rubygems":
		eco = "gem"
	case "pip":
		eco = "pypi"
	case "gomod", "go":
		eco = "golang"
	}
	return [3]string{eco, name, version}
}

// Trivy rootfs may already have read *.cdx.json, with a generic target
// such as "Node.js" instead of the manifest path.
func (b *bundledSBOM) excludeScanned(r *formats.Report, candidates []trivy.Package) []trivy.Package {
	if len(b.packages) == 0 || len(candidates) == 0 {
		return candidates
	}
	declared := map[[3]string]bool{}
	for _, p := range b.packages {
		declared[packageKey(p.Ecosystem, p.Name, p.Version)] = false
	}
	for _, p := range r.Packages {
		k := packageKey(p.Ecosystem, p.Name, p.Version)
		if _, ok := declared[k]; ok {
			declared[k] = true
		}
	}
	kept := candidates[:0]
	for _, p := range candidates {
		if !declared[packageKey(p.Ecosystem, p.Name, p.Version)] {
			kept = append(kept, p)
		}
	}
	return kept
}
