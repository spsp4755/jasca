package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/spsp4755/jasca/internal/formats"
)

type reviewRules struct {
	BlockedHashes  []string `json:"blocked_hashes,omitempty"`
	ExpectedFiles  []string `json:"expected_files,omitempty"`
	InternalHosts  []string `json:"internal_hosts,omitempty"`
	ReviewLicenses []string `json:"review_licenses,omitempty"`
}

var hashPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
var hostPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
var licenseID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+-]{0,79}$`)

func (r reviewRules) validateRules() string {
	if len(r.BlockedHashes) > 1000 || len(r.ExpectedFiles) > 100 || len(r.InternalHosts) > 100 || len(r.ReviewLicenses) > 100 {
		return "차단 해시는 1,000개, 나머지 목록은 각각 100개까지 등록할 수 있습니다."
	}
	for _, h := range r.BlockedHashes {
		if !hashPattern.MatchString(h) {
			return "차단 해시는 SHA-256 64자리 16진수로 입력하세요."
		}
	}
	seen := map[string]bool{}
	for _, v := range r.ExpectedFiles {
		h, n, _ := strings.Cut(v, " ")
		n = strings.TrimSpace(n)
		if !hashPattern.MatchString(h) || n == "" || len(n) > 255 || strings.ContainsAny(n, "/\\\r\n\x00") || seen[n] {
			return "기준 파일은 한 줄에 SHA-256, 공백, 파일명 순서로 입력하세요. 파일명은 중복할 수 없습니다."
		}
		seen[n] = true
	}
	for _, h := range r.InternalHosts {
		if _, err := netip.ParseAddr(h); err != nil && (len(h) > 253 || !hostPattern.MatchString(h)) {
			return "내부 주소에는 포트나 경로 없이 도메인 또는 IP를 입력하세요."
		}
	}
	for _, l := range r.ReviewLicenses {
		if !licenseID.MatchString(l) {
			return "검토할 라이선스는 한 줄에 식별자 하나씩 입력하세요."
		}
	}
	return ""
}

type evidence struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
}
type scanReview struct {
	Digest         string          `json:"sha256"`
	Files          int             `json:"files"`
	Text           int             `json:"text"`
	Skipped        int             `json:"skipped"`
	Unknown        int             `json:"unknown"`
	Hidden         int             `json:"hidden"`
	State          string          `json:"state"`
	Counts         map[string]int  `json:"counts"`
	Items          []evidence      `json:"items"`
	Coverage       map[string]int  `json:"file_coverage,omitempty"`
	Inventory      *inventoryCheck `json:"inventory,omitempty"`
	paths          map[string]fileState
	bomPaths       map[string]bool
	sources        map[coordinate]string
	rules          reviewRules
	blocked, hosts map[string]bool
	expected       map[string]string
	denied         bool
	secrets        bool
}

func newReview(r reviewRules, secrets bool) *scanReview {
	v := &scanReview{paths: map[string]fileState{}, bomPaths: map[string]bool{}, rules: r, secrets: secrets, Counts: map[string]int{}, Items: []evidence{}, blocked: map[string]bool{}, expected: map[string]string{}, hosts: map[string]bool{}}
	for _, h := range r.BlockedHashes {
		v.blocked[strings.ToLower(h)] = true
	}
	for _, line := range r.ExpectedFiles {
		h, n, _ := strings.Cut(line, " ")
		v.expected[strings.TrimSpace(n)] = strings.ToLower(h)
	}
	for _, host := range r.InternalHosts {
		v.hosts[strings.ToLower(host)] = true
	}
	return v
}

func displayText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return s
}

func (v *scanReview) add(kind, rel string, line int, value, detail string) {
	switch kind {
	case "gap":
		v.mark(rel, partial)
	case "excluded":
		v.mark(rel, excluded)
	case "binary", "plugin", "artifact":
		v.mark(rel, inspected)
	}
	v.Counts[kind]++
	limit := 100
	if kind == "file" || kind == "package" {
		limit = 500
	}
	if v.Counts[kind] > limit {
		v.Hidden++
		return
	}
	v.Items = append(v.Items, evidence{kind, displayText(rel, 512), line, displayText(value, 160), displayText(detail, 256)})
}

func (v *scanReview) hash(ctx context.Context, file, rel string, upload bool) error {
	if !upload {
		v.Files++
		v.paths[rel] = unsupported
		if len(v.blocked) == 0 && v.expected[path.Base(rel)] == "" && v.Files > 500 {
			v.add("file", rel, 0, "", "")
			return nil
		}
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err = io.CopyN(h, f, 1<<20)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	digest := fmt.Sprintf("%x", h.Sum(nil))
	if upload {
		v.Digest = digest
	} else {
		v.add("file", rel, 0, digest, "SHA-256")
	}
	if !upload && digest == v.Digest && v.Files == 1 {
		return nil
	}

	if v.blocked[digest] {
		v.denied = true
		v.add("hash", rel, 0, "차단 해시 일치", digest)
	}
	if expected := v.expected[path.Base(rel)]; expected != "" {
		if expected != digest {
			v.denied = true
			v.add("hash", rel, 0, "기준 파일과 해시 불일치", digest)
		} else {
			v.add("verified", rel, 0, "기준 파일과 해시 일치", digest)
		}
	}
	return nil
}

func (v *scanReview) finish(rep *formats.Report, checks fileChecks, up unpacked, warnings []string, enabled bool) {
	for _, rel := range up.skippedPaths {
		v.mark(rel, failed)
		v.add("gap", rel, 0, "압축 해제 실패", "내부 파일, 해시 및 의존성을 확인하지 못했습니다.")
	}
	v.Skipped = up.skipped + checks.skipped + checks.sbom.skipped
	v.Unknown = checks.unresolved + checks.sbom.unknown
	for _, p := range rep.Packages {
		v.mark(p.Path, inspected)
		source := v.sources[packageKey(p.Ecosystem, p.Name, p.Version)]
		if source == "" {
			source = "scanner"
		}
		v.add("package", p.Path, 0, p.Name+" "+p.Version, p.Ecosystem+" · "+map[string]string{"scanner": "엔진 식별", "manifest": "파일 선언", "inferred": "버전 추정", "sbom": "SBOM 선언"}[source])
	}
	for _, f := range rep.Findings {
		v.mark(f.Location, inspected)
		if f.Kind == "secret" {
			v.add("secret", f.Location, 0, f.RuleID, "Trivy 탐지 · 결과에서 위치를 확인하세요.")
		}
	}
	v.tally()
	switch {
	case !enabled:
		v.State = "disabled"
	case len(rep.Packages) == 0 && !slices.ContainsFunc(rep.Findings, func(f formats.Finding) bool { return f.Kind == "vuln" }):
		v.State = "unknown"
	case v.Coverage["unsupported"] > 0 || len(warnings) > 0 || v.Counts["gap"] > 0 || v.Counts["excluded"] > 0:
		v.State = "partial"
	default:
		v.State = "checked"
	}
}

// Common Trivy exclusion forms: file globs, directories and recursive prefixes.
func skipReview(rel string, dirs, files []string) bool {
	match := func(pattern, value string) bool {
		pattern = strings.TrimPrefix(pattern, "./")
		if strings.HasPrefix(pattern, "**/") {
			for {
				if ok, _ := path.Match(pattern[3:], value); ok {
					return true
				}
				i := strings.IndexByte(value, '/')
				if i < 0 {
					return false
				}
				value = value[i+1:]
			}
		}
		ok, _ := path.Match(pattern, value)
		return ok
	}
	for _, f := range files {
		if match(f, rel) {
			return true
		}
	}
	if len(dirs) > 0 {
		for d := path.Dir(rel); d != "." && d != "/"; d = path.Dir(d) {
			for _, g := range dirs {
				if match(strings.TrimSuffix(g, "/"), d) {
					return true
				}
			}
		}
	}
	return false
}
