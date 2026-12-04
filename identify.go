package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/pe"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spsp4755/jasca/internal/trivy"
)

// crateRe: the source path a Rust compiler leaves in an executable for every crate that can panic,
// "registry/src/index.crates.io-<hash>/<crate>-<version>/src/…", with either slash. It is matched at each "registry".
var crateRe = regexp.MustCompile(`^registry[/\\]src[/\\][^/\\]{1,80}[/\\]([A-Za-z0-9][A-Za-z0-9_-]{0,63})-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]{1,40})?)[/\\]`)

// electronRe: the version Electron puts in its user agent, "Chrome/<v> Electron/<v>", which its executable carries.
// Chromium's and Node's flaws in an Electron app are published as advisories of the npm package electron.
var electronRe = regexp.MustCompile(`^Electron/(\d+\.\d+\.\d+)(?:[^0-9.]|$)`)

// nugetAlias: assemblies whose NuGet package has another name. Unlisted, a package is named after its assembly.
var nugetAlias = map[string]string{
	"Microsoft.Web.WebView2.Core": "Microsoft.Web.WebView2", "Microsoft.Web.WebView2.WinForms": "Microsoft.Web.WebView2",
	"Microsoft.Web.WebView2.Wpf": "Microsoft.Web.WebView2", "WebView2Loader": "Microsoft.Web.WebView2",
}

// nugetVersionRe: the package version at the head of a ProductVersion such as "13.0.3+0a2e291c" or "8.0.1".
var nugetVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?`)

// jsLibs: the banner or marker a well-known JavaScript library keeps in the file it ships as, bundled or minified,
// and its npm name. has is a plain string the file must hold before the expression is tried. Only signatures that
// name one library and its version unmistakably are here: a wrong name would report another package's vulnerabilities.
var jsLibs = []struct {
	npm, has string
	re       *regexp.Regexp
}{
	{"jquery", "jQuery", regexp.MustCompile(`(?:/\*! jQuery|jQuery JavaScript Library) v(\d+\.\d+\.\d+)`)},
	{"jquery-ui", "jQuery UI", regexp.MustCompile(`/\*! jQuery UI - v(\d+\.\d+\.\d+)`)},
	{"jquery-validation", "jQuery Validation", regexp.MustCompile(`/\*! jQuery Validation Plugin - v(\d+\.\d+\.\d+)`)},
	{"bootstrap", "Bootstrap v", regexp.MustCompile(`Bootstrap v(\d+\.\d+\.\d+) \(https?://getbootstrap\.com`)},
	{"angular", "AngularJS v", regexp.MustCompile(`@license AngularJS v(\d+\.\d+\.\d+)`)},
	{"vue", "Vue.js v", regexp.MustCompile(`\* Vue\.js v(\d+\.\d+\.\d+)`)},
	{"vue", "* vue v", regexp.MustCompile(`\* vue v(\d+\.\d+\.\d+)`)},
	{"react-dom", `rendererPackageName:"react-dom"`, regexp.MustCompile(`version:"(\d+\.\d+\.\d+)[^"]*",rendererPackageName:"react-dom"`)},
	{"moment", "moment.js", regexp.MustCompile(`//! moment\.js\s+//! version : (\d+\.\d+\.\d+)`)},
	{"axios", "xios v", regexp.MustCompile(`/\*!? ?[Aa]xios v(\d+\.\d+\.\d+)`)},
	{"dompurify", "DOMPurify", regexp.MustCompile(`@license DOMPurify (\d+\.\d+\.\d+)`)},
	{"handlebars", "handlebars v", regexp.MustCompile(`@license\s+handlebars v(\d+\.\d+\.\d+)`)},
	{"underscore", "Underscore.js", regexp.MustCompile(`(?m)^//\s+Underscore\.js (\d+\.\d+\.\d+)\s*$`)},
	{"backbone", "Backbone.js", regexp.MustCompile(`(?m)^//\s+Backbone\.js (\d+\.\d+\.\d+)\s*$`)},
	{"markdown-it", "markdown-it", regexp.MustCompile(`/\*! markdown-it (\d+\.\d+\.\d+) https://github\.com/markdown-it`)},
	{"pdfjs-dist", "pdfjsVersion", regexp.MustCompile(`pdfjsVersion = ['"](\d+\.\d+\.\d+)['"]`)},
	{"pdfjs-dist", "Mozilla Foundation", regexp.MustCompile(`apiVersion:"(\d+\.\d+\.\d+)"`)},
	{"core-js", "zloirock/core-js", regexp.MustCompile(`version:\s*['"](\d+\.\d+\.\d+)['"],\s*mode:`)},
	{"highlight.js", "Highlight.js v", regexp.MustCompile(`Highlight\.js v(\d+\.\d+\.\d+)`)},
	{"chart.js", "Chart.js v", regexp.MustCompile(`Chart\.js v(\d+\.\d+\.\d+)`)},
	{"d3", "d3js.org", regexp.MustCompile(`// https://d3js\.org v(\d+\.\d+\.\d+)`)},
	{"knockout", "Knockout JavaScript library", regexp.MustCompile(`Knockout JavaScript library v(\d+\.\d+\.\d+)`)},
	{"select2", "Select2", regexp.MustCompile(`/\*! Select2 (\d+\.\d+\.\d+)`)},
	{"jszip", "JSZip v", regexp.MustCompile(`JSZip v(\d+\.\d+\.\d+) - A JavaScript class`)},
	{"marked", "a markdown parser", regexp.MustCompile(`marked v(\d+\.\d+\.\d+) - a markdown parser`)},
	{"socket.io-client", "Socket.IO v", regexp.MustCompile(`Socket\.IO v(\d+\.\d+\.\d+)`)},
}

// maxJS: a larger script is not read for banners.
const maxJS = 32 << 20

// identify names components in files Trivy cannot read: the Rust crates of an executable, by the source paths
// compiled into it; Electron, by the user agent its executable carries; the NuGet package of a .NET library, by its
// assembly name and version resource; and well-known JavaScript libraries in a bundled or copied script, by their
// banner. Paths in
// known are files Trivy already listed packages for (a Rust binary built with cargo-auditable) and are left alone,
// as is everything under node_modules, where each package.json speaks. What a file does not say is not found: a
// crate that never panics, a binary built with trimmed paths, a library whose banner a bundler removed.
func identify(ctx context.Context, root string, known map[string]bool) ([]trivy.Package, error) {
	var pkgs []trivy.Package
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel = filepath.ToSlash(rel); known[rel] {
			return ctx.Err()
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		var found [][2]string
		var k string
		head := make([]byte, 4)
		n, _ := io.ReadFull(f, head)
		isJS := slices.Contains([]string{".js", ".mjs", ".cjs"}, strings.ToLower(filepath.Ext(p)))
		switch {
		case n == 4 && (string(head[:2]) == "MZ" || slices.Contains([]string{"\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe"}, string(head))):
			var marks []trivy.Package
			if marks, err = markers(ctx, f); err == nil && string(head[:2]) == "MZ" {
				if nv := dotnetPackage(f, filepath.Dir(p)); nv != nil {
					marks = append(marks, *nv)
				}
			}
			for _, m := range marks {
				if m.Path, k = rel, rel; m.Ecosystem == "nuget" {
					k = path.Dir(rel) // once per folder: the DLLs of one package; a crate in two executables is in both
				}
				if k += "|" + m.Ecosystem + "|" + m.Name + "|" + m.Version; !seen[k] {
					seen[k] = true
					pkgs = append(pkgs, m)
				}
			}
		case isJS && !slices.Contains(strings.Split(rel, "/"), "node_modules"):
			if fi, _ := f.Stat(); fi != nil && fi.Size() <= maxJS {
				var b []byte
				if b, err = io.ReadAll(io.MultiReader(bytes.NewReader(head[:n]), f)); err == nil {
					found = scripts(b)
				}
			}
		}
		for _, nv := range found {
			pkgs = append(pkgs, trivy.Package{Name: nv[0], Version: nv[1], Ecosystem: "npm", Path: rel})
		}
		if err == nil {
			err = ctx.Err()
		}
		return err
	})
	return pkgs, err
}

// markers reads an executable for what names its components: crate source paths (cargo) and Electron's user agent
// (npm electron). Each comes back once, in order of appearance.
func markers(ctx context.Context, r io.Reader) ([]trivy.Package, error) {
	const keep = 512 // longer than any match, so one cut by the end of a block is found in the next
	var out []trivy.Package
	seen := map[trivy.Package]bool{}
	kinds := []struct {
		token string
		re    *regexp.Regexp
		pkg   func(m [][]byte) trivy.Package
	}{
		{"registry", crateRe, func(m [][]byte) trivy.Package {
			return trivy.Package{Ecosystem: "cargo", Name: string(m[1]), Version: string(m[2])}
		}},
		{"Electron/", electronRe, func(m [][]byte) trivy.Package {
			return trivy.Package{Ecosystem: "npm", Name: "electron", Version: string(m[1])}
		}},
	}
	br := bufio.NewReaderSize(r, 1<<20)
	buf := make([]byte, 0, 2<<20)
	for {
		n, err := io.ReadFull(br, buf[len(buf):len(buf)+1<<20])
		buf = buf[:len(buf)+n]
		last := err != nil
		for _, k := range kinds {
			for i := 0; ; {
				j := bytes.Index(buf[i:], []byte(k.token))
				if j < 0 || (!last && i+j > len(buf)-keep) {
					break
				}
				i += j
				if m := k.re.FindSubmatch(buf[i:min(len(buf), i+keep)]); m != nil {
					if p := k.pkg(m); !seen[p] {
						seen[p] = true
						out = append(out, p)
					}
				}
				i += len(k.token)
			}
		}
		if last {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				err = nil
			}
			return out, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		buf = append(buf[:0], buf[len(buf)-keep:]...)
	}
}

// dotnetPackage names the NuGet package a .NET library (or a native DLL listed in nugetAlias) comes from: its assembly
// name and the ProductVersion of its version resource, which NuGet-built assemblies set to the package version. An
// application (.exe) is the product itself, not a package, and a folder with a .deps.json is one Trivy reads.
func dotnetPackage(f *os.File, dir string) *trivy.Package {
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	p, err := openPE(f, fi.Size())
	if err != nil || p.pf.Characteristics&pe.IMAGE_FILE_DLL == 0 {
		return nil
	}
	v, err := p.version()
	if err != nil || v == nil {
		return nil
	}
	name := ""
	if a, err := p.clr(); err == nil && a != nil {
		name = a.name
	} else if alias, ok := nugetAlias[strings.TrimSuffix(v["OriginalFilename"], ".dll")]; ok {
		name = alias
	}
	if alias, ok := nugetAlias[name]; ok {
		name = alias
	}
	ver := nugetVersionRe.FindString(v["ProductVersion"])
	if name == "" || ver == "" {
		return nil
	}
	if deps, _ := filepath.Glob(filepath.Join(dir, "*.deps.json")); len(deps) > 0 {
		return nil
	}
	return &trivy.Package{Ecosystem: "nuget", Name: name, Version: ver}
}

// scripts returns the libraries whose banner b carries, each name and version once.
func scripts(b []byte) [][2]string {
	var out [][2]string
	for _, l := range jsLibs {
		if !bytes.Contains(b, []byte(l.has)) {
			continue
		}
		for _, m := range l.re.FindAllSubmatch(b, -1) {
			if nv := [2]string{l.npm, string(m[1])}; !slices.Contains(out, nv) {
				out = append(out, nv)
			}
		}
	}
	return out
}

// identifiedBy says how pkgs were named, for the scan's note: each kind of marker once, in a fixed order.
func identifiedBy(pkgs []trivy.Package) string {
	var used [4]bool
	for _, p := range pkgs {
		switch {
		case p.Ecosystem == "cargo":
			used[0] = true
		case p.Ecosystem == "npm" && p.Name == "electron":
			used[1] = true
		case p.Ecosystem == "nuget":
			used[2] = true
		default:
			used[3] = true
		}
	}
	var out []string
	for i, s := range []string{"Rust 라이브러리의 소스 경로", "Electron 버전", ".NET 라이브러리의 버전 정보", "JavaScript 라이브러리의 머리말"} {
		if used[i] {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}
