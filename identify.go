package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spsp4755/jasca/internal/trivy"
)

// crateRe: the source path a Rust compiler leaves in an executable for every crate that can panic,
// "registry/src/index.crates.io-<hash>/<crate>-<version>/src/…", with either slash. It is matched at each "registry".
var crateRe = regexp.MustCompile(`^registry[/\\]src[/\\][^/\\]{1,80}[/\\]([A-Za-z0-9][A-Za-z0-9_-]{0,63})-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]{1,40})?)[/\\]`)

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
// compiled into it, and well-known JavaScript libraries in a bundled or copied script, by their banner. Paths in
// known are files Trivy already listed packages for (a Rust binary built with cargo-auditable) and are left alone,
// as is everything under node_modules, where each package.json speaks. What a file does not say is not found: a
// crate that never panics, a binary built with trimmed paths, a library whose banner a bundler removed.
func identify(ctx context.Context, root string, known map[string]bool) ([]trivy.Package, error) {
	var pkgs []trivy.Package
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
		eco := "cargo"
		head := make([]byte, 4)
		n, _ := io.ReadFull(f, head)
		isJS := slices.Contains([]string{".js", ".mjs", ".cjs"}, strings.ToLower(filepath.Ext(p)))
		switch {
		case n == 4 && (string(head[:2]) == "MZ" || slices.Contains([]string{"\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe"}, string(head))):
			found, err = crates(ctx, f)
		case isJS && !slices.Contains(strings.Split(rel, "/"), "node_modules"):
			eco = "npm"
			if fi, _ := f.Stat(); fi != nil && fi.Size() <= maxJS {
				var b []byte
				if b, err = io.ReadAll(io.MultiReader(bytes.NewReader(head[:n]), f)); err == nil {
					found = scripts(b)
				}
			}
		}
		for _, nv := range found {
			pkgs = append(pkgs, trivy.Package{Name: nv[0], Version: nv[1], Ecosystem: eco, Path: rel})
		}
		if err == nil {
			err = ctx.Err()
		}
		return err
	})
	return pkgs, err
}

// crates reads an executable for crate source paths and returns each crate and version once, in order of appearance.
func crates(ctx context.Context, r io.Reader) ([][2]string, error) {
	const keep = 512 // longer than any match, so one cut by the end of a block is found in the next
	var out [][2]string
	seen := map[[2]string]bool{}
	br := bufio.NewReaderSize(r, 1<<20)
	buf := make([]byte, 0, 2<<20)
	for {
		n, err := io.ReadFull(br, buf[len(buf):len(buf)+1<<20])
		buf = buf[:len(buf)+n]
		last := err != nil
		for i := 0; ; {
			j := bytes.Index(buf[i:], []byte("registry"))
			if j < 0 || (!last && i+j > len(buf)-keep) {
				break
			}
			i += j
			if m := crateRe.FindSubmatch(buf[i:min(len(buf), i+keep)]); m != nil {
				if nv := [2]string{string(m[1]), string(m[2])}; !seen[nv] {
					seen[nv] = true
					out = append(out, nv)
				}
			}
			i += len("registry")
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
