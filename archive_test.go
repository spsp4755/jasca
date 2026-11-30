package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

type arEnt struct {
	name, body, link string
	typ              byte // tar type; 0 = regular file
	mode             int64
}

func mkTarGz(t *testing.T, gz bool, ents ...arEnt) []byte {
	t.Helper()
	var b bytes.Buffer
	var tw *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&b)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&b)
	}
	for _, e := range ents {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if e.mode != 0 {
			h.Mode = e.mode
		}
		if e.typ != 0 {
			h.Typeflag, h.Linkname, h.Size = e.typ, e.link, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e.body))
	}
	tw.Close()
	if gz {
		zw.Close()
	}
	return b.Bytes()
}

func mkZip(t *testing.T, ents ...arEnt) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range ents {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(0o644)
		if e.mode != 0 {
			h.SetMode(os.FileMode(e.mode))
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	zw.Close()
	return b.Bytes()
}

// runExtract writes archive bytes to a file and extracts them into <tmp>/root/src. It returns the src dir.
func runExtract(t *testing.T, ar []byte, maxBytes int64) (string, error) {
	t.Helper()
	src, _, err := runExtractAs(t, "upload", ar, maxBytes)
	return src, err
}

// runExtractAs is runExtract for an upload the user named name.
func runExtractAs(t *testing.T, name string, ar []byte, maxBytes int64) (string, unpacked, error) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	os.MkdirAll(root, 0o755)
	in := filepath.Join(root, "upload")
	if err := os.WriteFile(in, ar, 0o644); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "src")
	u, err := extractArchive(context.Background(), in, name, src, maxBytes)
	return src, u, err
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "archives", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tree lists the regular files under dir as "path" → content.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		r, _ := filepath.Rel(dir, p)
		m[filepath.ToSlash(r)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func wantArchiveErr(t *testing.T, err error) {
	t.Helper()
	if _, ok := errors.AsType[*archiveError](err); !ok {
		t.Fatalf("want archiveError, got %v", err)
	}
}

func TestExtractRejectsTraversal(t *testing.T) {
	for name, ar := range map[string][]byte{
		"tar":       mkTarGz(t, false, arEnt{name: "ok.txt", body: "x"}, arEnt{name: "a/../../evil.txt", body: "evil"}),
		"zip":       mkZip(t, arEnt{name: "ok.txt", body: "x"}, arEnt{name: "../evil.txt", body: "evil"}),
		"backslash": mkZip(t, arEnt{name: `..\evil.txt`, body: "evil"}),
	} {
		t.Run(name, func(t *testing.T) {
			src, err := runExtract(t, ar, 1<<20)
			wantArchiveErr(t, err)
			if _, err := os.Stat(filepath.Join(filepath.Dir(src), "evil.txt")); err == nil {
				t.Fatal("file written outside the root")
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(src)), "evil.txt")); err == nil {
				t.Fatal("file written outside the root")
			}
		})
	}
}

func TestExtractRejectsAbsolute(t *testing.T) {
	for name, ar := range map[string][]byte{
		"tar":   mkTarGz(t, true, arEnt{name: "/tmp/jasca-evil.txt", body: "evil"}),
		"zip":   mkZip(t, arEnt{name: "/tmp/jasca-evil.txt", body: "evil"}),
		"drive": mkZip(t, arEnt{name: "C:/evil.txt", body: "evil"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runExtract(t, ar, 1<<20)
			wantArchiveErr(t, err)
		})
	}
	if _, err := os.Stat("/tmp/jasca-evil.txt"); err == nil {
		t.Fatal("absolute path was written")
	}
}

// Only a drive letter makes "x:" a path attack; "a:b.txt" is a normal file name on Linux.
func TestExtractAllowsColonNames(t *testing.T) {
	dir, err := runExtract(t, mkZip(t, arEnt{name: "a:b.txt", body: "ok"}, arEnt{name: "1:x", body: "ok"}), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a:b.txt")); err != nil {
		t.Fatal(err)
	}
}

func TestExtractSkipsSymlinkOutside(t *testing.T) {
	ar := mkTarGz(t, true,
		arEnt{name: "link", typ: tar.TypeSymlink, link: "/etc"},
		arEnt{name: "hard", typ: tar.TypeLink, link: "/etc/passwd"},
		arEnt{name: "link/passwd", body: "through the link"}, // would write into /etc if the symlink existed
		arEnt{name: "dir/", typ: tar.TypeDir},
		arEnt{name: "dir/app.js", body: "ok"})
	src, err := runExtract(t, ar, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"link", "hard"} {
		if fi, err := os.Lstat(filepath.Join(src, n)); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("%s created as a symlink", n)
		} else if err == nil && n == "hard" {
			t.Fatal("hardlink created")
		}
	}
	if b, _ := os.ReadFile(filepath.Join(src, "dir/app.js")); string(b) != "ok" {
		t.Fatalf("regular file: %q", b)
	}
	// a zip symlink entry is skipped too
	zb := &bytes.Buffer{}
	zw := zip.NewWriter(zb)
	h := &zip.FileHeader{Name: "zl"}
	h.SetMode(os.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(h)
	w.Write([]byte("/etc"))
	zw.Close()
	src, err = runExtract(t, zb.Bytes(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(src, "zl")); err == nil {
		t.Fatal("zip symlink created")
	}
}

func TestExtractRejectsBomb(t *testing.T) {
	zeros := string(make([]byte, 3<<20))
	zipBomb := mkZip(t, arEnt{name: "zeros.bin", body: zeros})
	if len(zipBomb) > 64<<10 {
		t.Fatalf("test zip is not small: %d", len(zipBomb))
	}
	for name, ar := range map[string][]byte{
		"zip":        zipBomb,
		"tgz":        mkTarGz(t, true, arEnt{name: "zeros.bin", body: zeros}),
		"many small": mkZip(t, arEnt{name: "a", body: zeros[:600<<10]}, arEnt{name: "b", body: zeros[:600<<10]}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runExtract(t, ar, 1<<20)
			wantArchiveErr(t, err)
		})
	}
}

func TestExtractRejectsTooManyEntries(t *testing.T) {
	old := maxExtractEntries
	maxExtractEntries = 5
	t.Cleanup(func() { maxExtractEntries = old })
	var ents []arEnt
	for i := range 6 {
		ents = append(ents, arEnt{name: string(rune('a'+i)) + ".txt", body: "x"})
	}
	for name, ar := range map[string][]byte{"zip": mkZip(t, ents...), "tar": mkTarGz(t, true, ents...)} {
		t.Run(name, func(t *testing.T) {
			_, err := runExtract(t, ar, 1<<20)
			wantArchiveErr(t, err)
		})
	}
	if _, err := runExtract(t, mkZip(t, ents[:5]...), 1<<20); err != nil {
		t.Fatalf("5 entries: %v", err)
	}
}

func TestExtractFormatsAndModes(t *testing.T) {
	ents := []arEnt{{name: "bin/run.sh", body: "#!/bin/sh", mode: 0o4777}, {name: "conf.txt", body: "c", mode: 0o666}}
	for name, ar := range map[string][]byte{
		"zip": mkZip(t, ents...), "tar": mkTarGz(t, false, ents...), "tgz": mkTarGz(t, true, ents...),
	} {
		t.Run(name, func(t *testing.T) {
			src, err := runExtract(t, ar, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			for f, want := range map[string]os.FileMode{"bin/run.sh": 0o755, "conf.txt": 0o644} {
				fi, err := os.Stat(filepath.Join(src, f))
				if err != nil || fi.Mode() != want {
					t.Fatalf("%s: %v %v", f, err, fi)
				}
			}
		})
	}
}

// The demo tree every fixture in testdata/archives holds (see its README): one file, one executable.
func TestExtractMoreFormats(t *testing.T) {
	demo := []arEnt{{name: "usr/share/demo/readme.txt", body: "demo\n"}, {name: "usr/bin/demo", body: "#!/bin/sh\necho demo\n", mode: 0o755}}
	plainTar := mkTarGz(t, false, demo...)
	var xzb, zstb bytes.Buffer
	xw, _ := xz.NewWriter(&xzb)
	xw.Write(plainTar)
	xw.Close()
	zw, _ := zstd.NewWriter(&zstb)
	zw.Write(plainTar)
	zw.Close()
	for name, ar := range map[string][]byte{
		"tar.xz": xzb.Bytes(), "tar.zst": zstb.Bytes(), "tar.bz2": fixture(t, "demo.tar.bz2"), "7z": fixture(t, "demo.7z"),
		"deb": fixture(t, "demo.deb"), "rpm": fixture(t, "demo.rpm"), "rpm zstd": fixture(t, "demo-zstd.rpm"),
	} {
		t.Run(name, func(t *testing.T) {
			src, u, err := runExtractAs(t, "demo."+name, ar, 1<<20)
			if err != nil || u.files != 2 {
				t.Fatalf("%v %+v", err, u)
			}
			if got := tree(t, src); got["usr/share/demo/readme.txt"] != "demo\n" || got["usr/bin/demo"] != "#!/bin/sh\necho demo\n" || len(got) != 2 {
				t.Fatalf("files: %q", got)
			}
			for f, want := range map[string]os.FileMode{"usr/bin/demo": 0o755, "usr/share/demo/readme.txt": 0o644} {
				if fi, _ := os.Stat(filepath.Join(src, f)); fi.Mode() != want {
					t.Errorf("%s: mode %v", f, fi.Mode())
				}
			}
		})
	}
	// a budget and a path check that every format goes through
	for _, f := range []string{"demo.7z", "demo.deb", "demo.rpm"} {
		if _, _, err := runExtractAs(t, f, fixture(t, f), 10); err != errArchiveBomb {
			t.Errorf("%s over the budget: %v", f, err)
		}
	}
	for name, f := range map[string]string{"data encrypted": "demo-enc.7z", "names encrypted": "demo-enc-names.7z"} {
		if _, _, err := runExtractAs(t, f, fixture(t, f), 1<<20); err != errArchiveEncrypted {
			t.Errorf("7z, %s: %v", name, err)
		}
	}
	zb := &bytes.Buffer{}
	zipw := zip.NewWriter(zb)
	w, _ := zipw.CreateHeader(&zip.FileHeader{Name: "secret.txt", Flags: 1})
	w.Write([]byte("x"))
	zipw.Close()
	if _, err := runExtract(t, zb.Bytes(), 1<<20); err != errArchiveEncrypted {
		t.Errorf("encrypted zip: %v", err)
	}
	// a damaged compressed stream is damaged, not a file to scan as it is
	if _, err := runExtract(t, fixture(t, "demo.tar.bz2")[:100], 1<<20); err != errArchiveCorrupt {
		t.Errorf("truncated tar.bz2: %v", err)
	}
}

// Windows installers and cabinets (the fixtures of internal/msi, whose own tests compare every byte).
func TestExtractInstaller(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("internal", "msi", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, want := range map[string]string{"lzx.cab": "sub/nested.txt", "mszip.cab": "sub/nested.txt", "stored.cab": "sub/nested.txt", "fixture.msi": "Fixture/text.txt"} {
		src, u, err := runExtractAs(t, name, read(name), 8<<20)
		if got := tree(t, src); err != nil || u.files < 2 || got[want] == "" {
			t.Errorf("%s: %v %+v, files %v", name, err, u, slices.Sorted(maps.Keys(got)))
		}
		if _, _, err := runExtractAs(t, name, read(name), 100); err != errArchiveBomb {
			t.Errorf("%s over the budget: %v", name, err)
		}
	}
	msi := read("fixture.msi")
	if _, _, err := runExtractAs(t, "setup.msi", msi[:len(msi)/2], 8<<20); err != errArchiveCorrupt {
		t.Errorf("half an installer: %v", err)
	}
	// a compound file that is no installer (an old Word or Excel file) is a file like any other
	doc := fixture(t, "empty.cfb")
	src, u, err := runExtractAs(t, "report.doc", doc, 8<<20)
	if got := tree(t, src); u.files != 1 || got["report.doc"] != string(doc) {
		t.Errorf("a compound file that is no installer: %v %+v", err, u)
	}
}

// mkCpio builds a "new ASCII" cpio archive of regular files.
func mkCpio(ents ...arEnt) []byte {
	var b bytes.Buffer
	for _, e := range append(ents, arEnt{name: "TRAILER!!!"}) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%s\x00", 1, 0o100644, 0, 0, 1, 0, len(e.body), 0, 0, 0, 0, len(e.name)+1, 0, e.name)
		b.Write(make([]byte, (4-b.Len()%4)%4))
		b.WriteString(e.body)
		b.Write(make([]byte, (4-b.Len()%4)%4))
	}
	return b.Bytes()
}

// mkAsar builds an Electron app archive from "dir/file" → content.
func mkAsar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	type node map[string]any
	root, data := node{"files": node{}}, ""
	for _, name := range slices.Sorted(maps.Keys(files)) {
		dir := root["files"].(node)
		parts := strings.Split(name, "/")
		for _, d := range parts[:len(parts)-1] {
			if dir[d] == nil {
				dir[d] = node{"files": node{}}
			}
			dir = dir[d].(node)["files"].(node)
		}
		dir[parts[len(parts)-1]] = node{"size": len(files[name]), "offset": fmt.Sprint(len(data))}
		data += files[name]
	}
	root["files"].(node)["native.node"] = node{"size": 9, "unpacked": true}
	root["files"].(node)["link"] = node{"link": "a.txt"}
	js, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	pad := (4 - len(js)%4) % 4
	h := make([]byte, 16)
	le := binary.LittleEndian
	le.PutUint32(h, 4)
	le.PutUint32(h[4:], uint32(8+len(js)+pad))
	le.PutUint32(h[8:], uint32(4+len(js)+pad))
	le.PutUint32(h[12:], uint32(len(js)))
	return append(append(append(h, js...), make([]byte, pad)...), data...)
}

func TestExtractCpioAndAsar(t *testing.T) {
	src, err := runExtract(t, mkCpio(arEnt{name: "./etc/app.conf", body: "k=v"}, arEnt{name: "/opt/app/run", body: "go"}), 1<<20)
	if got := tree(t, src); err != nil || got["etc/app.conf"] != "k=v" || got["opt/app/run"] != "go" {
		t.Fatalf("cpio: %v %q", err, got)
	}
	if _, err := runExtract(t, mkCpio(arEnt{name: "../evil", body: "x"}), 1<<20); err != errArchivePath {
		t.Fatalf("cpio with ..: %v", err)
	}
	asar := mkAsar(t, map[string]string{"package.json": `{"name":"app"}`, "node_modules/lodash/package.json": `{"name":"lodash","version":"4.17.15"}`})
	src, u, err := runExtractAs(t, "app.asar", asar, 1<<20)
	if got := tree(t, src); err != nil || u.files != 2 || got["node_modules/lodash/package.json"] != `{"name":"lodash","version":"4.17.15"}` || got["package.json"] != `{"name":"app"}` {
		t.Fatalf("asar: %v %+v %q", err, u, got)
	}
	if _, _, err := runExtractAs(t, "app.asar", mkAsar(t, map[string]string{"../evil": "x"}), 1<<20); err != errArchivePath {
		t.Fatalf("asar with ..: %v", err)
	}
	if _, _, err := runExtractAs(t, "app.asar", asar[:len(asar)-10], 1<<20); err != errArchiveCorrupt {
		t.Fatalf("truncated asar: %v", err)
	}
}

// A file that is no archive is the one file to scan, under the name it was uploaded with.
func TestExtractPlainFile(t *testing.T) {
	for name, want := range map[string]string{"package-lock.json": "package-lock.json", "": "upload", `C:\dl\..\go.sum`: "go.sum", "../../evil": "evil", "..": "upload"} {
		src, u, err := runExtractAs(t, name, []byte("\x89PNG\r\n\x1a\nnot an archive at all"), 1<<20)
		if got := tree(t, src); err != nil || u.files != 1 || len(got) != 1 || got[want] == "" {
			t.Errorf("%q: %v %+v %q", name, err, u, got)
		}
	}
	if _, _, err := runExtractAs(t, "big.bin", make([]byte, 2<<20), 1<<20); err != errArchiveBomb {
		t.Fatalf("a plain file over the budget: %v", err)
	}
	// an ELF binary is executable whatever its archive says: Trivy reads only executables as Go binaries
	src, err := runExtract(t, mkZip(t, arEnt{name: "bin/tool", body: "\x7fELF\x02\x01"}, arEnt{name: "bin/notes", body: "ELF"}), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]os.FileMode{"bin/tool": 0o755, "bin/notes": 0o644} {
		if fi, _ := os.Stat(filepath.Join(src, f)); fi.Mode() != want {
			t.Errorf("%s: mode %v", f, fi.Mode())
		}
	}
	// a library JAR on its own stays a JAR; one that carries JARs is unpacked as before
	lib := mkZip(t, arEnt{name: "META-INF/MANIFEST.MF", body: "m"}, arEnt{name: "org/a/A.class", body: "c"})
	src, u, err := runExtractAs(t, "lib-1.0.jar", lib, 1<<20)
	if got := tree(t, src); err != nil || u.jars != 1 || len(got) != 1 || got["lib-1.0.jar"] != string(lib) {
		t.Fatalf("library jar: %v %+v", err, u)
	}
	src, u, err = runExtractAs(t, "app.war", mkZip(t, arEnt{name: "WEB-INF/lib/a.jar", body: string(lib)}, arEnt{name: "index.html", body: "x"}), 1<<20)
	if got := tree(t, src); err != nil || u.jars != 1 || len(got) != 2 || got["WEB-INF/lib/a.jar"] != string(lib) {
		t.Fatalf("war: %v %+v %q", err, u, got)
	}
}

// Archives inside an upload are opened beside themselves; what cannot be opened is counted, not fatal.
func TestExtractNested(t *testing.T) {
	inner := mkTarGz(t, true, arEnt{name: "go.mod", body: "module x"})
	jar := mkZip(t, arEnt{name: "A.class", body: "c"})
	sfx := append([]byte("MZ this program cannot be run in DOS mode"), mkZip(t, arEnt{name: "payload/package-lock.json", body: "{}"})...)
	deep := mkZip(t, arEnt{name: "d4.txt", body: "4"})
	for i := 3; i >= 1; i-- {
		deep = mkZip(t, arEnt{name: fmt.Sprintf("l%d.zip", i), body: string(deep)})
	}
	src, u, err := runExtractAs(t, "bundle.zip", mkZip(t,
		arEnt{name: "dist/src.tar.gz", body: string(inner)},
		arEnt{name: "lib/a.jar", body: string(jar)},
		arEnt{name: "docs/guide.docx", body: string(jar)},
		arEnt{name: "setup.exe", body: string(sfx)},
		arEnt{name: "plain.exe", body: "MZ just a program"},
		arEnt{name: "notes.txt.gz", body: string(gz([]byte("notes")))},
		arEnt{name: "broken.zip", body: string(jar[:len(jar)-8])},
		arEnt{name: "locked.7z", body: string(fixture(t, "demo-enc.7z"))},
		arEnt{name: "l0.zip", body: string(deep)},
	), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got := tree(t, src)
	for f, want := range map[string]string{
		"dist/src.tar.gz!/go.mod":                "module x",
		"dist/src.tar.gz":                        string(inner), // the archive itself stays
		"setup.exe!/payload/package-lock.json":   "{}",
		"setup.exe":                              string(sfx),
		"lib/a.jar":                              string(jar),
		"l0.zip!/l1.zip!/l2.zip!/l3.zip":         string(mkZip(t, arEnt{name: "d4.txt", body: "4"})),
		"plain.exe":                              "MZ just a program",
		"usr/bin/demo":                           "", // nothing of the locked archive
		"lib/a.jar!/A.class":                     "",
		"docs/guide.docx!/A.class":               "",
		"notes.txt.gz!/notes.txt":                "",
		"l0.zip!/l1.zip!/l2.zip!/l3.zip!/d4.txt": "", // deeper than nestDepth
		"broken.zip!/A.class":                    "",
	} {
		if got[f] != want {
			t.Errorf("%s: %q", f, got[f])
		}
	}
	if u.skipped != 2 || u.jars != 1 {
		t.Errorf("skipped (broken.zip, locked.7z) and jars: %+v", u)
	}
	// an archive inside that would blow the budget is left closed, and what it used is given back
	bomb := mkZip(t, arEnt{name: "zeros.bin", body: string(make([]byte, 900<<10))})
	src, u, err = runExtractAs(t, "bundle.zip", mkZip(t, arEnt{name: "a.zip", body: string(bomb)}, arEnt{name: "b.zip", body: string(bomb)},
		arEnt{name: "c.zip", body: string(mkZip(t, arEnt{name: "ok.txt", body: "ok"}))}), 1<<20)
	if got := tree(t, src); err != nil || u.skipped != 1 || got["c.zip!/ok.txt"] != "ok" || len(got) != 5 {
		t.Fatalf("budget inside: %v %+v %d files", err, u, len(got))
	}
}
