package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPEReader(t *testing.T) {
	open := func(name string) *peFile {
		t.Helper()
		b := fixture(t, name)
		p, err := openPE(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	lib := open("dotnet-lib.dll")
	v, err := lib.version()
	if err != nil || v["ProductVersion"] != "12.0.1+509643a8952ce731e0207710c429ad6e67dc43db" || v["FileVersion"] != "12.0.1.23013" {
		t.Fatalf("version %v %v", v, err)
	}
	if a, err := lib.clr(); err != nil || a == nil || a.name != "Newtonsoft.Json" || len(a.resources) != 0 {
		t.Fatalf("clr %+v %v", a, err)
	}
	a, err := open("dotnet-setup.exe").clr()
	if err != nil || a == nil || a.name != "dotnet-setup" {
		t.Fatalf("clr %+v %v", a, err)
	}
	var names []string
	for _, r := range a.resources {
		names = append(names, r.name)
	}
	if want := []string{"Newtonsoft.Json.dll", "costura.newtonsoft.json.dll.compressed", "readme.txt"}; !slices.Equal(names, want) {
		t.Fatalf("resources %v", names)
	}
	if _, err := openPE(strings.NewReader("MZ not really"), 13); err == nil {
		t.Fatal("a broken PE was read")
	}
}

// A setup program's files: .NET resources (a Costura-compressed one inflated, text left out), a 7z and a cabinet
// appended after the image, and what those hold in turn.
func TestExtractWindowsExecutable(t *testing.T) {
	src, u, err := runExtractAs(t, "dotnet-setup.exe", fixture(t, "dotnet-setup.exe"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	got, lib := tree(t, src), string(fixture(t, "dotnet-lib.dll"))
	for _, k := range []string{"dotnet-setup.exe!/Newtonsoft.Json.dll", "dotnet-setup.exe!/costura.newtonsoft.json.dll"} {
		if got[k] != lib {
			t.Errorf("%s: %d bytes, want the library", k, len(got[k]))
		}
	}
	for _, k := range []string{"dotnet-setup.exe", "dotnet-setup.exe!/appended-8704.7z!/usr/bin/demo", "dotnet-setup.exe!/appended-8938.cab!/small.txt"} {
		if _, ok := got[k]; !ok {
			t.Errorf("%s missing from %v", k, slices.Sorted(func(yield func(string) bool) {
				for k := range got {
					if !yield(k) {
						return
					}
				}
			}))
		}
	}
	if _, ok := got["dotnet-setup.exe!/readme.txt"]; ok {
		t.Error("a text resource was written out")
	}
	if u.skipped != 0 {
		t.Errorf("skipped %d", u.skipped)
	}

	// a 7z signature by chance (wrong CRC) and a cabinet header with impossible fields are not carved
	junk := append([]byte("7z\xbc\xaf\x27\x1c\x00\x04"), make([]byte, 40)...)
	junk = append(junk, append([]byte("MSCF\x00\x00\x00\x00\xff\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00"), make([]byte, 40)...)...)
	if c := carve(bytes.NewReader(junk), 0, int64(len(junk))); len(c) != 0 {
		t.Fatalf("carved %v", c)
	}
}

// pyiArchive is a PyInstaller archive with its cookie: each entry is type, name, data, compressed.
func pyiArchive(entries [][4]string) []byte {
	var data, toc bytes.Buffer
	for _, e := range entries {
		body := []byte(e[2])
		if e[3] == "z" {
			var z bytes.Buffer
			w := zlib.NewWriter(&z)
			w.Write(body)
			w.Close()
			body = z.Bytes()
		}
		name := append([]byte(e[1]), make([]byte, 16-(len(e[1])+18)%16)...)
		h := make([]byte, 18)
		binary.BigEndian.PutUint32(h, uint32(18+len(name)))
		binary.BigEndian.PutUint32(h[4:], uint32(data.Len()))
		binary.BigEndian.PutUint32(h[8:], uint32(len(body)))
		binary.BigEndian.PutUint32(h[12:], uint32(len(e[2])))
		if e[3] == "z" {
			h[16] = 1
		}
		h[17] = e[0][0]
		toc.Write(h)
		toc.Write(name)
		data.Write(body)
	}
	cookie := make([]byte, 88)
	copy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e")
	binary.BigEndian.PutUint32(cookie[8:], uint32(data.Len()+toc.Len()+88))
	binary.BigEndian.PutUint32(cookie[12:], uint32(data.Len()))
	binary.BigEndian.PutUint32(cookie[16:], uint32(toc.Len()))
	binary.BigEndian.PutUint32(cookie[20:], 312)
	copy(cookie[24:], "libpython3.12.so.1.0")
	return slices.Concat(data.Bytes(), toc.Bytes(), cookie)
}

// A PyInstaller program: binaries and data files (where the .dist-info folders are) come out, modules stay in.
func TestExtractPyInstaller(t *testing.T) {
	prog := slices.Concat([]byte("\x7fELF"), make([]byte, 200), pyiArchive([][4]string{
		{"m", "pyimod01_archive", "code", "z"},
		{"o", "pyi-contents-directory _internal", "", ""},
		{"b", "libssl.so.3", "\x7fELF ssl", ""},
		{"x", "requests-2.25.1.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\n", "z"},
		{"z", "PYZ.pyz", "PYZ\x00", ""},
	}), []byte("section headers after the archive"))
	src, u, err := runExtractAs(t, "tool", prog, 1<<20)
	if err != nil || u.skipped != 0 {
		t.Fatal(err, u)
	}
	got := tree(t, src)
	delete(got, "tool")
	want := map[string]string{"tool!/libssl.so.3": "\x7fELF ssl", "tool!/requests-2.25.1.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\n"}
	if len(got) != len(want) || got["tool!/libssl.so.3"] != want["tool!/libssl.so.3"] || got["tool!/requests-2.25.1.dist-info/METADATA"] != want["tool!/requests-2.25.1.dist-info/METADATA"] {
		t.Fatalf("got %q", got)
	}

	// a name that climbs out is refused: the program stays a file and the scan says one archive was not opened
	bad := slices.Concat([]byte("\x7fELF"), pyiArchive([][4]string{{"x", "../evil", "x", ""}}))
	if _, u, err := runExtractAs(t, "tool", bad, 1<<20); err != nil || u.skipped != 1 {
		t.Fatal(err, u)
	}
}

// Damaged executables never stop a scan: 300 random changes to the setup fixture, each unpacked as an upload.
func TestExtractWindowsExecutableDamaged(t *testing.T) {
	orig := fixture(t, "dotnet-setup.exe")
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 300 {
		b := slices.Clone(orig)
		for range 1 + rng.IntN(8) {
			b[rng.IntN(min(len(b), 9000))] = byte(rng.IntN(256))
		}
		if _, _, err := runExtractAs(t, "x.exe", b, 1<<24); err != nil {
			t.Fatalf("mutation %d: %v", i, err)
		}
	}
}

func TestIdentifyWindowsAndElectron(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, body []byte) {
		t.Helper()
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lib := fixture(t, "dotnet-lib.dll")
	write("app/Newtonsoft.Json.dll", lib)
	write("app/copy-of-it.dll", lib) // the same package twice in one folder is listed once
	write("plugin/Newtonsoft.Json.dll", lib)
	write("selfcontained/Newtonsoft.Json.dll", lib) // Trivy reads the .deps.json beside it
	write("selfcontained/app.deps.json", []byte("{}"))
	write("setup.exe", fixture(t, "dotnet-setup.exe")) // an application, not a package
	write("electron/App.exe", []byte("MZ\x90\x00 ... Mozilla/5.0 Chrome/120.0.6099.291 Electron/28.2.3 Safari/537.36 ... Electron/x"))
	crate := `registry\src\index.crates.io-1949cf8c6b5b557f\ring-0.17.14\src\lib.rs`
	write("bin/a.exe", []byte("MZ\x90\x00 "+crate)) // one crate in two executables of one folder: listed for each
	write("bin/b.exe", []byte("MZ\x90\x00 "+crate))
	got, err := identify(context.Background(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, p := range got {
		list = append(list, p.Ecosystem+":"+p.Name+"@"+p.Version+" "+p.Path)
	}
	want := []string{"cargo:ring@0.17.14 bin/a.exe", "cargo:ring@0.17.14 bin/b.exe", "npm:electron@28.2.3 electron/App.exe", "nuget:Newtonsoft.Json@12.0.1 app/Newtonsoft.Json.dll", "nuget:Newtonsoft.Json@12.0.1 plugin/Newtonsoft.Json.dll"}
	slices.Sort(list)
	if !slices.Equal(list, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(list, "\n"), strings.Join(want, "\n"))
	}
	if by := identifiedBy(got); by != "Rust 라이브러리의 소스 경로, Electron 버전, .NET 라이브러리의 버전 정보" {
		t.Fatalf("identified by %q", by)
	}
}
