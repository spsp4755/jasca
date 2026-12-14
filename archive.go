package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/klauspost/compress/zstd"
	"github.com/spsp4755/jasca/internal/msi"
	"github.com/ulikunitz/xz"
)

// maxExtractEntries caps the entries of an uploaded archive (a var so tests can lower it).
var maxExtractEntries = 200000

// nestDepth: how many archives deep an upload is opened (an installer holding a zip holding a tar.gz).
const nestDepth = 3

// archiveError is a rejected archive. Its text is Korean and shown to the user as the scan error.
type archiveError struct{ msg string }

// driveRe: a Windows drive path ("C:/x", "C:"); "a:b.txt" is an ordinary name.
var driveRe = regexp.MustCompile(`^[A-Za-z]:(/|$)`)

func (e *archiveError) Error() string { return e.msg }

var (
	errArchiveCorrupt   = &archiveError{"압축 파일이 손상되어 풀지 못했습니다."}
	errArchivePath      = &archiveError{"압축 파일에 절대 경로나 '..'로 밖을 가리키는 항목이 있어 거부했습니다."}
	errArchiveBomb      = &archiveError{"압축을 풀면 허용 용량을 넘습니다."}
	errArchiveMany      = &archiveError{"압축 파일의 항목이 너무 많습니다(최대 200,000개)."}
	errArchiveEncrypted = &archiveError{"암호가 걸린 압축 파일은 풀 수 없습니다. 암호 없이 다시 압축해 올리세요."}
	// errNotArchive: not a container this code opens. The file is scanned as it is.
	errNotArchive = errors.New("not an archive")
)

// keepShut: files that are archives and stay closed inside a tree. Trivy opens Java archives itself and needs them
// whole; office documents hold nothing to scan.
var keepShut = append([]string{".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}, javaArchiveExts...)

// unpacked is what extractArchive left in dst.
type unpacked struct {
	skippedPaths []string
	files, jars  int      // regular files, and the Java archives among them
	skipped      int      // archives inside the upload that could not be opened and were left closed
	images       []string // container image tars among the files, left as they are: Trivy reads them as images
}

// extractArchive puts an upload into dst the way Trivy can read it, in Go only. An archive is unpacked: zip (jar,
// nupkg, whl, crx ...), tar and cpio plain or under gzip, bzip2, xz or zstd, 7z, cab, msi, rpm, deb, asar — told
// apart by their first bytes, not the name. Anything else is one file to scan and keeps its name (a lock file, an
// SBOM, an executable). Archives inside are then opened beside themselves, as "<file>!".
// Absolute paths, ".." and anything resolving outside dst are rejected; symlinks, hardlinks and special files
// are skipped; modes become 0644 or 0755. maxBytes bounds the bytes written. The caller removes dst on failure.
func extractArchive(ctx context.Context, archive, name, dst string, maxBytes int64) (unpacked, error) {
	var u unpacked
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return u, err
	}
	if name = path.Base(strings.ReplaceAll(name, `\`, "/")); name == "." || name == "/" || name == ".." {
		name = "upload"
	}
	x := &extractor{ctx: ctx, root: filepath.Clean(dst), budget: &budget{left: maxBytes}}
	err := x.unpack(archive, name)
	if errors.Is(err, errNotArchive) {
		err = x.plain(archive, name)
	}
	if err == nil && imageDir(x.root) {
		// a docker save or OCI layout at the root: trivy fs finds nothing in layer blobs and the scan would look clean
		err = errImageAsSource
	}
	if err == nil {
		err = x.nested(x.root, 1)
	}
	if err != nil {
		return u, err
	}
	for _, p := range x.skippedPaths {
		if rel, e := filepath.Rel(x.root, p); e == nil {
			u.skippedPaths = append(u.skippedPaths, filepath.ToSlash(rel))
		}
	}
	u.skipped, u.images = x.skipped, x.images
	err = filepath.WalkDir(x.root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		u.files++
		if slices.Contains(javaArchiveExts, strings.ToLower(filepath.Ext(p))) {
			u.jars++
		}
		return ctx.Err()
	})
	return u, err
}

// budget is shared by an upload and every archive inside it.
type budget struct {
	skippedPaths []string
	left         int64 // bytes still allowed
	entries      int
	skipped      int
	images       []string
}

type extractor struct {
	ctx   context.Context
	root  string
	inner bool // an archive found inside the upload: the file itself stays where it is
	*budget
}

// unpack opens file, known to the uploader as name, into x.root, or returns errNotArchive.
func (x *extractor) unpack(file, name string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	has := func(magic string) bool { return bytes.HasPrefix(head, []byte(magic)) }
	switch {
	case has("PK\x03\x04") || has("PK\x05\x06"):
		return x.zip(f, size, name)
	case has("\x7fELF") && x.inner: // a PyInstaller program for Linux keeps its archive at its end
		return x.pyinstaller(f, 0, size)
	case has("MZ") || has("Cr24"): // a self-extracting zip, a Chrome extension: a zip behind other bytes
		if !x.inner { // an executable is also scanned as one, so it is kept as a file and opened by nested
			return errNotArchive
		}
		if err := x.zip(f, size, name); err != errArchiveCorrupt {
			return err
		}
		if has("MZ") {
			return x.carried(f, size)
		}
		return errNotArchive
	case has("7z\xbc\xaf\x27\x1c"):
		return x.sevenZip(f, size)
	case has("MSCF"):
		return x.installer(msi.Cab, f, size)
	case has("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
		return x.installer(msi.MSI, f, size)
	case has("\xed\xab\xee\xdb"):
		return x.rpm(f)
	case has("!<arch>\ndebian"):
		return x.deb(f)
	case has("\x04\x00\x00\x00") && strings.EqualFold(filepath.Ext(name), ".asar"):
		return x.asar(f, size)
	}
	r, stop, err := plainReader(f)
	defer stop()
	if err != nil {
		return err
	}
	return x.stream(r)
}

// plain keeps the upload as the one file to scan, under the name it was uploaded with.
func (x *extractor) plain(file, name string) error {
	p, err := x.next(name)
	if err != nil {
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	return x.file(p, 0, f)
}

// nested opens the archives found under dir, each into "<file>!" beside it, nestDepth levels deep. One that cannot
// be opened (damaged, encrypted, over the budget) is left as the file it is and counted: the rest is still scanned.
// A container image tar (an offline bundle carries one beside its scripts) is not opened: unpacked it is layer blobs
// that trivy fs finds nothing in, so it is listed for a pass of its own.
func (x *extractor) nested(dir string, depth int) error {
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && !slices.Contains(keepShut, strings.ToLower(filepath.Ext(p))) {
			found = append(found, p)
		}
		if err == nil {
			err = x.ctx.Err()
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, p := range found {
		if isImageTar(x.ctx, p, x.left) {
			x.images = append(x.images, p)
			continue
		}
		sub := &extractor{ctx: x.ctx, root: p + "!", inner: true, budget: x.budget}
		left := x.left
		err := sub.unpack(p, filepath.Base(p))
		if err == nil && imageDir(sub.root) {
			// shortcut: an image under xz/zstd or in a zip is not told apart before it is unpacked, and is then dropped
			// unscanned; hand it to the image pass too if such bundles turn up.
			err = errNotArchive
		}
		if err == nil && depth < nestDepth {
			err = sub.nested(sub.root, depth+1)
		}
		if err == nil {
			continue
		}
		os.RemoveAll(sub.root)
		if err := x.ctx.Err(); err != nil {
			return err
		}
		if x.left = left; !errors.Is(err, errNotArchive) {
			x.skipped++
			if len(x.skippedPaths) < 100 {
				x.skippedPaths = append(x.skippedPaths, p)
			}
		}
	}
	return nil
}

func (x *extractor) next(name string) (string, error) {
	if x.entries++; x.entries > maxExtractEntries {
		return "", errArchiveMany
	}
	if err := x.ctx.Err(); err != nil {
		return "", err
	}
	name = strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(name, "/") || driveRe.MatchString(name) {
		return "", errArchivePath
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", errArchivePath
		}
	}
	p := filepath.Join(x.root, filepath.FromSlash(name))
	if rel, err := filepath.Rel(x.root, p); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errArchivePath
	}
	return p, nil
}

func (x *extractor) file(p string, mode os.FileMode, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return errArchiveCorrupt
	}
	// Trivy reads a file as a Go or Rust binary only when it is executable or named .exe, and a zip or an installer
	// made on Windows carries no modes: ELF and Mach-O files are executable whatever the archive says.
	head := make([]byte, 4)
	hn, _ := io.ReadFull(r, head)
	head = head[:hn]
	perm := os.FileMode(0o644)
	if mode&0o111 != 0 || slices.Contains([]string{"\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe"}, string(head)) {
		perm = 0o755
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return errArchiveCorrupt
	}
	n, err := io.Copy(f, io.MultiReader(bytes.NewReader(head), io.LimitReader(r, x.left+1-int64(hn))))
	f.Close()
	if x.left -= n; x.left < 0 {
		return errArchiveBomb
	}
	if err != nil {
		if x.ctx.Err() != nil {
			return x.ctx.Err()
		}
		if re, ok := errors.AsType[*sevenzip.ReadError](err); ok && re.Encrypted { // a 7z says so only when read
			return errArchiveEncrypted
		}
		return errArchiveCorrupt
	}
	return nil
}

func (x *extractor) zip(f *os.File, size int64, name string) error {
	if err := zipPrecheck(f, size); err != nil {
		return err
	}
	zr, err := zip.NewReader(f, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) { // insecure names are rejected below, entry by entry
		return errArchiveCorrupt
	}
	if len(zr.File) > maxExtractEntries {
		return errArchiveMany
	}
	// A library JAR uploaded on its own is what Trivy identifies; unpacked it is only classes. One that carries
	// other JARs (a WAR, a Spring Boot JAR) is unpacked as it always was, so its findings keep their paths.
	if isJava := func(n string) bool { return slices.Contains(javaArchiveExts, strings.ToLower(path.Ext(n))) }; isJava(name) &&
		!slices.ContainsFunc(zr.File, func(zf *zip.File) bool { return isJava(zf.Name) }) {
		return errNotArchive
	}
	for _, zf := range zr.File {
		if err := x.zipEntry(zf); err != nil {
			return err
		}
	}
	return nil
}

func (x *extractor) zipEntry(zf *zip.File) error {
	p, err := x.next(zf.Name)
	if err != nil {
		return err
	}
	m := zf.Mode()
	switch {
	case m&os.ModeSymlink != 0:
		return nil
	case m.IsDir() || strings.HasSuffix(zf.Name, "/"):
		if err := os.MkdirAll(p, 0o755); err != nil {
			return errArchiveCorrupt
		}
		return nil
	case !m.IsRegular():
		return nil
	case zf.Flags&1 != 0:
		return errArchiveEncrypted
	}
	rc, err := zf.Open()
	if err != nil {
		return errArchiveCorrupt
	}
	defer rc.Close()
	return x.file(p, m, rc)
}

func (x *extractor) sevenZip(f *os.File, size int64) error {
	zr, err := sevenzip.NewReader(f, size)
	if re, ok := errors.AsType[*sevenzip.ReadError](err); ok && re.Encrypted {
		return errArchiveEncrypted
	}
	if err != nil {
		return errArchiveCorrupt
	}
	if len(zr.File) > maxExtractEntries {
		return errArchiveMany
	}
	for _, zf := range zr.File {
		p, err := x.next(zf.Name)
		if err != nil {
			return err
		}
		m := zf.Mode()
		if m.IsDir() {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return errArchiveCorrupt
			}
			continue
		}
		if !m.IsRegular() {
			continue
		}
		rc, err := zf.Open()
		if re, ok := errors.AsType[*sevenzip.ReadError](err); ok && re.Encrypted {
			return errArchiveEncrypted
		}
		if err != nil {
			return errArchiveCorrupt
		}
		err = x.file(p, m, rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// installer unpacks a Windows Installer package or a cabinet. A compound file that is no installer (.doc, .xls) is
// not an archive.
func (x *extractor) installer(walk func(io.ReaderAt, int64, func(string, io.Reader) error) error, f *os.File, size int64) error {
	files := 0
	err := walk(f, size, func(name string, r io.Reader) error {
		files++
		p, err := x.next(name)
		if err != nil {
			return err
		}
		return x.file(p, 0, r)
	})
	if errors.Is(err, msi.ErrNotMSI) || err == nil && files == 0 { // or one whose cabinets are separate files
		return errNotArchive
	}
	if errors.Is(err, msi.ErrFormat) {
		return errArchiveCorrupt
	}
	return err
}

// plainReader undoes gzip, bzip2, xz or zstd, told apart by the first bytes; anything else is read as it is.
func plainReader(r io.Reader) (*bufio.Reader, func(), error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(6)
	has := func(magic string) bool { return bytes.HasPrefix(head, []byte(magic)) }
	stop := func() {}
	var in io.Reader
	var err error
	switch {
	case has("\x1f\x8b"):
		in, err = gzip.NewReader(br)
	case has("BZh"):
		in = bzip2.NewReader(br)
	case has("\xfd7zXZ\x00"):
		in, err = xz.NewReader(br)
	case has("\x28\xb5\x2f\xfd"):
		var d *zstd.Decoder // 128MB: the window of zstd --ultra -22; a frame may declare gigabytes
		if d, err = zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(128<<20)); err == nil {
			in, stop = d, d.Close
		}
	default:
		return br, stop, nil
	}
	if err != nil {
		return nil, stop, errArchiveCorrupt
	}
	return bufio.NewReaderSize(in, 64<<10), stop, nil
}

// stream unpacks a tar or a cpio; any other bytes are not an archive.
func (x *extractor) stream(r *bufio.Reader) error {
	head, err := r.Peek(512)
	if err != nil && err != io.EOF {
		return errArchiveCorrupt // the compressed stream is damaged
	}
	switch {
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return x.tar(r)
	case bytes.HasPrefix(head, []byte("07070")):
		return x.cpio(r)
	}
	return errNotArchive
}

func (x *extractor) tar(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return errArchiveCorrupt
		}
		p, err := x.next(h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return errArchiveCorrupt
			}
		case tar.TypeReg:
			if err := x.file(p, h.FileInfo().Mode(), tr); err != nil {
				return err
			}
		} // symlinks, hardlinks, devices and fifos are skipped
	}
}

// cpio unpacks the "new ASCII" format, which is what an rpm carries. Its names start at the root ("./usr/bin/x").
func (x *extractor) cpio(r io.Reader) error {
	h := make([]byte, 110)
	for {
		if _, err := io.ReadFull(r, h); err != nil || string(h[:5]) != "07070" {
			return errArchiveCorrupt
		}
		field := func(i int) int64 {
			v, err := strconv.ParseInt(string(h[6+8*i:14+8*i]), 16, 64)
			if err != nil {
				return -1
			}
			return v
		}
		mode, size, nlen := field(1), field(6), field(11)
		if mode < 0 || size < 0 || nlen <= 0 || nlen > 4096 {
			return errArchiveCorrupt
		}
		name := make([]byte, nlen+(4-(110+nlen)%4)%4) // header and name are padded to four bytes together
		if _, err := io.ReadFull(r, name); err != nil {
			return errArchiveCorrupt
		}
		n := strings.TrimRight(string(name[:nlen]), "\x00")
		if n == "TRAILER!!!" {
			return nil
		}
		body := io.LimitReader(r, size)
		if mode&0o170000 == 0o100000 {
			p, err := x.next(strings.TrimLeft(strings.TrimPrefix(n, "./"), "/"))
			if err != nil {
				return err
			}
			if err := x.file(p, os.FileMode(mode&0o777), body); err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, io.MultiReader(body, io.LimitReader(r, (4-size%4)%4))); err != nil {
			return errArchiveCorrupt
		}
	}
}

// rpm: a lead of 96 bytes, the signature header (padded to eight bytes), the header, then a compressed cpio.
func (x *extractor) rpm(f io.Reader) error {
	br := bufio.NewReader(f)
	if _, err := br.Discard(96); err != nil {
		return errArchiveCorrupt
	}
	for i := range 2 {
		h := make([]byte, 16)
		if _, err := io.ReadFull(br, h); err != nil || !bytes.HasPrefix(h, []byte("\x8e\xad\xe8\x01")) {
			return errArchiveCorrupt
		}
		n := int64(binary.BigEndian.Uint32(h[8:]))*16 + int64(binary.BigEndian.Uint32(h[12:]))
		if i == 0 {
			n += (8 - n%8) % 8
		}
		if _, err := io.CopyN(io.Discard, br, n); err != nil {
			return errArchiveCorrupt
		}
	}
	r, stop, err := plainReader(br)
	defer stop()
	if err != nil {
		return err
	}
	if err := x.stream(r); err != errNotArchive {
		return err
	}
	return errArchiveCorrupt // shortcut: an lzma payload (rpm before 2010) is not read, add it when such a package turns up
}

// deb: an ar archive whose data.tar.* member holds the files.
func (x *extractor) deb(f io.Reader) error {
	br := bufio.NewReader(f)
	br.Discard(8)
	h := make([]byte, 60)
	for {
		if _, err := io.ReadFull(br, h); err == io.EOF {
			return nil
		} else if err != nil || string(h[58:]) != "`\n" {
			return errArchiveCorrupt
		}
		size, err := strconv.ParseInt(strings.TrimSpace(string(h[48:58])), 10, 64)
		if err != nil || size < 0 {
			return errArchiveCorrupt
		}
		body := io.LimitReader(br, size)
		if strings.HasPrefix(string(h[:16]), "data.tar") {
			r, stop, err := plainReader(body)
			if err == nil {
				err = x.stream(r)
			}
			stop()
			if err == errNotArchive {
				err = errArchiveCorrupt
			}
			if err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, io.MultiReader(body, io.LimitReader(br, size&1))); err != nil {
			return errArchiveCorrupt
		}
	}
}

// asarNode is an entry of an Electron app archive's index: a directory has files, a file has a size and an offset
// (a decimal string) into the data that follows the index.
type asarNode struct {
	Files    map[string]asarNode
	Size     int64
	Offset   string
	Unpacked bool // kept outside the archive, in app.asar.unpacked
}

// asar unpacks an Electron app archive, where a desktop app keeps its node_modules.
func (x *extractor) asar(f *os.File, size int64) error {
	h := make([]byte, 16) // 4, the index's size with its length fields, its size, the JSON's length
	if _, err := f.ReadAt(h, 0); err != nil {
		return errArchiveCorrupt
	}
	base, jl := 8+int64(binary.LittleEndian.Uint32(h[4:])), int64(binary.LittleEndian.Uint32(h[12:]))
	var root asarNode
	if jl > 256<<20 || 16+jl > base || base > size || json.NewDecoder(io.NewSectionReader(f, 16, jl)).Decode(&root) != nil {
		return errArchiveCorrupt
	}
	var walk func(dir string, files map[string]asarNode) error
	walk = func(dir string, files map[string]asarNode) error {
		for name, n := range files {
			if name = dir + name; n.Files != nil {
				if err := walk(name+"/", n.Files); err != nil {
					return err
				}
				continue
			}
			off, err := strconv.ParseInt(n.Offset, 10, 64)
			if n.Unpacked || n.Offset == "" { // a link has neither
				continue
			}
			if err != nil || off < 0 || n.Size < 0 || off > size-base || n.Size > size-base-off {
				return errArchiveCorrupt
			}
			p, err := x.next(name)
			if err != nil {
				return err
			}
			if err := x.file(p, 0, io.NewSectionReader(f, base+off, n.Size)); err != nil {
				return err
			}
		}
		return nil
	}
	return walk("", root.Files)
}

var (
	errImageAsSource = &archiveError{"컨테이너 이미지 tar로 보입니다. 파일 종류를 '컨테이너 이미지'로 골라 다시 올리세요."}
	javaArchiveExts  = []string{".jar", ".war", ".ear", ".par"} // what Trivy's jar analyser opens
)

// imageDir: dir is an unpacked docker save archive or OCI layout.
func imageDir(dir string) bool {
	if _, e := os.Stat(filepath.Join(dir, "oci-layout")); e == nil {
		if _, e := os.Stat(filepath.Join(dir, "index.json")); e == nil {
			return true
		}
	}
	f, err := os.Open(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	return dockerManifest(b)
}

// dockerManifest: b is the manifest.json of a docker save archive, [{"Config": "x.json", "Layers": ["y/layer.tar"]}].
// A web app's manifest.json is an object, or lists other things.
func dockerManifest(b []byte) bool {
	var m []struct {
		Config string
		Layers []string
	}
	return json.Unmarshal(b, &m) == nil && len(m) > 0 && m[0].Config != "" && len(m[0].Layers) > 0
}

// isImageTar: the file is a tar or tar.gz with a docker save manifest or an OCI layout marker at its root. A tar.gz
// is inflated to look, for at most max bytes: one that is larger is not recognized.
func isImageTar(ctx context.Context, name string, max int64) bool {
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	var r io.Reader = f // a plain tar is read by seeking from header to header
	magic := make([]byte, 2)
	if n, _ := f.ReadAt(magic, 0); n == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		if r, err = gzip.NewReader(f); err != nil {
			return false
		}
		r = io.LimitReader(r, max)
	}
	tr := tar.NewReader(r)
	for ctx.Err() == nil {
		h, err := tr.Next()
		if err != nil {
			return false
		}
		switch path.Clean(h.Name) {
		case "oci-layout":
			return true
		case "manifest.json":
			if b, _ := io.ReadAll(io.LimitReader(tr, 1<<20)); dockerManifest(b) {
				return true
			}
		}
	}
	return false
}

// zipPrecheck enforces maxExtractEntries before zip.NewReader, which keeps a *zip.File (~230 bytes) for every
// central-directory record and reads records until a bad one, whatever count the end record declares. So it
// checks the declared count (zip64 too) and then counts the records the way zip.NewReader will find them, by
// streaming them from both directory starts it may use.
func zipPrecheck(r io.ReaderAt, size int64) error {
	le := binary.LittleEndian
	tail := make([]byte, min(size, 22+65535))
	tailAt := size - int64(len(tail))
	if _, err := r.ReadAt(tail, tailAt); err != nil && err != io.EOF {
		return errArchiveCorrupt
	}
	i := len(tail) - 22 // the last end signature whose comment fits, as zip.NewReader picks it
	for ; i >= 0; i-- {
		if string(tail[i:i+4]) == "PK\x05\x06" && i+22+int(le.Uint16(tail[i+20:])) <= len(tail) {
			break
		}
	}
	if i < 0 {
		return errArchiveCorrupt
	}
	end := tail[i : i+22]
	endAt := tailAt + int64(i)
	records, dirSize, dirOff := uint64(le.Uint16(end[10:])), uint64(le.Uint32(end[12:])), uint64(le.Uint32(end[16:]))
	// zip64 when a field is saturated (dirSize 0xFFFF too, as zip.NewReader checks it) and a locator is present
	loc, rec := make([]byte, 20), make([]byte, 56)
	if (records == 0xFFFF || dirSize == 0xFFFF || dirSize == 0xFFFFFFFF || dirOff == 0xFFFFFFFF) && endAt >= 20 {
		if _, err := r.ReadAt(loc, endAt-20); err == nil && le.Uint32(loc) == 0x07064b50 && le.Uint32(loc[16:]) == 1 {
			at := le.Uint64(loc[8:])
			if at > uint64(size) {
				return errArchiveCorrupt
			}
			if _, err := r.ReadAt(rec, int64(at)); err != nil || le.Uint32(rec) != 0x06064b50 {
				return errArchiveCorrupt
			}
			records, dirSize, dirOff, endAt = le.Uint64(rec[32:]), le.Uint64(rec[40:]), le.Uint64(rec[48:]), int64(at)
		}
	}
	if dirOff > uint64(size) {
		return errArchiveCorrupt
	}
	if records > uint64(maxExtractEntries) || dirSize > 256<<20 {
		return errArchiveMany
	}
	for _, start := range []int64{int64(dirOff), endAt - int64(dirSize)} { // as written, and after a prepended stub
		if start < 0 || start >= size {
			continue
		}
		br := bufio.NewReaderSize(io.NewSectionReader(r, start, size-start), 64<<10)
		h := make([]byte, 46)
		for n := 0; ; {
			if _, err := io.ReadFull(br, h); err != nil || le.Uint32(h) != 0x02014b50 {
				break
			}
			if n++; n > maxExtractEntries {
				return errArchiveMany
			}
			if _, err := br.Discard(int(le.Uint16(h[28:])) + int(le.Uint16(h[30:])) + int(le.Uint16(h[32:]))); err != nil {
				break
			}
		}
	}
	return nil
}

// carried writes out the files a Windows executable carries, or returns errNotArchive: the embedded resources of a
// .NET assembly (a setup program that holds its files as resources; Costura's ".compressed" DLLs), Win32 resources
// (a Squirrel installer's package), and a 7z or cabinet appended after the image or stored inside the data appended
// to it (a 7z self-extractor, a WiX bundle, an installer that stores its package uncompressed). Only what can be
// scanned further is written: executables and archives, not icons, strings or text.
func (x *extractor) carried(f *os.File, size int64) error {
	p, err := openPE(f, size)
	if err != nil {
		return errNotArchive
	}
	type payload struct {
		name string
		r    io.Reader
	}
	var out []payload
	add := func(name string, r *io.SectionReader) {
		head := make([]byte, 8)
		n, _ := r.ReadAt(head, 0)
		if strings.HasSuffix(strings.ToLower(name), ".compressed") { // Costura.Fody: a deflate stream
			name = name[:len(name)-len(".compressed")]
			out = append(out, payload{name, flate.NewReader(r)})
			return
		}
		if ext, ok := carriedExt(head[:n]); ok {
			if path.Ext(name) == "" {
				name += ext
			}
			out = append(out, payload{name, r})
		}
	}
	if a, err := p.clr(); err == nil && a != nil {
		for _, r := range a.resources {
			if err := func() (err error) { defer guard(&err); add(safeName(r.name), p.section(r.rva, r.size)); return nil }(); err != nil {
				return errNotArchive
			}
		}
	}
	if res, err := p.resources(); err == nil {
		for _, r := range res {
			if r.typ == "ICON" || r.typ == "VERSION" || r.typ == "MANIFEST" || r.size < 64 {
				continue
			}
			func() { defer guard(&err); add(safeName("rsrc-"+r.typ+"-"+r.name), p.section(r.rva, r.size)) }()
		}
	}
	start, end := p.overlay()
	for _, c := range carve(f, start, end) {
		add(fmt.Sprintf("appended-%d", c[0]), io.NewSectionReader(f, c[0], c[1]))
	}
	if len(out) == 0 {
		return x.pyinstaller(f, start, end)
	}
	for _, c := range out {
		p, err := x.next(c.name)
		if err != nil {
			return err
		}
		if err := x.file(p, 0, c.r); err != nil {
			return err
		}
	}
	return nil
}

// carriedExt: the extension of a payload worth writing out, by its first bytes.
func carriedExt(head []byte) (string, bool) {
	for _, m := range []struct{ magic, ext string }{{"MZ", ".exe"}, {"PK\x03\x04", ".zip"}, {"7z\xbc\xaf\x27\x1c", ".7z"},
		{"MSCF", ".cab"}, {"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ".msi"}, {"\x1f\x8b", ".gz"}, {"\x7fELF", ""}} {
		if bytes.HasPrefix(head, []byte(m.magic)) {
			return m.ext, true
		}
	}
	return "", false
}

// safeName keeps a name read from a file to one path segment.
func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r < ' ' {
			return '_'
		}
		return r
	}, s)
	if s == "" || s == "." || s == ".." {
		return "resource"
	}
	return s
}

// carve finds 7z archives and cabinets in f between start and end, each as its offset and length. Both formats say
// how long they are; a 7z's start header also carries a CRC, a cabinet's header fixed fields, so a match by chance
// inside compressed data is not taken.
func carve(f io.ReaderAt, start, end int64) [][2]int64 {
	var out [][2]int64
	const block, keep = 1 << 20, 32
	buf := make([]byte, block+keep)
	for pos := start; pos < end && len(out) < 16; {
		n, _ := f.ReadAt(buf[:min(int64(len(buf)), end-pos)], pos)
		if n == 0 {
			break
		}
		b := buf[:n]
		next := pos + int64(max(n-keep, 1))
		for i := 0; i+32 <= len(b); {
			j7 := bytes.Index(b[i:], []byte("7z\xbc\xaf\x27\x1c"))
			jc := bytes.Index(b[i:], []byte("MSCF\x00\x00\x00\x00"))
			j := j7
			if j < 0 || (jc >= 0 && jc < j) {
				j = jc
			}
			if j < 0 {
				break
			}
			i += j
			if i+32 > len(b) {
				break
			}
			h, at := b[i:i+32], pos+int64(i)
			var length int64
			if h[0] == '7' {
				if crc32.ChecksumIEEE(h[12:32]) == binary.LittleEndian.Uint32(h[8:]) {
					o, s := binary.LittleEndian.Uint64(h[12:]), binary.LittleEndian.Uint64(h[20:])
					if o < 1<<40 && s < 1<<32 {
						length = 32 + int64(o) + int64(s)
					}
				}
			} else if h[24] == 3 && h[25] == 1 && binary.LittleEndian.Uint32(h[12:]) == 0 {
				if c, fo := binary.LittleEndian.Uint32(h[8:]), binary.LittleEndian.Uint32(h[16:]); fo < c {
					length = int64(c)
				}
			}
			if length > 0 && at+length <= end {
				out = append(out, [2]int64{at, length})
				next = at + length
				break
			}
			i++
		}
		pos = next
	}
	return out
}

// pyinstaller writes out the files a PyInstaller program carries in the archive appended to it: the shared libraries
// and the data files, which include the .dist-info folders Trivy reads Python packages from. The modules themselves
// (the PYZ archive, compiled scripts) are code without names or versions and stay closed.
func (x *extractor) pyinstaller(f *os.File, start, end int64) error {
	const magic = "MEI\x0c\x0b\x0a\x0b\x0e"
	from := max(start, end-64<<10)
	tail := make([]byte, end-from)
	if _, err := f.ReadAt(tail, from); err != nil {
		return errNotArchive
	}
	i := bytes.LastIndex(tail, []byte(magic))
	if i < 0 || len(tail)-i < 24 {
		return errNotArchive
	}
	c, at := tail[i:], from+int64(i)
	size, tocOff, tocLen := int64(binary.BigEndian.Uint32(c[8:])), int64(binary.BigEndian.Uint32(c[12:])), int64(binary.BigEndian.Uint32(c[16:]))
	cookie := int64(88) // PyInstaller 2.1 and later: the cookie ends with the Python library's name
	if len(c) < 88 {
		cookie = 24
	}
	pkg := at + cookie - size
	if pkg < 0 || tocOff < 0 || tocLen <= 0 || tocLen > 64<<20 || tocOff+tocLen > size {
		return errNotArchive
	}
	toc := make([]byte, tocLen)
	if _, err := f.ReadAt(toc, pkg+tocOff); err != nil {
		return errNotArchive
	}
	files := 0
	for len(toc) >= 18 {
		n := int(binary.BigEndian.Uint32(toc))
		if n < 18 || n > len(toc) {
			return errArchiveCorrupt
		}
		e := toc[:n]
		toc = toc[n:]
		pos, clen, ulen := int64(binary.BigEndian.Uint32(e[4:])), int64(binary.BigEndian.Uint32(e[8:])), int64(binary.BigEndian.Uint32(e[12:]))
		name, _, _ := bytes.Cut(e[18:], []byte{0})
		if e[17] != 'b' && e[17] != 'x' { // binaries and data; not options, PYZ, scripts, modules, dependencies
			continue
		}
		if pos+clen > size {
			return errArchiveCorrupt
		}
		var r io.Reader = io.NewSectionReader(f, pkg+pos, clen)
		if e[16] == 1 {
			zr, err := zlib.NewReader(r)
			if err != nil {
				return errArchiveCorrupt
			}
			r = io.LimitReader(zr, ulen)
		}
		p, err := x.next(string(name))
		if err != nil {
			return err
		}
		if err := x.file(p, 0, r); err != nil {
			return err
		}
		files++
	}
	if files == 0 {
		return errNotArchive
	}
	return nil
}
