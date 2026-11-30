package msi

import (
	"bufio"
	"bytes"
	"compress/flate"
	"io"
	"sort"
	"strings"
)

// Cab calls fn for every file of the cabinet r, folder by folder, with the name as stored (backslashes turned
// into slashes). See MSI for what fn may do and what the names may be.
func Cab(r io.ReaderAt, size int64, fn func(name string, rd io.Reader) error) error {
	return walkCab(r, size, func(n string) string { return n }, fn)
}

type cabFolder struct {
	off    int64
	blocks int
	comp   uint16 // 0 none, 1 MSZIP, 2 Quantum, 3 LZX with the window bits in the high byte
}

type cabFile struct {
	name      string
	off, size int64 // in the folder's uncompressed stream
	folder    int
}

type cabinet struct {
	folders  []cabFolder
	files    []cabFile
	dataResv int // reserved bytes in front of every data block
}

// take reads exactly n bytes or panics (see guard).
func take(r io.Reader, n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		panic(err)
	}
	return b
}

func cstr(r *bufio.Reader) []byte {
	b, err := r.ReadBytes(0)
	if err != nil || len(b) > 1024 {
		panic("cabinet string")
	}
	return b[:len(b)-1]
}

func readCabinet(r io.ReaderAt, size int64) (c *cabinet, err error) {
	defer guard(&err)
	br := bufio.NewReader(io.NewSectionReader(r, 0, size))
	h := take(br, 36)
	if string(h[:4]) != "MSCF" {
		return nil, bad("not a cabinet")
	}
	c = &cabinet{}
	filesAt, nFolders, nFiles, flags := int64(le.Uint32(h[16:])), int(le.Uint16(h[26:])), int(le.Uint16(h[28:])), le.Uint16(h[30:])
	folderResv := 0
	if flags&4 != 0 {
		b := take(br, 4)
		folderResv, c.dataResv = int(b[2]), int(b[3])
		take(br, int(le.Uint16(b)))
	}
	for range 2 * (flags&1 + flags>>1&1) { // names of the previous and the next cabinet and their disks
		cstr(br)
	}
	for range nFolders {
		b := take(br, 8+folderResv)
		c.folders = append(c.folders, cabFolder{int64(le.Uint32(b)), int(le.Uint16(b[4:])), le.Uint16(b[6:])})
	}
	br = bufio.NewReader(io.NewSectionReader(r, filesAt, size-filesAt))
	for range nFiles {
		b := take(br, 16)
		f := cabFile{size: int64(le.Uint32(b)), off: int64(le.Uint32(b[4:])), folder: int(le.Uint16(b[8:]))}
		f.name = strings.ReplaceAll(text(cstr(br)), `\`, "/")
		if f.folder >= 0xFFFD {
			return nil, bad("a file continues in another cabinet")
		}
		if f.folder >= nFolders {
			return nil, bad("file in a folder that does not exist")
		}
		c.files = append(c.files, f)
	}
	sort.SliceStable(c.files, func(i, j int) bool {
		a, b := c.files[i], c.files[j]
		return a.folder < b.folder || (a.folder == b.folder && a.off < b.off)
	})
	return c, nil
}

func walkCab(r io.ReaderAt, size int64, rename func(string) string, fn func(name string, rd io.Reader) error) error {
	c, err := readCabinet(r, size)
	if err != nil {
		return err
	}
	var fr *folderReader
	cur := -1
	for _, f := range c.files {
		// a file that starts before the previous one ended (packers store identical files once) is decoded again
		// from the start of the folder
		if f.folder != cur || f.off < fr.pos {
			cur = f.folder
			if fr, err = c.open(r, size, c.folders[cur]); err != nil {
				return err
			}
		}
		if _, err := io.CopyN(io.Discard, fr, f.off-fr.pos); err != nil {
			return err
		}
		lr := &io.LimitedReader{R: fr, N: f.size}
		if err := fn(rename(f.name), lr); err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, lr); err != nil {
			return err
		}
	}
	return nil
}

// folderReader is the uncompressed stream of one folder, decoded a data block at a time.
type folderReader struct {
	br     *bufio.Reader
	blocks int
	resv   int
	comp   uint16
	lzx    *lzx
	fl     io.Reader // MSZIP: one deflate stream per block, the previous block is its dictionary
	dict   []byte
	in     []byte
	out    []byte
	buf    []byte // the unread part of the decoded block
	pos    int64  // bytes handed out
	err    error
}

func (c *cabinet) open(r io.ReaderAt, size int64, f cabFolder) (*folderReader, error) {
	fr := &folderReader{br: bufio.NewReaderSize(io.NewSectionReader(r, f.off, size-f.off), 1<<16), blocks: f.blocks,
		resv: c.dataResv, comp: f.comp & 0xf, in: make([]byte, 1<<16), out: make([]byte, lzxFrame)}
	switch fr.comp {
	case 0:
	case 1:
		fr.fl = flate.NewReader(bytes.NewReader(nil))
	case 3:
		bits := int(f.comp >> 8 & 0x1f)
		if bits < 15 || bits > 21 {
			return nil, bad("LZX window of %d bits", bits)
		}
		fr.lzx = newLZX(bits)
	default:
		return nil, bad("compression method %d", fr.comp)
	}
	return fr, nil
}

func (f *folderReader) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		if f.err == nil {
			f.err = f.fill()
		}
		if f.err != nil {
			return 0, f.err
		}
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	f.pos += int64(n)
	return n, nil
}

func (f *folderReader) fill() (err error) {
	defer guard(&err)
	if f.blocks == 0 {
		return bad("a file runs past the end of its folder")
	}
	f.blocks--
	h := take(f.br, 8+f.resv) // checksum (not verified: 0 means none and extraction tools ignore it), sizes, reserved
	in := f.in[:le.Uint16(h[4:])]
	nOut := int(le.Uint16(h[6:]))
	if _, err := io.ReadFull(f.br, in); err != nil {
		return bad("data block: %v", err)
	}
	if f.comp == 0 {
		f.buf = in
		return nil
	}
	if nOut == 0 || nOut > lzxFrame { // 0: the block continues in another cabinet
		return bad("data block of %d bytes", nOut)
	}
	out := f.out[:nOut]
	if f.comp == 3 {
		f.lzx.frame(in, out)
	} else {
		if len(in) < 2 || in[0] != 'C' || in[1] != 'K' {
			return bad("MSZIP block signature")
		}
		if err := f.fl.(flate.Resetter).Reset(bytes.NewReader(in[2:]), f.dict); err != nil {
			return err
		}
		if _, err := io.ReadFull(f.fl, out); err != nil {
			return bad("MSZIP: %v", err)
		}
		f.dict = append(f.dict[:0], out...)
	}
	f.buf = out
	return nil
}
