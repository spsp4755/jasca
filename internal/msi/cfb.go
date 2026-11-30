// Package msi reads the files out of Windows Installer packages (.msi) and cabinets (.cab), in Go only.
package msi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	ErrNotMSI = errors.New("msi: a compound file without an installer database")
	ErrFormat = errors.New("msi: damaged or unsupported file")
)

var le = binary.LittleEndian

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, a...))
}

// guard turns a panic of the parsers (an index past the end of a damaged file, a failed read) into ErrFormat.
// It is deferred only around parsing, never around the caller's callback.
func guard(err *error) {
	if r := recover(); r != nil {
		*err = bad("%v", r)
	}
}

const (
	cfbFree    = 0xFFFFFFFC // this and above: not a sector number (DIFAT, FAT, end of chain, free)
	cfbCutoff  = 4096       // streams below this size live in the mini stream
	cfbMini    = 64
	maxTable   = 64 << 20 // one table stream held in memory
	cfbDirSize = 128
)

// cfb is a Compound File Binary (OLE2) container. The streams of an installer are all children of the root, so
// the directory is kept as a flat list.
type cfb struct {
	r       io.ReaderAt
	size    int64
	sec     int64 // sector size
	fat     []uint32
	minifat []uint32
	mini    *chain // the mini stream: the root entry's chain
	streams []stream
}

type stream struct {
	name  []uint16
	start uint32
	size  int64
}

func openCFB(r io.ReaderAt, size int64) (c *cfb, err error) {
	defer guard(&err)
	h := make([]byte, 512)
	if _, err := r.ReadAt(h, 0); err != nil || !bytes.Equal(h[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return nil, bad("not a compound file")
	}
	shift := le.Uint16(h[30:])
	if (shift != 9 && shift != 12) || le.Uint32(h[56:]) != cfbCutoff {
		return nil, bad("compound file header")
	}
	c = &cfb{r: r, size: size, sec: 1 << shift}
	nsec := size / c.sec // what the file can hold bounds every list and chain below
	per := c.sec / 4
	var fatSecs []uint32
	add := func(b []byte) {
		for i := 0; i+4 <= len(b); i += 4 {
			if s := le.Uint32(b[i:]); s < cfbFree {
				if fatSecs = append(fatSecs, s); int64(len(fatSecs)) > nsec/per+1 {
					panic("FAT larger than the file")
				}
			}
		}
	}
	add(h[76:])
	for next, n := le.Uint32(h[68:]), int64(0); next < cfbFree; n++ {
		if n > nsec {
			panic("DIFAT loop")
		}
		b := c.sector(next)
		add(b[:len(b)-4])
		next = le.Uint32(b[len(b)-4:])
	}
	for _, s := range fatSecs {
		b := c.sector(s)
		for i := 0; i < len(b); i += 4 {
			c.fat = append(c.fat, le.Uint32(b[i:]))
		}
	}
	for _, s := range c.chain(le.Uint32(h[60:])) {
		b := c.sector(s)
		for i := 0; i < len(b); i += 4 {
			c.minifat = append(c.minifat, le.Uint32(b[i:]))
		}
	}
	for _, s := range c.chain(le.Uint32(h[48:])) {
		b := c.sector(s)
		for ; len(b) >= cfbDirSize; b = b[cfbDirSize:] {
			st := stream{start: le.Uint32(b[116:]), size: int64(le.Uint64(b[120:]))}
			if shift == 9 { // version 3 leaves the high half of the size undefined
				st.size &= 0xFFFFFFFF
			}
			if n := int(le.Uint16(b[64:])); n >= 2 && n <= 64 {
				st.name = make([]uint16, n/2-1)
				for i := range st.name {
					st.name[i] = le.Uint16(b[2*i:])
				}
			}
			switch b[66] {
			case 5:
				c.mini = &chain{c, c.chain(st.start), st.size}
			case 2:
				c.streams = append(c.streams, st)
			}
		}
	}
	return c, nil
}

func (c *cfb) sector(n uint32) []byte {
	b := make([]byte, c.sec)
	if m, err := c.r.ReadAt(b, (int64(n)+1)*c.sec); err != nil && (err != io.EOF || m == 0) { // the last sector may be cut short
		panic(err)
	}
	return b
}

// chain lists the sectors of a stream. A sector outside the FAT panics (see guard).
func (c *cfb) chain(start uint32) []uint32 {
	var out []uint32
	for s := start; s < cfbFree; s = c.fat[s] {
		if out = append(out, s); len(out) > len(c.fat) {
			panic("FAT loop")
		}
	}
	return out
}

// open returns the content of a stream: read in place for the large ones, a copy of the small ones.
func (c *cfb) open(st stream) (r io.ReaderAt, err error) {
	defer guard(&err)
	if st.size < 0 || st.size > c.size {
		return nil, bad("stream larger than the file")
	}
	if st.size >= cfbCutoff {
		return &chain{c, c.chain(st.start), st.size}, nil
	}
	if c.mini == nil {
		return nil, bad("no mini stream")
	}
	b := make([]byte, 0, cfbCutoff+cfbMini)
	for s := st.start; int64(len(b)) < st.size; s = c.minifat[s] { // ends within 64 steps or panics
		b = b[:len(b)+cfbMini]
		if _, err := c.mini.ReadAt(b[len(b)-cfbMini:], int64(s)*cfbMini); err != nil && err != io.EOF {
			return nil, bad("mini stream: %v", err)
		}
	}
	return bytes.NewReader(b[:st.size]), nil
}

// readAll is open for a stream that is parsed in memory.
func (c *cfb) readAll(st stream) []byte {
	if st.size > maxTable {
		panic("table stream too large")
	}
	r, err := c.open(st)
	if err != nil {
		panic(err)
	}
	b := make([]byte, st.size)
	if _, err := r.ReadAt(b, 0); err != nil && err != io.EOF {
		panic(err)
	}
	return b
}

// chain reads a stream laid out in sectors as one io.ReaderAt.
type chain struct {
	c    *cfb
	secs []uint32
	size int64
}

func (s *chain) ReadAt(p []byte, off int64) (n int, err error) {
	sec := s.c.sec
	for len(p) > 0 {
		if off >= s.size {
			return n, io.EOF
		}
		i, in := off/sec, off%sec
		if i >= int64(len(s.secs)) {
			return n, io.ErrUnexpectedEOF
		}
		run := sec - in
		for j := i; run < int64(len(p)) && j+1 < int64(len(s.secs)) && s.secs[j+1] == s.secs[j]+1; j++ {
			run += sec // neighbouring sectors go in one read
		}
		run = min(run, int64(len(p)), s.size-off)
		m, err := s.c.r.ReadAt(p[:run], (int64(s.secs[i])+1)*sec+in)
		n, off, p = n+m, off+int64(m), p[m:]
		if int64(m) < run {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}
	}
	return n, nil
}
