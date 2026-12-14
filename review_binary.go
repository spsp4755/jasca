package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
)

// Read only bounded header, load command and string table ranges. Never load
// a library or use a SONAME/ABI number as a package release version.
func readRange(r io.ReaderAt, off, n uint64) []byte {
	if n > 4<<20 || off > 1<<40 {
		return nil
	}
	b := make([]byte, n)
	if _, err := r.ReadAt(b, int64(off)); err != nil {
		return nil
	}
	return b
}
func (v *scanReview) native(rel string, r io.ReaderAt, size int64) {
	h := readRange(r, 0, 64)
	if len(h) < 64 {
		return
	}
	switch string(h[:4]) {
	case "\x7fELF":
		var endian binary.ByteOrder = binary.LittleEndian
		if h[5] == 2 {
			endian = binary.BigEndian
		} else if h[5] != 1 {
			return
		}
		if h[4] != 1 && h[4] != 2 {
			return
		}
		wide := h[4] == 2
		word := func(b []byte) uint64 {
			if wide {
				return endian.Uint64(b)
			}
			return uint64(endian.Uint32(b))
		}
		off, n, step := word(h[32:]), endian.Uint16(h[48:]), endian.Uint16(h[46:])
		arch := "ELF 32"
		if wide {
			off, n, step = word(h[40:]), endian.Uint16(h[60:]), endian.Uint16(h[58:])
			arch = "ELF 64"
		}
		cpu := map[uint16]string{3: "x86", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}[endian.Uint16(h[18:])]
		v.add("binary", rel, 0, arch, cpu)
		if n == 0 || n > 8192 || step < 40 || wide && step < 64 {
			return
		}
		table := readRange(r, off, uint64(n)*uint64(step))
		if table == nil {
			return
		}
		section := func(i int) []byte {
			if i >= int(n) {
				return nil
			}
			b := table[i*int(step):]
			if wide {
				return readRange(r, word(b[24:]), word(b[32:]))
			}
			return readRange(r, word(b[16:]), word(b[20:]))
		}
		for i := 0; i < int(n); i++ {
			sh := table[i*int(step):]
			if endian.Uint32(sh[4:]) != 6 {
				continue
			}
			link, stride := 24, 8
			if wide {
				link, stride = 40, 16
			}
			names := section(int(endian.Uint32(sh[link:])))
			dyn := section(i)
			for len(dyn) >= stride {
				tag, idx := word(dyn), word(dyn[stride/2:])
				dyn = dyn[stride:]
				if tag == 0 {
					break
				}
				if (tag == 1 || tag == 14) && idx < uint64(len(names)) {
					b := names[idx:]
					b = b[:min(256, len(b))]
					if j := bytes.IndexByte(b, 0); j > 0 {
						label := "DT_NEEDED"
						if tag == 14 {
							label = "SONAME"
						}
						v.add("library", rel, 0, string(b[:j]), label)
					}
				}
			}
			break
		}
	case "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe":
		start := uint64(28)
		if h[0] == 0xcf {
			start = 32
		}
		le := binary.LittleEndian
		v.add("binary", rel, 0, "Mach-O", fmt.Sprintf("CPU 0x%x", le.Uint32(h[4:])))
		cmds := readRange(r, start, uint64(le.Uint32(h[20:])))
		for i := uint32(0); i < le.Uint32(h[16:]) && len(cmds) >= 8; i++ {
			code, n := le.Uint32(cmds)&0x7fffffff, le.Uint32(cmds[4:])
			if n < 8 || int(n) > len(cmds) {
				return
			}
			if n >= 24 && slices.Contains([]uint32{12, 13, 24, 31, 35}, code) {
				offset := le.Uint32(cmds[8:])
				if offset >= 24 && offset < n {
					ver := le.Uint32(cmds[16:])
					b := cmds[offset:n]
					if j := bytes.IndexByte(b, 0); j > 0 && j < 512 {
						v.add("library", rel, 0, string(b[:j]), fmt.Sprintf("dylib %d.%d.%d", ver>>16, (ver>>8)&255, ver&255))
					}
				}
			}
			cmds = cmds[n:]
		}
	default:
		if string(h[:2]) != "MZ" {
			return
		}
		p, err := openPE(r, size)
		if err != nil {
			return
		}
		info, _ := p.version()
		v.add("binary", rel, 0, strings.TrimSpace("PE "+info["ProductName"]), strings.TrimSpace(info["ProductVersion"]+" "+info["FileVersion"]))
		rva, n := p.dir(1)
		for i := uint32(0); i+20 <= n && i < 20*256; i += 20 {
			b := p.at(rva+i, 20)
			if len(b) < 20 {
				return
			}
			id := binary.LittleEndian.Uint32(b[12:])
			if id == 0 {
				return
			}
			pos, left := p.off(id)
			if left <= 0 || pos < 0 {
				return
			}
			buf := readRange(r, uint64(pos), uint64(min(left, 256)))
			if j := bytes.IndexByte(buf, 0); j > 0 {
				v.add("library", rel, 0, string(buf[:j]), "PE import")
			}
		}
	}
}

func (c *fileChecks) binaryFile(file, rel string, java bool) (err error) {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !java {
		defer func() {
			if recover() != nil {
				c.review.add("gap", rel, 0, "실행 파일 헤더 해석 실패", "")
			}
		}()
		c.review.native(rel, f, st.Size())
		return nil
	}
	// Read only plugin descriptors from otherwise opaque Java archives.
	if zipPrecheck(f, st.Size()) != nil {
		return nil
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil
	}
	for _, entry := range z.File {
		name := strings.ToLower(entry.Name)
		if name != "meta-inf/plugin.xml" && name != "meta-inf/manifest.mf" {
			continue
		}
		if entry.UncompressedSize64 > 256<<10 || c.jarBytes >= 8<<20 {
			c.skipped++
			break
		}
		rd, err := entry.Open()
		if err != nil {
			c.skipped++
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rd, 256<<10+1))
		rd.Close()
		c.jarBytes += len(data)
		if err != nil || len(data) > 256<<10 {
			c.skipped++
			continue
		}
		c.metadata(rel+"!/"+entry.Name, path.Base(name), data, false)
	}
	return nil
}
