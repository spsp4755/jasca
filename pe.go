package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"strings"
	"unicode/utf16"
)

// What JASCA reads from a Windows executable (PE) beyond what Trivy does: the files it carries (.NET manifest
// resources, Win32 resources, data appended after the image), the .NET assembly it is, and its version strings.
// Every read is bounds-checked; a malformed file panics inside and comes back as errPE.

var errPE = errors.New("not a readable PE file")

type peFile struct {
	r    io.ReaderAt
	size int64
	pf   *pe.File
}

func openPE(r io.ReaderAt, size int64) (p *peFile, err error) {
	defer func() {
		if recover() != nil {
			p, err = nil, errPE
		}
	}()
	pf, err := pe.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, errPE
	}
	return &peFile{r: r, size: size, pf: pf}, nil
}

// guard turns a panic of the parsers below into errPE.
func guard(err *error) {
	if recover() != nil {
		*err = errPE
	}
}

func (p *peFile) dir(i int) (rva, size uint32) {
	var dd []pe.DataDirectory
	switch h := p.pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dd = h.DataDirectory[:min(int(h.NumberOfRvaAndSizes), 16)]
	case *pe.OptionalHeader64:
		dd = h.DataDirectory[:min(int(h.NumberOfRvaAndSizes), 16)]
	}
	if i >= len(dd) {
		return 0, 0
	}
	return dd[i].VirtualAddress, dd[i].Size
}

// off is the file offset of rva and how many bytes of the section's raw data follow it.
func (p *peFile) off(rva uint32) (int64, int64) {
	for _, s := range p.pf.Sections {
		if rva >= s.VirtualAddress && rva-s.VirtualAddress < max(s.VirtualSize, s.Size) && rva-s.VirtualAddress < s.Size {
			d := rva - s.VirtualAddress
			return int64(s.Offset) + int64(d), int64(s.Size - d)
		}
	}
	panic("rva outside the sections")
}

// at reads n bytes at rva.
func (p *peFile) at(rva uint32, n int) []byte {
	o, left := p.off(rva)
	if n < 0 || int64(n) > left || n > 64<<20 || o+int64(n) > p.size {
		panic("read past the section")
	}
	b := make([]byte, n)
	if _, err := p.r.ReadAt(b, o); err != nil {
		panic(err)
	}
	return b
}

// section is n bytes at rva as a reader, for payloads that may be large.
func (p *peFile) section(rva, n uint32) *io.SectionReader {
	o, left := p.off(rva)
	if int64(n) > left || o+int64(n) > p.size {
		panic("payload past the section")
	}
	return io.NewSectionReader(p.r, o, int64(n))
}

type peRes struct {
	typ, name string
	rva, size uint32
}

var resTypes = map[uint32]string{1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 9: "ACCELERATOR",
	10: "RCDATA", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"}

// resources lists the leaves of the Win32 resource tree (type / name / language).
func (p *peFile) resources() (out []peRes, err error) {
	defer guard(&err)
	base, size := p.dir(2)
	if base == 0 || size == 0 {
		return nil, nil
	}
	u16 := func(b []byte, i int) uint32 { return uint32(binary.LittleEndian.Uint16(b[i:])) }
	u32 := func(b []byte, i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
	label := func(name uint32, top bool) string {
		if name&(1<<31) == 0 {
			if t, ok := resTypes[name]; ok && top {
				return t
			}
			return fmt.Sprint(name)
		}
		o := name &^ (1 << 31)
		n := int(u16(p.at(base+o, 2), 0))
		return utf16s(p.at(base+o+2, n*2))
	}
	var walk func(o uint32, depth int, path []string)
	walk = func(o uint32, depth int, path []string) {
		h := p.at(base+o, 16)
		n := int(u16(h, 12) + u16(h, 14))
		for i := range min(n, 4096) {
			e := p.at(base+o+16+uint32(i)*8, 8)
			name, to := u32(e, 0), u32(e, 4)
			if to&(1<<31) != 0 {
				if depth < 2 {
					walk(to&^(1<<31), depth+1, append(path, label(name, depth == 0)))
				}
				continue
			}
			if len(out) >= 10000 {
				return
			}
			d := p.at(base+to, 16)
			r := peRes{rva: u32(d, 0), size: u32(d, 4)}
			if len(path) > 0 {
				r.typ = path[0]
			}
			if len(path) > 1 {
				r.name = path[1]
			}
			out = append(out, r)
		}
	}
	walk(0, 0, nil)
	return out, nil
}

// version is the first string table of the VERSION resource: ProductVersion, FileVersion, OriginalFilename...
func (p *peFile) version() (map[string]string, error) {
	res, err := p.resources()
	if err != nil {
		return nil, err
	}
	for _, r := range res {
		if r.typ == "VERSION" && r.size < 1<<16 {
			var b []byte
			if err := func() (err error) { defer guard(&err); b = p.at(r.rva, int(r.size)); return nil }(); err != nil {
				return nil, err
			}
			return versionStrings(b), nil
		}
	}
	return nil, nil
}

// versionStrings walks a VS_VERSIONINFO block: VS_VERSION_INFO > StringFileInfo > string table > strings.
func versionStrings(b []byte) map[string]string {
	out := map[string]string{}
	var walk func(b []byte, depth int, inStrings bool)
	walk = func(b []byte, depth int, inStrings bool) {
		for len(b) >= 6 {
			l := int(binary.LittleEndian.Uint16(b))
			if l < 6 || l > len(b) {
				return
			}
			node := b[:l]
			vlen, text := int(binary.LittleEndian.Uint16(node[2:])), binary.LittleEndian.Uint16(node[4:]) == 1
			i := 6
			for i+1 < l && (node[i] != 0 || node[i+1] != 0) {
				i += 2
			}
			key := utf16s(node[6:min(i, l)])
			i = (i + 2 + 3) &^ 3
			if text {
				vlen *= 2
			}
			val := node[min(i, l):min(i+vlen, l)]
			switch {
			case depth == 3 && inStrings:
				if _, ok := out[key]; !ok {
					out[key] = strings.TrimSpace(strings.TrimRight(utf16s(val), "\x00"))
				}
			case depth < 3:
				walk(node[min((i+vlen+3)&^3, l):], depth+1, inStrings || key == "StringFileInfo")
			}
			if next := (l + 3) &^ 3; next < len(b) {
				b = b[next:]
			} else {
				return
			}
		}
	}
	walk(b, 0, false)
	return out
}

func utf16s(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// overlay is where the data appended after the image starts and ends (the certificate table, also appended, excluded).
func (p *peFile) overlay() (int64, int64) {
	var end int64
	for _, s := range p.pf.Sections {
		end = max(end, int64(s.Offset)+int64(s.Size))
	}
	stop := p.size
	if o, n := p.dir(4); o != 0 && int64(o) >= end && int64(o)+int64(n) == p.size { // the security directory holds a file offset
		stop = int64(o)
	}
	return end, max(end, stop)
}

// clrAssembly is what the .NET metadata of an executable says: the assembly's name and its embedded resources.
type clrAssembly struct {
	name      string
	resources []peRes // name, and rva/size of the bytes
}

// clr reads the .NET metadata; nil for a native executable.
func (p *peFile) clr() (a *clrAssembly, err error) {
	defer guard(&err)
	rva, size := p.dir(14)
	if rva == 0 || size < 72 {
		return nil, nil
	}
	cor := p.at(rva, 72)
	u32 := func(b []byte, i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
	u16 := func(b []byte, i int) int { return int(binary.LittleEndian.Uint16(b[i:])) }
	mdRVA, resRVA, resSize := u32(cor, 8), u32(cor, 24), u32(cor, 28)
	root := p.at(mdRVA, 16)
	if string(root[:4]) != "BSJB" {
		panic("no metadata")
	}
	vl := int(u32(root, 12))
	if vl > 255 {
		panic("metadata version too long")
	}
	h := p.at(mdRVA+16+uint32(vl), 4)
	nstreams := u16(h, 2)
	streams := map[string][2]uint32{}
	o := mdRVA + 16 + uint32(vl) + 4
	for range min(nstreams, 16) {
		sh := p.at(o, 8+32)
		name := sh[8:]
		k := bytes.IndexByte(name, 0)
		if k < 0 {
			panic("stream name")
		}
		streams[string(name[:k])] = [2]uint32{u32(sh, 0), u32(sh, 4)}
		o += 8 + uint32((k+1+3)&^3)
	}
	tbl, ok := streams["#~"]
	if !ok {
		tbl, ok = streams["#-"]
	}
	strs := streams["#Strings"]
	if !ok || tbl[1] > 64<<20 || strs[1] > 64<<20 {
		panic("no tables")
	}
	t := p.at(mdRVA+tbl[0], int(tbl[1]))
	heap := p.at(mdRVA+strs[0], int(strs[1]))
	heapSizes := t[6]
	valid := binary.LittleEndian.Uint64(t[8:])
	var rows [64]int
	pos := 24
	for i := range 64 {
		if valid&(1<<i) != 0 {
			rows[i] = int(u32(t, pos))
			pos += 4
		}
	}
	if heapSizes&0x40 != 0 {
		pos += 4
	}
	strW, guidW, blobW := 2, 2, 2
	if heapSizes&1 != 0 {
		strW = 4
	}
	if heapSizes&2 != 0 {
		guidW = 4
	}
	if heapSizes&4 != 0 {
		blobW = 4
	}
	width := func(c int) int {
		switch {
		case c > 0:
			return c
		case c == colStr:
			return strW
		case c == colGUID:
			return guidW
		case c == colBlob:
			return blobW
		case c <= colIdx && c > colCoded:
			if rows[colIdx-c] < 1<<16 {
				return 2
			}
			return 4
		}
		list := codedTables[colCoded-c]
		tag, most := bits.Len(uint(len(list)-1)), 0
		for _, ti := range list {
			if ti >= 0 {
				most = max(most, rows[ti])
			}
		}
		if most < 1<<(16-tag) {
			return 2
		}
		return 4
	}
	read := func(b []byte, w int) int {
		if w == 2 {
			return u16(b, 0)
		}
		return int(u32(b, 0))
	}
	str := func(i int) string {
		if i >= len(heap) {
			panic("string index")
		}
		s := heap[i:]
		if k := bytes.IndexByte(s, 0); k >= 0 {
			s = s[:k]
		}
		return string(s)
	}
	a = &clrAssembly{}
	for ti := 0; ti <= 0x28; ti++ {
		var rowW int
		for _, c := range tableCols[ti] {
			rowW += width(c)
		}
		if ti == 0x20 && rows[ti] > 0 { // Assembly: HashAlgId, version (4×2), Flags, PublicKey, Name
			col := 4 + 8 + 4 + blobW
			a.name = str(read(t[pos+col:], strW))
		}
		if ti == 0x28 {
			for r := range min(rows[ti], 4096) {
				row := t[pos+r*rowW:]
				off, name := u32(row, 0), str(read(row[8:], strW))
				if read(row[8+strW:], width(colCoded-9)) != 0 { // in another file or assembly
					continue
				}
				if off > resSize || resSize-off < 4 {
					panic("resource offset")
				}
				n := u32(p.at(resRVA+off, 4), 0)
				if n > resSize-off-4 {
					panic("resource size")
				}
				a.resources = append(a.resources, peRes{name: name, rva: resRVA + off + 4, size: n})
			}
		}
		pos += rows[ti] * rowW
	}
	return a, nil
}

// Column kinds of the metadata tables (ECMA-335 II.22): a positive number is a fixed width, colIdx-t an index into
// table t, colCoded-k a coded index of kind k.
const (
	colStr   = -1
	colGUID  = -2
	colBlob  = -3
	colIdx   = -100
	colCoded = -200
)

func idx(t int) int   { return colIdx - t }
func coded(k int) int { return colCoded - k }

// codedTables: the tables each coded index kind can point at, in tag order (-1: a tag that is not used).
var codedTables = [][]int{
	{0x02, 0x01, 0x1B}, // TypeDefOrRef
	{0x04, 0x08, 0x17}, // HasConstant
	{0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B}, // HasCustomAttribute
	{0x04, 0x08},                   // HasFieldMarshal
	{0x02, 0x06, 0x20},             // HasDeclSecurity
	{0x02, 0x01, 0x1A, 0x06, 0x1B}, // MemberRefParent
	{0x14, 0x17},                   // HasSemantics
	{0x06, 0x0A},                   // MethodDefOrRef
	{0x04, 0x06},                   // MemberForwarded
	{0x26, 0x23, 0x27},             // Implementation
	{-1, -1, 0x06, 0x0A, -1},       // CustomAttributeType
	{0x00, 0x1A, 0x23, 0x01},       // ResolutionScope
	{0x02, 0x06},                   // TypeOrMethodDef
}

// tableCols: the columns of tables 0x00 to 0x28 (ManifestResource), the ones read to reach it.
var tableCols = [0x29][]int{
	0x00: {2, colStr, colGUID, colGUID, colGUID},              // Module
	0x01: {coded(11), colStr, colStr},                         // TypeRef
	0x02: {4, colStr, colStr, coded(0), idx(0x04), idx(0x06)}, // TypeDef
	0x03: {idx(0x04)},                                         // FieldPtr
	0x04: {2, colStr, colBlob},                                // Field
	0x05: {idx(0x06)},                                         // MethodPtr
	0x06: {4, 2, 2, colStr, colBlob, idx(0x08)},               // MethodDef
	0x07: {idx(0x08)},                                         // ParamPtr
	0x08: {2, 2, colStr},                                      // Param
	0x09: {idx(0x02), coded(0)},                               // InterfaceImpl
	0x0A: {coded(5), colStr, colBlob},                         // MemberRef
	0x0B: {2, coded(1), colBlob},                              // Constant
	0x0C: {coded(2), coded(10), colBlob},                      // CustomAttribute
	0x0D: {coded(3), colBlob},                                 // FieldMarshal
	0x0E: {2, coded(4), colBlob},                              // DeclSecurity
	0x0F: {2, 4, idx(0x02)},                                   // ClassLayout
	0x10: {4, idx(0x04)},                                      // FieldLayout
	0x11: {colBlob},                                           // StandAloneSig
	0x12: {idx(0x02), idx(0x14)},                              // EventMap
	0x13: {idx(0x14)},                                         // EventPtr
	0x14: {2, colStr, coded(0)},                               // Event
	0x15: {idx(0x02), idx(0x17)},                              // PropertyMap
	0x16: {idx(0x17)},                                         // PropertyPtr
	0x17: {2, colStr, colBlob},                                // Property
	0x18: {2, idx(0x06), coded(6)},                            // MethodSemantics
	0x19: {idx(0x02), coded(7), coded(7)},                     // MethodImpl
	0x1A: {colStr},                                            // ModuleRef
	0x1B: {colBlob},                                           // TypeSpec
	0x1C: {2, coded(8), colStr, idx(0x1A)},                    // ImplMap
	0x1D: {4, idx(0x04)},                                      // FieldRVA
	0x1E: {4, 4},                                              // EncLog
	0x1F: {4},                                                 // EncMap
	0x20: {4, 2, 2, 2, 2, 4, colBlob, colStr, colStr},         // Assembly
	0x21: {4},                                                 // AssemblyProcessor
	0x22: {4, 4, 4},                                           // AssemblyOS
	0x23: {2, 2, 2, 2, 4, colBlob, colStr, colStr, colBlob},   // AssemblyRef
	0x24: {4, idx(0x23)},                                      // AssemblyRefProcessor
	0x25: {4, 4, 4, idx(0x23)},                                // AssemblyRefOS
	0x26: {4, colStr, colBlob},                                // File
	0x27: {4, 4, colStr, colStr, coded(9)},                    // ExportedType
	0x28: {4, 4, colStr, coded(9)},                            // ManifestResource
}
