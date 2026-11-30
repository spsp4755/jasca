package msi

import (
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

// MSI calls fn for every file stored in the cabinets embedded in the installer r, cabinet by cabinet. name is the
// slash-separated path built from the File, Component and Directory tables (long names, "." and the root
// directory dropped), as msiextract lays the files out; a cabinet member the File table does not know keeps its
// own name. Names are not checked: "..", absolute paths and their number are the caller's to refuse. fn must not
// keep rd after it returns; what it leaves unread is discarded. An error from fn stops the walk and is returned
// unchanged. A compound file that is not an installer (.doc, .xls) is ErrNotMSI, everything else that cannot be
// read wraps ErrFormat.
func MSI(r io.ReaderAt, size int64, fn func(name string, rd io.Reader) error) error {
	c, err := openCFB(r, size)
	if err != nil {
		return err
	}
	paths, cabs, err := c.installer()
	if err != nil {
		return err
	}
	rename := func(n string) string {
		if p, ok := paths[n]; ok {
			return p
		}
		return n
	}
	for _, st := range cabs {
		cr, err := c.open(st)
		if err != nil {
			return err
		}
		if err := walkCab(cr, st.size, rename, fn); err != nil {
			return err
		}
	}
	return nil
}

const mimeChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"

// streamName undoes the packing of installer stream names: two characters of the 64 above in one code unit from
// 0x3800, one from 0x4800; 0x4840 in front marks a table.
func streamName(u []uint16) (name string, table bool) {
	var b strings.Builder
	for i, c := range u {
		switch {
		case c == 0x4840 && i == 0:
			table = true
		case c >= 0x3800 && c < 0x4800:
			b.WriteByte(mimeChars[(c-0x3800)&0x3f])
			b.WriteByte(mimeChars[(c-0x3800)>>6])
		case c >= 0x4800 && c < 0x4840:
			b.WriteByte(mimeChars[c-0x4800])
		default:
			b.WriteRune(rune(c))
		}
	}
	return b.String(), table
}

// text is a string of the installer as UTF-8.
// shortcut: non-UTF-8 code pages (949, 1252 high bytes) are not decoded, upgrade when installers with such file names matter
func text(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.Map(func(r rune) rune {
		if r >= 0x80 {
			return '_'
		}
		return r
	}, string(b))
}

type database struct {
	c      *cfb
	tables map[string]stream
	strs   []string
	ref    int                 // bytes of a string reference: 2, or 3 in a large pool
	cols   map[string][]column // in storage order
}

type column struct {
	name string
	num  int
	typ  uint16
}

// width of a column in a row, as Wine's msi/table.c computes it. 0x900 is a binary column: a string type that is
// stored as a 2-byte flag.
func (db *database) width(typ uint16) int {
	switch {
	case typ&^0x1000 == 0x900:
		return 2
	case typ&0x800 != 0:
		return db.ref
	case typ&0xff <= 2:
		return 2
	}
	return 4
}

func (db *database) str(b []byte) string {
	id := int(b[0]) | int(b[1])<<8
	if db.ref == 3 {
		id |= int(b[2]) << 16
	}
	if id < len(db.strs) {
		return db.strs[id]
	}
	return ""
}

// installer reads the tables that say where files go: the install path of every File key, and the streams that
// are cabinets.
func (c *cfb) installer() (paths map[string]string, cabs []stream, err error) {
	defer guard(&err)
	db := &database{c: c, tables: map[string]stream{}, ref: 2, cols: map[string][]column{}}
	names := map[string]stream{}
	for _, st := range c.streams {
		if name, table := streamName(st.name); table {
			db.tables[name] = st
		} else {
			names[name] = st
		}
	}
	poolSt, ok1 := db.tables["_StringPool"]
	dataSt, ok2 := db.tables["_StringData"]
	if !ok1 || !ok2 {
		return nil, nil, ErrNotMSI
	}
	// cabinets by their content, not by the Media table: the name order is the order of the Media rows in practice
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		st := names[n]
		if r, err := c.open(st); err == nil {
			var magic [4]byte
			if _, _ = r.ReadAt(magic[:], 0); string(magic[:]) == "MSCF" {
				cabs = append(cabs, st)
			}
		}
	}

	// string pool: (length, reference count) pairs; the first pair is the code page, with 0x8000 in its high word
	// when string references take 3 bytes. A zero length with a count announces a string over 64K whose length is
	// the next pair (Wine msi/string.c).
	pool, data := c.readAll(poolSt), c.readAll(dataSt)
	if len(pool) >= 4 && le.Uint16(pool[2:])&0x8000 != 0 {
		db.ref = 3
	}
	db.strs = []string{""}
	for i, off := 1, 0; i < len(pool)/4; {
		n, refs := int(le.Uint16(pool[i*4:])), le.Uint16(pool[i*4+2:])
		switch {
		case n == 0 && refs == 0:
			i++
		case n == 0:
			n = int(le.Uint16(pool[i*4+6:]))<<16 | int(le.Uint16(pool[i*4+4:]))
			i += 2
		default:
			i++
		}
		db.strs = append(db.strs, text(data[off:off+n]))
		off += n
	}

	// _Columns: Table, Number, Name, Type. Like every table it is stored column by column.
	if st, ok := db.tables["_Columns"]; ok {
		b := c.readAll(st)
		w := 2*db.ref + 4
		n := len(b) / w
		for i := range n {
			t := db.str(b[i*db.ref:])
			db.cols[t] = append(db.cols[t], column{
				num:  int(le.Uint16(b[n*db.ref+i*2:]) ^ 0x8000),
				name: db.str(b[n*(db.ref+2)+i*db.ref:]),
				typ:  le.Uint16(b[n*(2*db.ref+2)+i*2:]) ^ 0x8000,
			})
		}
		for _, cols := range db.cols {
			sort.SliceStable(cols, func(i, j int) bool { return cols[i].num < cols[j].num })
		}
	}

	file, comp, dir := db.table("File"), db.table("Component"), db.table("Directory")
	type dirRow struct{ parent, name string }
	dirs := map[string]dirRow{}
	for i, key := range dir["Directory"] {
		// DefaultDir is "target:source", each "short|long"; the source name is what an extracted tree uses
		name := dir["DefaultDir"][i]
		name = name[strings.IndexByte(name, ':')+1:]
		dirs[key] = dirRow{dir["Directory_Parent"][i], name[strings.IndexByte(name, '|')+1:]}
	}
	compDir := map[string]string{}
	for i, key := range comp["Component"] {
		compDir[key] = comp["Directory_"][i]
	}
	paths = map[string]string{}
	for i, key := range file["File"] {
		name := file["FileName"][i]
		parts := []string{name[strings.IndexByte(name, '|')+1:]}
		for d, depth := compDir[file["Component_"][i]], 0; depth < 64; depth++ { // a loop of parents ends here
			row, ok := dirs[d]
			if !ok || row.parent == "" || row.parent == d { // the root (TARGETDIR) is not part of the path
				break
			}
			if row.name != "." && row.name != "" {
				parts = append([]string{row.name}, parts...)
			}
			d = row.parent
		}
		paths[key] = strings.Join(parts, "/")
	}
	return paths, cabs, nil
}

// maxRows bounds what a table costs in memory; far more files than an upload may hold.
const maxRows = 1 << 20

// table returns the string columns of a table, each a slice of the row values. A table that is absent has none.
func (db *database) table(name string) map[string][]string {
	out := map[string][]string{}
	st, ok := db.tables[name]
	cols := db.cols[name]
	if !ok || len(cols) == 0 {
		return out
	}
	b := db.c.readAll(st)
	w := 0
	for _, c := range cols {
		w += db.width(c.typ)
	}
	n := len(b) / w
	if n > maxRows {
		panic("table too large")
	}
	off := 0
	for _, c := range cols {
		cw := db.width(c.typ)
		if c.typ&0x800 != 0 && cw == db.ref {
			vals := make([]string, n)
			for i := range vals {
				vals[i] = db.str(b[off*n+i*cw:])
			}
			out[c.name] = vals
		}
		off += cw
	}
	// every column a caller indexes must exist with n values
	for _, c := range []string{"Directory", "Directory_Parent", "DefaultDir", "Component", "Directory_", "File", "Component_", "FileName"} {
		if out[c] == nil {
			out[c] = make([]string, n)
		}
	}
	return out
}
