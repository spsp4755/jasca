package msi

const (
	lzxFrame = 32768
	noSym    = 0xFFFF
)

// lzx decodes the LZX stream of one cabinet folder a frame at a time: every data block of the cabinet is one
// frame of 32768 bytes (the last one shorter) whose bits start at the block's first byte, while the window, the
// recent offsets, the code lengths and the block in progress carry over. Damaged input panics (see guard).
type lzx struct {
	win                          []byte
	mask, pos                    uint32
	r0, r1, r2                   uint32
	slotBits                     []uint8  // extra bits of a position slot
	slotBase                     []uint32 // first offset of a position slot
	mainLen                      []uint8
	lenLen                       [249]uint8
	alignLen                     [8]uint8
	main, length, aligned, pre   huff
	blockType, blockSize, toCome int // of the block in progress
	headerRead                   bool
	intel                        bool  // an E8 byte may have been coded
	intelSize                    int32 // "file size" of the E8 translation, 0 when it is off
	frames                       int
	offset                       int32 // of the frame in the folder, wrapping like the encoder's

	in   []byte
	ip   int
	acc  uint64
	bits uint
	pad  bool // an uncompressed block of odd size ended: one byte to skip
}

func newLZX(windowBits int) *lzx {
	slots := map[int]int{15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[windowBits]
	d := &lzx{win: make([]byte, 1<<windowBits), mask: 1<<windowBits - 1, r0: 1, r1: 1, r2: 1,
		slotBits: make([]uint8, slots), slotBase: make([]uint32, slots), mainLen: make([]uint8, 256+8*slots)}
	for i, bits, base := 0, uint8(0), uint32(0); i < slots; i++ {
		d.slotBits[i], d.slotBase[i] = bits, base
		base += 1 << bits
		if i%2 == 1 && i > 1 && bits < 17 {
			bits++
		}
	}
	return d
}

// The bit stream is 16-bit little-endian words read from the most significant bit. Words past the end read as
// zero; frame refuses the frame afterwards if any of them was used.
func (d *lzx) peek(n uint) uint32 {
	for d.bits < n {
		var w uint64
		if d.ip+1 < len(d.in) {
			w = uint64(d.in[d.ip]) | uint64(d.in[d.ip+1])<<8
		}
		d.ip += 2
		d.acc = d.acc<<16 | w
		d.bits += 16
	}
	return uint32(d.acc>>(d.bits-n)) & (1<<n - 1)
}

func (d *lzx) read(n uint) uint32 {
	v := d.peek(n)
	d.bits -= n
	return v
}

// huff decodes a canonical Huffman code with one table lookup.
type huff struct {
	tab []uint16 // the symbol of every pattern of n bits
	len []uint8
	n   uint
}

// build takes the code lengths (at most 16). No symbol at all is legal as long as nothing is decoded with it.
func (h *huff) build(lens []uint8) {
	var count, start [17]int
	h.len, h.n = lens, 0
	for _, l := range lens {
		count[l]++
		h.n = max(h.n, uint(l))
	}
	h.tab = h.tab[:0]
	if h.n == 0 {
		return
	}
	size, used := 1<<h.n, 0
	for l := 1; l <= int(h.n); l++ {
		start[l] = used
		used += count[l] << (h.n - uint(l))
	}
	if used > size {
		panic("LZX: over-subscribed code")
	}
	if cap(h.tab) < size {
		h.tab = make([]uint16, size)
	}
	h.tab = h.tab[:size]
	for i := used; i < size; i++ {
		h.tab[i] = noSym
	}
	for sym, l := range lens {
		if l != 0 {
			span := 1 << (h.n - uint(l))
			for i := start[l]; i < start[l]+span; i++ {
				h.tab[i] = uint16(sym)
			}
			start[l] += span
		}
	}
}

func (h *huff) decode(d *lzx) uint32 {
	sym := h.tab[d.peek(h.n)] // an empty code panics here, an unused pattern on the next line
	d.bits -= uint(h.len[sym])
	return uint32(sym)
}

// readLens reads code lengths, coded as differences (mod 17) from the previous block's with a 20-symbol pretree.
func (d *lzx) readLens(lens []uint8) {
	var pre [20]uint8
	for i := range pre {
		pre[i] = uint8(d.read(4))
	}
	d.pre.build(pre[:])
	for x := 0; x < len(lens); {
		z := d.pre.decode(d)
		n, v := 1, uint8(0)
		switch z {
		case 17:
			n = int(d.read(4)) + 4
		case 18:
			n = int(d.read(5)) + 20
		case 19:
			n = int(d.read(1)) + 4
			if z = d.pre.decode(d); z > 16 {
				panic("LZX: code length")
			}
			fallthrough
		default:
			v = uint8((uint32(lens[x]) + 17 - z) % 17)
		}
		for ; n > 0; n-- { // a run past the end panics
			lens[x] = v
			x++
		}
	}
}

func (d *lzx) blockHeader() {
	if d.pad {
		d.ip++
		d.pad = false
	}
	d.blockType = int(d.read(3))
	d.blockSize = int(d.read(16))<<8 | int(d.read(8))
	d.toCome = d.blockSize
	if d.toCome == 0 {
		panic("LZX: empty block")
	}
	switch d.blockType {
	case 2: // aligned offsets
		for i := range d.alignLen {
			d.alignLen[i] = uint8(d.read(3))
		}
		d.aligned.build(d.alignLen[:])
		fallthrough
	case 1: // verbatim
		d.readLens(d.mainLen[:256])
		d.readLens(d.mainLen[256:])
		d.main.build(d.mainLen)
		d.intel = d.intel || d.mainLen[0xE8] != 0
		d.readLens(d.lenLen[:])
		d.length.build(d.lenLen[:])
	case 3: // uncompressed: 1 to 16 bits up to the next word (never none), the three recent offsets, then bytes
		d.intel = true
		if d.bits == 0 {
			d.ip += 2
		}
		d.bits = 0
		b := d.in[d.ip : d.ip+12]
		d.r0, d.r1, d.r2 = le.Uint32(b), le.Uint32(b[4:]), le.Uint32(b[8:])
		d.ip += 12
	default:
		panic("LZX: block type")
	}
}

// frame decodes the next len(out) bytes from the data block in.
func (d *lzx) frame(in, out []byte) {
	d.in, d.ip, d.acc, d.bits, d.pad = in, 0, 0, 0, false
	if !d.headerRead {
		d.headerRead = true
		if d.read(1) != 0 {
			d.intelSize = int32(d.read(16)<<16 | d.read(16))
		}
	}
	start := d.pos
	for n := len(out); n > 0; {
		if d.toCome == 0 {
			d.blockHeader()
		}
		run := min(n, d.toCome)
		n -= run
		d.toCome -= run
		if d.blockType == 3 {
			for _, c := range d.in[d.ip : d.ip+run] {
				d.win[d.pos] = c
				d.pos = (d.pos + 1) & d.mask
			}
			d.ip += run
			d.pad = d.toCome == 0 && d.blockSize&1 == 1
		} else {
			d.decode(run)
		}
	}
	if d.ip*8-int(d.bits) > len(in)*8 {
		panic("LZX: frame needs more data than its block has")
	}
	if n := copy(out, d.win[start:]); n < len(out) {
		copy(out[n:], d.win)
	}

	// The encoder turned the relative operand of x86 CALLs (E8) into an absolute one, on the first 32768 frames
	// (the first GB: checked against makecab, libmspack does one frame more) and never in the last 10 bytes of a
	// frame; the window keeps the bytes as coded.
	if d.intel && d.intelSize != 0 && d.frames < 32768 && len(out) > 10 {
		cur := d.offset
		for i := 0; i < len(out)-10; {
			if out[i] != 0xE8 {
				i++
				cur++
				continue
			}
			if abs := int32(le.Uint32(out[i+1:])); abs >= -cur && abs < d.intelSize {
				if abs >= 0 {
					abs -= cur
				} else {
					abs += d.intelSize
				}
				le.PutUint32(out[i+1:], uint32(abs))
			}
			i += 5
			cur += 5
		}
	}
	d.offset += int32(len(out))
	d.frames++
}

// decode produces run bytes of a verbatim or aligned block.
func (d *lzx) decode(run int) {
	win, mask, pos := d.win, d.mask, d.pos
	for run > 0 {
		sym := d.main.decode(d)
		if sym < 256 {
			win[pos] = byte(sym)
			pos = (pos + 1) & mask
			run--
			continue
		}
		sym -= 256
		n := int(sym & 7)
		if n == 7 {
			n += int(d.length.decode(d))
		}
		n += 2
		var off uint32
		switch slot := sym >> 3; slot {
		case 0:
			off = d.r0
		case 1:
			off, d.r1 = d.r1, d.r0
			d.r0 = off
		case 2:
			off, d.r2 = d.r2, d.r0
			d.r0 = off
		default:
			extra := uint(d.slotBits[slot])
			off = d.slotBase[slot] - 2
			if d.blockType == 2 && extra >= 3 { // the low three bits come from the aligned code
				off += d.read(extra-3) << 3
				off += d.aligned.decode(d)
			} else {
				off += d.read(extra)
			}
			d.r2, d.r1, d.r0 = d.r1, d.r0, off
		}
		if n > run {
			panic("LZX: match runs past its block")
		}
		run -= n
		for src := (pos - off) & mask; n > 0; n-- { // an offset before the start of the data reads zeros
			win[pos] = win[src]
			pos, src = (pos+1)&mask, (src+1)&mask
		}
	}
	d.pos = pos
}
