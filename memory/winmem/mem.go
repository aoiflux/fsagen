package winmem

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"

	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/profile"
	"github.com/aoiflux/fsagen/memory/truth"
)

const (
	pageSize  = 0x1000
	largePage = 0x200000

	ptP  = 1 << 0
	ptRW = 1 << 1
	ptUS = 1 << 2
	ptA  = 1 << 5
	ptD  = 1 << 6
	ptPS = 1 << 7
	ptG  = 1 << 8
	ptNX = 1 << 63

	frameMask       = 0x000ffffffffff000
	kernelHalfStart = 0xffff800000000000

	kernelData = ptP | ptRW | ptA | ptD | ptG | ptNX
	userData   = ptP | ptRW | ptUS | ptA | ptD | ptNX
	userRO     = ptP | ptUS | ptA | ptNX
)

var le = binary.LittleEndian

// physMem is the machine's physical memory. Frames come from a bump
// allocator that starts at the kernel's top page table and skips the
// kernel image's run, so the kernel's root is the lowest page-table root
// and every frame is handed out in address order.
type physMem struct {
	b    []byte
	next uint64
	// skip is the kernel image's physical run, which no frame comes from.
	skip [2]uint64
	runs [][2]uint64
}

func (m *physMem) frame() uint64 {
	for {
		pa := m.next
		m.next += pageSize
		if pa >= m.skip[0] && pa < m.skip[1] {
			m.next = m.skip[1]
			continue
		}
		inRAM := false
		for _, r := range m.runs {
			if pa >= r[0] && pa+pageSize <= r[1] {
				inRAM = true
			}
		}
		if pa+pageSize > uint64(len(m.b)) {
			panic("winmem: out of physical memory")
		}
		if inRAM {
			return pa
		}
	}
}

func (m *physMem) u64(pa uint64) uint64       { return le.Uint64(m.b[pa:]) }
func (m *physMem) setU64(pa uint64, v uint64) { le.PutUint64(m.b[pa:], v) }

// space is one x86-64 4-level address space rooted at cr3, named in the
// structure listing.
type space struct {
	m    *physMem
	cr3  uint64
	name string
	rec  *recorder
}

func idx(va uint64, level uint) uint64 { return (va >> (12 + 9*level)) & 0x1ff }

func upperFlags(va uint64) uint64 {
	if va >= kernelHalfStart {
		return ptP | ptRW | ptA | ptD
	}
	return ptP | ptRW | ptUS | ptA | ptD
}

// next returns the table the entry at table[i] points to, creating it.
func (s *space) next(table, i, flags uint64) uint64 {
	e := s.m.u64(table + i*8)
	if e&ptP != 0 {
		if e&ptPS != 0 {
			panic(fmt.Sprintf("winmem: large page where a table is needed (entry %#x)", e))
		}
		return e & frameMask
	}
	t := s.m.frame()
	s.m.setU64(table+i*8, t|flags)
	return t
}

func (s *space) map4k(va, pa, leaf uint64) {
	up := upperFlags(va)
	pdpt := s.next(s.cr3, idx(va, 3), up)
	pd := s.next(pdpt, idx(va, 2), up)
	pt := s.next(pd, idx(va, 1), up)
	at := pt + idx(va, 0)*8
	if s.m.u64(at)&ptP != 0 {
		panic(fmt.Sprintf("winmem: %#x mapped twice in %s", va, s.name))
	}
	s.m.setU64(at, pa|leaf)
}

func (s *space) map2m(va, pa, leaf uint64) {
	if va%largePage != 0 || pa%largePage != 0 {
		panic("winmem: unaligned large page")
	}
	up := upperFlags(va)
	pdpt := s.next(s.cr3, idx(va, 3), up)
	pd := s.next(pdpt, idx(va, 2), up)
	at := pd + idx(va, 1)*8
	if s.m.u64(at)&ptP != 0 {
		panic(fmt.Sprintf("winmem: %#x mapped twice in %s", va, s.name))
	}
	s.m.setU64(at, pa|leaf|ptPS)
}

// mapNew backs [va, va+n) with fresh frames.
func (s *space) mapNew(va, n, leaf uint64) {
	for off := uint64(0); off < n; off += pageSize {
		s.map4k(va+off, s.m.frame(), leaf)
	}
}

func (s *space) translate(va uint64) (uint64, bool) {
	t := s.cr3
	for level := uint(3); ; level-- {
		e := s.m.u64(t + idx(va, level)*8)
		if e&ptP == 0 {
			return 0, false
		}
		if level == 0 {
			return e&frameMask | va&0xfff, true
		}
		if e&ptPS != 0 && level == 1 {
			return e&0x000fffffffe00000 | va&(largePage-1), true
		}
		t = e & frameMask
	}
}

func (s *space) pa(va uint64) uint64 {
	pa, ok := s.translate(va)
	if !ok {
		panic(fmt.Sprintf("winmem: %#x is not mapped in %s", va, s.name))
	}
	return pa
}

func (s *space) write(va uint64, b []byte) {
	for len(b) > 0 {
		n := min(uint64(len(b)), pageSize-va&0xfff)
		copy(s.m.b[s.pa(va):], b[:n])
		va += n
		b = b[n:]
	}
}

func (s *space) read(va, n uint64) []byte {
	out := make([]byte, 0, n)
	for n > 0 {
		k := min(n, pageSize-va&0xfff)
		pa := s.pa(va)
		out = append(out, s.m.b[pa:pa+k]...)
		va += k
		n -= k
	}
	return out
}

func (s *space) putUint(va, width, v uint64) {
	b := make([]byte, 8)
	le.PutUint64(b, v)
	if width < 8 && v>>(8*width) != 0 {
		panic(fmt.Sprintf("winmem: %#x does not fit %d bytes at %#x", v, width, va))
	}
	s.write(va, b[:width])
}

func (s *space) getUint(va, width uint64) uint64 {
	b := make([]byte, 8)
	copy(b, s.read(va, width))
	return le.Uint64(b)
}

func (s *space) w64(va, v uint64)     { s.putUint(va, 8, v) }
func (s *space) r64(va uint64) uint64 { return s.getUint(va, 8) }

// typed writes through the build's layouts, recording every pointer it
// stores in the structure listing.
type typed struct {
	s *space
	p *profile.Profile
}

func (t typed) set(typ string, base uint64, path string, v uint64) {
	m := t.p.Member(typ, path)
	if m.BitLen == 0 {
		t.s.putUint(base+m.Offset, m.Width, v)
		if m.Pointer && m.Width == 8 && !idMembers[path] {
			kind := listing.Pointer
			if codeMembers[path] {
				kind = listing.Code
			}
			t.s.rec.link(t.s, base+m.Offset, v, kind)
		}
		return
	}
	mask := (uint64(1)<<m.BitLen - 1) << m.BitPos
	if v<<m.BitPos&^mask != 0 {
		panic(fmt.Sprintf("winmem: %#x does not fit %s.%s", v, typ, path))
	}
	old := t.s.getUint(base+m.Offset, m.Width)
	t.s.putUint(base+m.Offset, m.Width, old&^mask|v<<m.BitPos)
}

func (t typed) bytes(typ string, base uint64, path string, b []byte) {
	m := t.p.Member(typ, path)
	if uint64(len(b)) > m.Width {
		panic(fmt.Sprintf("winmem: %d bytes do not fit %s.%s (%d)", len(b), typ, path, m.Width))
	}
	t.s.write(base+m.Offset, b)
}

// list helpers for _LIST_ENTRY (Flink at 0, Blink at 8).
func (t typed) listInit(head uint64) {
	t.flink(head, head)
	t.blink(head, head)
}

func (t typed) listAppend(head, entry uint64) {
	blink := t.s.r64(head + 8)
	t.flink(entry, head)
	t.blink(entry, blink)
	t.flink(blink, entry)
	t.blink(head, entry)
}

func (t typed) flink(entry, v uint64) {
	t.s.w64(entry, v)
	t.s.rec.link(t.s, entry, v, listing.List)
}

func (t typed) blink(entry, v uint64) {
	t.s.w64(entry+8, v)
	t.s.rec.link(t.s, entry+8, v, listing.Pointer)
}

// pointer stores an address the PDB does not type as a member (an array
// slot, a table entry) and records it.
func (t typed) pointer(at, v uint64) {
	t.s.w64(at, v)
	t.s.rec.link(t.s, at, v, listing.Pointer)
}

// ustr writes a _UNICODE_STRING at at whose buffer (NUL-terminated) is at
// buf, and returns the buffer's size in bytes.
func (t typed) ustr(at, buf uint64, text string) uint64 {
	b := utf16z(text)
	t.s.write(buf, b)
	t.set("_UNICODE_STRING", at, "Length", uint64(len(b)-2))
	t.set("_UNICODE_STRING", at, "MaximumLength", uint64(len(b)))
	t.set("_UNICODE_STRING", at, "Buffer", buf)
	return uint64(len(b))
}

// utf16le is text in UTF-16LE with no terminator; utf16z with one.
func utf16le(text string) []byte {
	u := utf16.Encode([]rune(text))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		le.PutUint16(b[2*i:], c)
	}
	return b
}

func utf16z(text string) []byte { return append(utf16le(text), 0, 0) }

// bump hands out 16-byte aligned blocks from a virtual region, backing
// pages as it goes. A block never crosses a page when it fits in one, as a
// small pool block never does.
type bump struct {
	s    *space
	next uint64
	leaf uint64
}

func (b *bump) alloc(n uint64) uint64 {
	n = (n + 15) &^ 15
	if n <= pageSize && b.next&0xfff+n > pageSize {
		b.next = (b.next + pageSize - 1) &^ (pageSize - 1)
	}
	va := b.next
	for p := va &^ 0xfff; p < va+n; p += pageSize {
		if _, ok := b.s.translate(p); !ok {
			b.s.map4k(p, b.s.m.frame(), b.leaf)
		}
	}
	b.next = va + n
	return va
}

// allocPages hands out whole pages.
func (b *bump) allocPages(n uint64) uint64 {
	b.next = (b.next + pageSize - 1) &^ (pageSize - 1)
	return b.alloc((n + pageSize - 1) &^ (pageSize - 1))
}

// recorder keeps the structure listing as the generator writes: every
// object at its allocation, and the last value stored at every pointer it
// writes through the typed writer or the list helpers.
type recorder struct {
	objects []listing.Object
	links   map[linkAt]int
	order   []listing.Link
	// cur is the address space a kernel object's pointer into the user half
	// points into: the process being built.
	cur string
}

type linkAt struct {
	space string
	at    uint64
}

func newRecorder() *recorder { return &recorder{links: map[linkAt]int{}} }

func (r *recorder) object(s *space, typ string, va, size uint64, pool *listing.Pool) {
	r.objects = append(r.objects, listing.Object{
		Name: fmt.Sprintf("%s %s %#x", s.name, typ, va), Type: typ, Space: s.name,
		Address: truth.Addr(va), Size: size, Pool: pool,
	})
}

func (r *recorder) link(s *space, at, v uint64, kind string) {
	l := listing.Link{Space: s.name, At: truth.Addr(at), Value: truth.Addr(v), Kind: kind}
	if s.name == kernelSpace && v != 0 && v < kernelHalfStart && r.cur != "" {
		l.Target = r.cur
	}
	k := linkAt{s.name, at}
	if i, ok := r.links[k]; ok {
		r.order[i] = l
		return
	}
	r.links[k] = len(r.order)
	r.order = append(r.order, l)
}

// codeMembers hold an address a reader does not follow as a structure:
// code, which the generator never writes for user images, or a stack
// bound, which may lie one past the stack's end.
var codeMembers = map[string]bool{
	"Win32StartAddress": true, "StartAddress": true, "EntryPoint": true,
	"Tcb.StackBase": true, "Tcb.StackLimit": true, "Tcb.InitialStack": true, "Tcb.KernelStack": true,
	"NtTib.StackBase": true, "NtTib.StackLimit": true,
}

// idMembers are typed as handles (void pointers) but hold process and
// thread ids, not addresses.
var idMembers = map[string]bool{
	"UniqueProcessId": true, "InheritedFromUniqueProcessId": true,
	"Cid.UniqueProcess": true, "Cid.UniqueThread": true,
	"ClientId.UniqueProcess": true, "ClientId.UniqueThread": true,
}

const kernelSpace = "kernel"
