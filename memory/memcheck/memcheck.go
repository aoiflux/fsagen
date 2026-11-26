// Package memcheck is the structural check of a generated Windows x86-64
// memory image (level L1): it reads the image's physical memory against the
// generator's structure listing and the truth, and lists every way the
// image is not what the generator meant to write or not what a reader will
// accept. It needs no symbols: the listing says where each object and
// pointer is, and the rules below are the processor's and the readers'.
//
// Rules:
//   - paging: every present entry targets RAM; no table holds 512 identical
//     present entries (a reader skips such a table as unmapped); no top-level
//     entry maps a large page;
//   - the kernel's top table lies at 0x150000-0xFFF000 (the window both
//     page-table scans cover), refers to itself exactly once at an index in
//     0x100-0x1FE, holds at least six present, writable, supervisor,
//     executable kernel-half entries and more than 64 empty entries in each
//     half; every process's top table shares the kernel half and refers to
//     itself at the same index;
//   - the shared user data page is mapped at its kernel and user addresses,
//     to one frame, in every space;
//   - the processor start block jumps where a reader expects and holds the
//     kernel's top table;
//   - every object is mapped, and no two objects share bytes unless one lies
//     inside the other;
//   - every stored pointer holds the value listed, targets a listed object
//     (in the space the listing names), and a list entry's target points
//     back; a code address or stack bound is checked for its value only;
//   - a pool block's header holds its tag and its size, and holds the object;
//   - the kernel image's headers are sound, its debug record names the
//     truth's PDB within its first 4 MiB, and it exports the three names a
//     reader finds the kernel's lists by.
package memcheck

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/truth"
)

// x86-64 paging.
const (
	pageSize  = 0x1000
	entries   = 512
	present   = 1 << 0
	writable  = 1 << 1
	userBit   = 1 << 2
	largeBit  = 1 << 7
	noExecute = 1 << 63
	frameMask = 0x000ffffffffff000
	halfStart = 256
)

// Windows x86-64 facts the readers rely on.
const (
	kuserKernel = 0xfffff78000000000
	kuserUser   = 0x7ffe0000
	// The top table must lie where both page-table scans look.
	rootLow, rootHigh = 0x150000, 0xfff000
	// The self-reference index range: kernel half, not the last entry.
	selfLow, selfHigh = 0x100, 0x1fe
	// At least this many kernel-half entries are present, writable,
	// supervisor and executable: the mask keeps NX, PS, U/S, RW and P.
	kernelEntryMask, kernelEntry, kernelEntries = 0x8000000000000087, 0x03, 6
	minEmptyPerHalf                             = 64
	// _PROCESSOR_START_BLOCK: the jump's signature, masked, and the
	// page-table root (ProcessorState.SpecialRegisters.Cr3).
	stubJumpMask, stubJump, stubCR3 = 0xffffffffffff00ff, 0x00000001000600e9, 0xa0
	// _POOL_HEADER on x64: BlockSize in 16-byte units at byte 2, the tag at
	// byte 4.
	poolBlockSize, poolTag, poolUnit = 2, 4, 16
	// The debug record must lie within this much of the kernel's base.
	debugWindow = 4 << 20
)

var kernelExports = []string{"NtBuildNumber", "PsInitialSystemProcess", "PsLoadedModuleList"}

// Check lists every rule the image breaks; an image the generator wrote
// correctly breaks none. phys is physical memory: byte n is physical
// address n.
func Check(phys io.ReaderAt, l *listing.Listing, t *truth.Truth) []string {
	c := &checker{phys: phys, l: l, t: t, pages: map[uint64][]byte{}, spaces: map[string]uint64{}}
	for _, s := range l.Spaces {
		c.spaces[s.Name] = uint64(s.CR3)
	}
	if len(l.Spaces) == 0 {
		return []string{"the listing has no address space"}
	}
	c.paging()
	c.roots()
	c.kuser()
	c.lowStub()
	c.objects()
	c.links()
	c.kernelImage()
	return c.out
}

type checker struct {
	phys   io.ReaderAt
	l      *listing.Listing
	t      *truth.Truth
	pages  map[uint64][]byte
	spaces map[string]uint64
	out    []string
	// objs are the listed objects by space, sorted by address.
	objs map[string][]listing.Object
}

func (c *checker) bad(format string, args ...any) {
	c.out = append(c.out, fmt.Sprintf(format, args...))
}

func (c *checker) page(pa uint64) ([]byte, bool) {
	base := pa &^ (pageSize - 1)
	if p, ok := c.pages[base]; ok {
		return p, p != nil
	}
	p := make([]byte, pageSize)
	if base+pageSize > c.l.RAM {
		c.pages[base] = nil
		return nil, false
	}
	if _, err := c.phys.ReadAt(p, int64(base)); err != nil {
		c.pages[base] = nil
		return nil, false
	}
	c.pages[base] = p
	return p, true
}

func (c *checker) u64(pa uint64) (uint64, bool) {
	p, ok := c.page(pa)
	if !ok || pa%8 != 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(p[pa&(pageSize-1):]), true
}

// Translate walks the x86-64 page tables rooted at cr3 in physical memory
// of ram bytes, as the check does, and gives the physical address of va.
func Translate(phys io.ReaderAt, ram, cr3, va uint64) (uint64, bool) {
	c := &checker{phys: phys, l: &listing.Listing{RAM: ram}, pages: map[uint64][]byte{}}
	return c.translate(cr3, va)
}

func index(va uint64, level uint) uint64 { return va >> (12 + 9*level) & (entries - 1) }

// translate walks one address space.
func (c *checker) translate(cr3, va uint64) (uint64, bool) {
	table := cr3
	for level := uint(3); ; level-- {
		e, ok := c.u64(table + index(va, level)*8)
		if !ok || e&present == 0 {
			return 0, false
		}
		switch {
		case level == 0:
			return e&frameMask | va&(pageSize-1), true
		case e&largeBit != 0 && level == 1:
			return e&0x000fffffffe00000 | va&(1<<21-1), true
		case e&largeBit != 0 && level == 2:
			return e&0x000fffffc0000000 | va&(1<<30-1), true
		}
		table = e & frameMask
	}
}

// read copies n bytes at a virtual address; ok is false when any of them is
// unmapped.
func (c *checker) read(cr3, va, n uint64) ([]byte, bool) {
	out := make([]byte, 0, n)
	for n > 0 {
		k := min(n, pageSize-va&(pageSize-1))
		pa, ok := c.translate(cr3, va)
		if !ok {
			return nil, false
		}
		p, ok := c.page(pa)
		if !ok {
			return nil, false
		}
		off := pa & (pageSize - 1)
		out = append(out, p[off:off+k]...)
		va, n = va+k, n-k
	}
	return out, true
}

func (c *checker) read64(cr3, va uint64) (uint64, bool) {
	b, ok := c.read(cr3, va, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}

// paging walks every space's tables once.
func (c *checker) paging() {
	seen := map[uint64]bool{}
	var walk func(space string, table uint64, level uint)
	walk = func(space string, table uint64, level uint) {
		if seen[table] {
			return
		}
		seen[table] = true
		p, ok := c.page(table)
		if !ok {
			c.bad("%s: a level-%d table at %#x lies outside RAM", space, level+1, table)
			return
		}
		first := binary.LittleEndian.Uint64(p)
		if first&present != 0 && bytes.Equal(p, bytes.Repeat(p[:8], entries)) {
			c.bad("%s: the level-%d table at %#x holds 512 identical entries, which a reader skips", space, level+1, table)
		}
		for i := range uint64(entries) {
			e := binary.LittleEndian.Uint64(p[i*8:])
			if e&present == 0 {
				continue
			}
			target := e & frameMask
			if level == 3 && target == table {
				continue // the self-reference
			}
			large := e&largeBit != 0 && level > 0
			if level == 3 && e&largeBit != 0 {
				c.bad("%s: top-level entry %#x maps a large page", space, i)
				continue
			}
			size := uint64(pageSize)
			switch {
			case large && level == 1:
				size = 1 << 21
			case large && level == 2:
				size = 1 << 30
			}
			if target+size > c.l.RAM {
				c.bad("%s: a level-%d entry at %#x targets %#x, beyond RAM", space, level+1, table+i*8, target)
				continue
			}
			if level > 0 && !large {
				walk(space, target, level-1)
			}
		}
	}
	for _, s := range c.l.Spaces {
		walk(s.Name, uint64(s.CR3), 3)
	}
}

// roots checks the top tables against each other and the readers' rules.
func (c *checker) roots() {
	kern := c.l.Spaces[0]
	root := uint64(kern.CR3)
	if root != uint64(c.t.DTB) {
		c.bad("the kernel space's table %#x is not the truth's DTB %#x", root, uint64(c.t.DTB))
	}
	if root < rootLow || root > rootHigh {
		c.bad("the kernel's top table %#x lies outside %#x-%#x", root, rootLow, rootHigh)
	}
	top := func(cr3 uint64) []uint64 {
		p, ok := c.page(cr3)
		if !ok {
			return nil
		}
		out := make([]uint64, entries)
		for i := range out {
			out[i] = binary.LittleEndian.Uint64(p[i*8:])
		}
		return out
	}
	selfRefs := func(cr3 uint64, t []uint64) []int {
		var out []int
		for i, e := range t {
			if e&present != 0 && e&frameMask == cr3 {
				out = append(out, i)
			}
		}
		return out
	}
	kt := top(root)
	if kt == nil {
		return
	}
	self := selfRefs(root, kt)
	switch {
	case len(self) != 1:
		c.bad("the kernel's top table refers to itself %d times, not once", len(self))
	case self[0] < selfLow || self[0] > selfHigh:
		c.bad("the kernel's self-reference is at index %#x, outside %#x-%#x", self[0], selfLow, selfHigh)
	}
	kernelLike, empty := 0, [2]int{}
	for i, e := range kt {
		if e == 0 {
			empty[i/halfStart]++
		}
		if i >= halfStart && e&kernelEntryMask == kernelEntry {
			kernelLike++
		}
	}
	if kernelLike < kernelEntries {
		c.bad("the kernel's top table has %d present, writable, supervisor, executable kernel-half entries, fewer than %d", kernelLike, kernelEntries)
	}
	for h, n := range empty {
		if n <= minEmptyPerHalf {
			c.bad("the kernel's top table has %d empty entries in its %s half, not more than %d", n, [2]string{"user", "kernel"}[h], minEmptyPerHalf)
		}
	}
	for _, s := range c.l.Spaces[1:] {
		cr3 := uint64(s.CR3)
		t := top(cr3)
		if t == nil {
			continue
		}
		own := selfRefs(cr3, t)
		if len(own) != 1 || len(self) == 1 && own[0] != self[0] {
			c.bad("%s: its top table does not refer to itself once, at the kernel's index", s.Name)
		}
		for i := halfStart; i < entries; i++ {
			if len(self) == 1 && i == self[0] {
				continue
			}
			if t[i] != kt[i] {
				c.bad("%s: kernel-half entry %#x differs from the kernel's", s.Name, i)
				break
			}
		}
	}
}

func (c *checker) kuser() {
	for _, s := range c.l.Spaces {
		k, okk := c.translate(uint64(s.CR3), kuserKernel)
		u, oku := c.translate(uint64(s.CR3), kuserUser)
		if !okk || !oku || k != u {
			c.bad("%s: the shared user data page is not mapped at %#x and %#x to one frame", s.Name, uint64(kuserKernel), uint64(kuserUser))
		}
	}
}

func (c *checker) lowStub() {
	at := uint64(c.l.LowStub)
	jump, ok1 := c.u64(at)
	cr3, ok2 := c.u64(at + stubCR3)
	switch {
	case !ok1 || !ok2:
		c.bad("the processor start block at %#x is outside RAM", at)
	case jump&stubJumpMask != stubJump:
		c.bad("the processor start block at %#x does not begin with its jump", at)
	case cr3 != uint64(c.t.DTB):
		c.bad("the processor start block holds the table %#x, not the DTB %#x", cr3, uint64(c.t.DTB))
	}
}

type span struct {
	lo, hi uint64
	obj    int
}

func (c *checker) objects() {
	c.objs = map[string][]listing.Object{}
	byName := map[string]int{}
	for i, o := range c.l.Objects {
		if _, dup := byName[o.Name]; dup {
			c.bad("two objects are named %s", o.Name)
		}
		byName[o.Name] = i
	}
	var spans []span
	for i, o := range c.l.Objects {
		cr3, ok := c.spaces[o.Space]
		if !ok {
			c.bad("object %s is in the unlisted space %s", o.Name, o.Space)
			continue
		}
		c.objs[o.Space] = append(c.objs[o.Space], o)
		if o.Size == 0 {
			c.bad("object %s has no size", o.Name)
			continue
		}
		for va := uint64(o.Address); va < uint64(o.Address)+o.Size; {
			n := min(uint64(o.Address)+o.Size-va, pageSize-va&(pageSize-1))
			pa, ok := c.translate(cr3, va)
			if !ok {
				c.bad("object %s (%s) is not mapped at %#x", o.Name, o.Type, va)
				break
			}
			spans = append(spans, span{pa, pa + n, i})
			va += n
		}
		if o.In != "" {
			j, ok := byName[o.In]
			switch {
			case !ok:
				c.bad("object %s lies in the unlisted object %s", o.Name, o.In)
			case c.l.Objects[j].Space != o.Space || o.Address < c.l.Objects[j].Address ||
				uint64(o.Address)+o.Size > uint64(c.l.Objects[j].Address)+c.l.Objects[j].Size:
				c.bad("object %s does not lie inside %s", o.Name, o.In)
			}
		}
		if o.Pool != nil {
			c.pool(o, cr3)
		}
	}
	for s := range c.objs {
		slices.SortFunc(c.objs[s], func(a, b listing.Object) int { return compare(uint64(a.Address), uint64(b.Address)) })
	}
	sort.Slice(spans, func(a, b int) bool { return spans[a].lo < spans[b].lo })
	related := func(a, b int) bool {
		for x := a; ; {
			if x == b {
				return true
			}
			in := c.l.Objects[x].In
			if in == "" {
				break
			}
			x = byName[in]
		}
		return false
	}
	reported := map[[2]int]bool{}
	for i := range spans {
		for j := i + 1; j < len(spans) && spans[j].lo < spans[i].hi; j++ {
			a, b := spans[i].obj, spans[j].obj
			if a == b || related(a, b) || related(b, a) || reported[[2]int{min(a, b), max(a, b)}] {
				continue
			}
			reported[[2]int{min(a, b), max(a, b)}] = true
			c.bad("objects %s and %s share physical bytes at %#x", c.l.Objects[a].Name, c.l.Objects[b].Name, spans[j].lo)
		}
	}
}

func compare(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (c *checker) pool(o listing.Object, cr3 uint64) {
	h := uint64(o.Pool.Header)
	head, ok := c.read(cr3, h, 8)
	switch {
	case !ok:
		c.bad("object %s: its pool header at %#x is not mapped", o.Name, h)
	case string(head[poolTag:poolTag+4]) != o.Pool.Tag:
		c.bad("object %s: its pool header holds the tag %q, not %q", o.Name, head[poolTag:poolTag+4], o.Pool.Tag)
	case uint64(head[poolBlockSize])*poolUnit != o.Pool.Bytes:
		c.bad("object %s: its pool header gives %d bytes, not %d", o.Name, uint64(head[poolBlockSize])*poolUnit, o.Pool.Bytes)
	case uint64(o.Address) < h+poolUnit || uint64(o.Address)+o.Size > h+o.Pool.Bytes:
		c.bad("object %s does not lie inside its pool block at %#x", o.Name, h)
	}
}

// target finds the listed object holding va in a space, or in the kernel's
// space for a kernel-half address.
func (c *checker) target(space string, va uint64) (listing.Object, bool) {
	look := func(s string) (listing.Object, bool) {
		objs := c.objs[s]
		i := sort.Search(len(objs), func(i int) bool { return uint64(objs[i].Address) > va })
		for i--; i >= 0; i-- {
			if o := objs[i]; va < uint64(o.Address)+o.Size {
				return o, true
			}
		}
		return listing.Object{}, false
	}
	if o, ok := look(space); ok {
		return o, true
	}
	if va >= 0xffff800000000000 && space != c.l.Spaces[0].Name {
		return look(c.l.Spaces[0].Name)
	}
	return listing.Object{}, false
}

func (c *checker) links() {
	for _, k := range c.l.Links {
		switch k.Kind {
		case listing.Pointer, listing.List, listing.FastRef, listing.Code:
		default:
			c.bad("a link at %s has the kind %q", k.At, k.Kind)
			continue
		}
		cr3, ok := c.spaces[k.Space]
		if !ok {
			c.bad("a link at %s is in the unlisted space %s", k.At, k.Space)
			continue
		}
		got, ok := c.read64(cr3, uint64(k.At))
		if !ok {
			c.bad("%s: the pointer at %s is not mapped", k.Space, k.At)
			continue
		}
		if k.Kind == listing.FastRef {
			got &^= 0xf
		}
		if got != uint64(k.Value) {
			c.bad("%s: the pointer at %s holds %#x, not %s", k.Space, k.At, got, k.Value)
			continue
		}
		if k.Value == 0 || k.Kind == listing.Code {
			continue
		}
		into, tcr3 := k.Space, cr3
		if k.Target != "" {
			if tcr3, ok = c.spaces[k.Target]; !ok {
				c.bad("%s: the pointer at %s targets the unlisted space %s", k.Space, k.At, k.Target)
				continue
			}
			into = k.Target
		}
		if _, ok := c.target(into, uint64(k.Value)); !ok {
			c.bad("%s: the pointer at %s targets %s, inside no listed object", k.Space, k.At, k.Value)
			continue
		}
		if k.Kind == listing.List {
			back, ok := c.read64(tcr3, uint64(k.Value)+8)
			if !ok || back != uint64(k.At) {
				c.bad("%s: the list entry at %s points at %s, which points back at %#x", k.Space, k.At, k.Value, back)
			}
		}
	}
}

// kernelImage reads the kernel's PE headers through the kernel space.
func (c *checker) kernelImage() {
	cr3, base := uint64(c.l.Spaces[0].CR3), uint64(c.t.KernelBase)
	hdr, ok := c.read(cr3, base, pageSize)
	if !ok {
		c.bad("the kernel image's first page at %#x is not mapped", base)
		return
	}
	le := binary.LittleEndian
	if string(hdr[:2]) != "MZ" {
		c.bad("the kernel image at %#x does not start with MZ", base)
		return
	}
	pe := uint64(le.Uint32(hdr[0x3c:]))
	if pe+0x108 > pageSize || string(hdr[pe:pe+4]) != "PE\x00\x00" {
		c.bad("the kernel image has no PE header in its first page")
		return
	}
	if m := le.Uint16(hdr[pe+4:]); m != 0x8664 {
		c.bad("the kernel image's machine is %#x, not x86-64", m)
	}
	nsec := uint64(le.Uint16(hdr[pe+6:]))
	optSize := uint64(le.Uint16(hdr[pe+20:]))
	opt := pe + 24
	if le.Uint16(hdr[opt:]) != 0x20b {
		c.bad("the kernel image's optional header is not PE32+")
		return
	}
	sizeOfImage := uint64(le.Uint32(hdr[opt+56:]))
	dir := func(i uint64) (uint64, uint64) {
		at := opt + 112 + i*8
		return uint64(le.Uint32(hdr[at:])), uint64(le.Uint32(hdr[at+4:]))
	}
	secs := opt + optSize
	if secs+nsec*40 > pageSize {
		c.bad("the kernel image's section table runs past its first page")
		return
	}
	for i := range nsec {
		s := hdr[secs+i*40:]
		name := strings.TrimRight(string(s[:8]), "\x00")
		vsize, va := uint64(le.Uint32(s[8:])), uint64(le.Uint32(s[12:]))
		if va+vsize > sizeOfImage {
			c.bad("the kernel image's section %s ends at %#x, past SizeOfImage %#x", name, va+vsize, sizeOfImage)
		}
	}
	c.debugRecord(cr3, base, dir)
	c.exports(cr3, base, sizeOfImage, dir)
}

func (c *checker) debugRecord(cr3, base uint64, dir func(uint64) (uint64, uint64)) {
	le := binary.LittleEndian
	rva, size := dir(6)
	tab, ok := c.read(cr3, base+rva, size)
	if rva == 0 || !ok {
		c.bad("the kernel image has no readable debug directory")
		return
	}
	for i := uint64(0); i+28 <= size; i += 28 {
		e := tab[i:]
		if le.Uint32(e[12:]) != 2 { // IMAGE_DEBUG_TYPE_CODEVIEW
			continue
		}
		at, n := uint64(le.Uint32(e[20:])), uint64(le.Uint32(e[16:]))
		if at+n > debugWindow {
			c.bad("the kernel image's debug record at %#x lies beyond its first 4 MiB", at)
			return
		}
		rec, ok := c.read(cr3, base+at, n)
		if !ok || n < 25 || string(rec[:4]) != "RSDS" {
			c.bad("the kernel image's debug record is not an RSDS record")
			return
		}
		g := rec[4:20]
		guid := fmt.Sprintf("%08X%04X%04X%X", le.Uint32(g), le.Uint16(g[4:]), le.Uint16(g[6:]), g[8:16])
		age := le.Uint32(rec[20:])
		name := string(rec[24:])
		if i := strings.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		want := c.t.PDB
		if guid != want.GUID || age != want.Age || !strings.EqualFold(name, want.Name) {
			c.bad("the kernel image names %s %s-%d, not the truth's %s %s-%d", name, guid, age, want.Name, want.GUID, want.Age)
		}
		return
	}
	c.bad("the kernel image has no CodeView debug record")
}

func (c *checker) exports(cr3, base, sizeOfImage uint64, dir func(uint64) (uint64, uint64)) {
	le := binary.LittleEndian
	rva, size := dir(0)
	ed, ok := c.read(cr3, base+rva, 40)
	if rva == 0 || size < 40 || !ok {
		c.bad("the kernel image has no readable export directory")
		return
	}
	n := uint64(le.Uint32(ed[24:]))
	funcs, names, ords := uint64(le.Uint32(ed[28:])), uint64(le.Uint32(ed[32:])), uint64(le.Uint32(ed[36:]))
	found := map[string]uint64{}
	for i := range n {
		nameRVA, ok1 := c.read(cr3, base+names+i*4, 4)
		ord, ok2 := c.read(cr3, base+ords+i*2, 2)
		if !ok1 || !ok2 {
			c.bad("the kernel image's export names are not mapped")
			return
		}
		raw, ok := c.read(cr3, base+uint64(le.Uint32(nameRVA)), 64)
		if !ok {
			continue
		}
		name := string(raw[:max(0, bytes.IndexByte(raw, 0))])
		fn, ok := c.read(cr3, base+funcs+uint64(le.Uint16(ord))*4, 4)
		if !ok {
			continue
		}
		found[name] = uint64(le.Uint32(fn))
	}
	for _, want := range kernelExports {
		at, ok := found[want]
		switch {
		case !ok:
			c.bad("the kernel image does not export %s", want)
		case at == 0 || at >= sizeOfImage:
			c.bad("the kernel image exports %s at %#x, outside the image", want, at)
		}
	}
}
