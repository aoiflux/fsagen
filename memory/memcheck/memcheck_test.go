package memcheck

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/truth"
)

var le = binary.LittleEndian

// fixture is a tiny machine written the way a generator would: a kernel
// space and one process space, a kernel image stub, the shared user data
// page, a processor start block, a pool block and a few links. It breaks no
// rule; each test then breaks one.
type fixture struct {
	ram   []byte
	next  uint64
	l     *listing.Listing
	t     *truth.Truth
	kern  uint64
	proc  uint64
	kuser uint64
	// addresses the mutations reach for
	head, entry, blockHeader uint64
}

const (
	fxRAM      = 0x400000
	fxSelf     = 0x1ed
	fxKernel   = 0xfffff80000000000
	fxPool     = 0xffffa00000000000
	fxUserData = 0x10000
	fxGUID     = "00112233445566778899AABBCCDDEEFF"
	upperKern  = present | writable
	upperUser  = present | writable | userBit
	leafKern   = present | writable | noExecute
)

func (f *fixture) frame() uint64 {
	pa := f.next
	f.next += pageSize
	return pa
}

func (f *fixture) set(pa, v uint64) { le.PutUint64(f.ram[pa:], v) }
func (f *fixture) get(pa uint64) uint64 {
	return le.Uint64(f.ram[pa:])
}

func (f *fixture) table(t, i, flags uint64) uint64 {
	if e := f.get(t + i*8); e&present != 0 {
		return e & frameMask
	}
	n := f.frame()
	f.set(t+i*8, n|flags)
	return n
}

func (f *fixture) mapPage(cr3, va, pa, leaf uint64) {
	up := uint64(upperKern)
	if va < 0xffff800000000000 {
		up = upperUser
	}
	t := f.table(cr3, index(va, 3), up)
	t = f.table(t, index(va, 2), up)
	t = f.table(t, index(va, 1), up)
	f.set(t+index(va, 0)*8, pa|leaf)
}

func (f *fixture) pa(cr3, va uint64) uint64 {
	c := &checker{phys: bytes.NewReader(f.ram), l: f.l, pages: map[uint64][]byte{}}
	pa, ok := c.translate(cr3, va)
	if !ok {
		panic("fixture: unmapped")
	}
	return pa
}

func (f *fixture) write(cr3, va uint64, b []byte) { copy(f.ram[f.pa(cr3, va):], b) }
func (f *fixture) put(cr3, va, v uint64) {
	b := make([]byte, 8)
	le.PutUint64(b, v)
	f.write(cr3, va, b)
}

func (f *fixture) object(name, typ, space string, va, size uint64) {
	f.l.Objects = append(f.l.Objects, listing.Object{Name: name, Type: typ, Space: space, Address: truth.Addr(va), Size: size})
}

func (f *fixture) link(space string, cr3, at, value uint64, kind string) {
	stored := value
	if kind == listing.FastRef {
		stored |= 7
	}
	f.put(cr3, at, stored)
	f.l.Links = append(f.l.Links, listing.Link{Space: space, At: truth.Addr(at), Value: truth.Addr(value), Kind: kind})
}

func newFixture(root uint64) *fixture {
	f := &fixture{ram: make([]byte, fxRAM), next: root}
	f.kern = f.frame()
	f.set(f.kern+fxSelf*8, f.kern|present|writable|noExecute)
	// Six kernel-half regions, each through its own top entry.
	for _, i := range []uint64{0x100, 0x101, 0x102} {
		f.table(f.kern, i, upperKern)
	}
	f.l = &listing.Listing{Version: listing.Version, RAM: fxRAM, LowStub: 0x1000}
	f.t = &truth.Truth{
		Version: truth.Version, OS: "windows", Build: 26100,
		PDB:        truth.PDB{Name: "ntkrnlmp.pdb", GUID: fxGUID, Age: 1},
		KernelBase: fxKernel, DTB: truth.Addr(f.kern),
		Boot: time.Date(2026, 3, 12, 5, 0, 0, 0, time.UTC), Capture: time.Date(2026, 3, 12, 6, 0, 0, 0, time.UTC),
		Containers: []truth.Container{{Kind: truth.Raw, File: "x.raw"}},
	}
	f.l.Spaces = []listing.Space{{Name: "kernel", CR3: truth.Addr(f.kern)}}

	// The shared user data page, at both its addresses.
	f.kuser = f.frame()
	f.mapPage(f.kern, kuserKernel, f.kuser, leafKern)
	f.mapPage(f.kern, kuserUser, f.kuser, present|userBit|noExecute)
	f.object("kuser", "_KUSER_SHARED_DATA", "kernel", kuserKernel, pageSize)

	// The kernel image: headers, one section, the export and debug data.
	for i := range uint64(3) {
		f.mapPage(f.kern, fxKernel+i*pageSize, f.frame(), present|writable)
	}
	f.object("kernel image", "PE image", "kernel", fxKernel, 3*pageSize)
	f.peHeaders()

	// A pool block with an object whose list entry links to a head that
	// lives in the kernel image, and a fast reference back to the object.
	f.mapPage(f.kern, fxPool, f.frame(), leafKern)
	f.blockHeader = fxPool
	hdr := make([]byte, 16)
	hdr[poolBlockSize] = 0x60 / poolUnit
	copy(hdr[poolTag:], "Proc")
	f.write(f.kern, fxPool, hdr)
	f.entry = fxPool + 0x10
	f.l.Objects = append(f.l.Objects, listing.Object{Name: "proc", Type: "_EPROCESS", Space: "kernel", Address: truth.Addr(f.entry), Size: 0x50,
		Pool: &listing.Pool{Header: truth.Addr(fxPool), Tag: "Proc", Bytes: 0x60}})
	f.head = fxKernel + 0x2f00
	f.object("process list head", "_LIST_ENTRY", "kernel", f.head, 16)
	f.l.Objects[len(f.l.Objects)-1].In = "kernel image"
	f.link("kernel", f.kern, f.head, f.entry, listing.List)
	f.link("kernel", f.kern, f.head+8, f.entry, listing.Pointer)
	f.link("kernel", f.kern, f.entry, f.head, listing.List)
	f.link("kernel", f.kern, f.entry+8, f.head, listing.Pointer)
	f.link("kernel", f.kern, f.entry+0x20, f.entry, listing.FastRef)

	// One process space: the kernel half shared, its own self-reference,
	// the user data page, and a user object pointing at itself.
	f.proc = f.frame()
	for i := uint64(halfStart); i < entries; i++ {
		f.set(f.proc+i*8, f.get(f.kern+i*8))
	}
	f.set(f.proc+fxSelf*8, f.proc|present|writable|noExecute)
	f.mapPage(f.proc, kuserUser, f.kuser, present|userBit|noExecute)
	f.mapPage(f.proc, fxUserData, f.frame(), present|writable|userBit|noExecute)
	f.l.Spaces = append(f.l.Spaces, listing.Space{Name: "pid 8", CR3: truth.Addr(f.proc)})
	f.object("peb", "_PEB", "pid 8", fxUserData, 0x80)
	f.link("pid 8", f.proc, fxUserData+0x18, fxUserData+0x40, listing.Pointer)
	// The kernel object's pointer to the process's PEB, and a code address
	// nothing backs.
	f.link("kernel", f.kern, f.entry+0x28, fxUserData, listing.Pointer)
	f.l.Links[len(f.l.Links)-1].Target = "pid 8"
	f.link("kernel", f.kern, f.entry+0x30, 0x7ff600001000, listing.Code)

	// The processor start block.
	f.set(0x1000, 0x00000001000600e9)
	f.set(0x1000+stubCR3, f.kern)
	return f
}

// peHeaders writes a PE32+ header with one section, an export directory
// naming the three kernel exports and a CodeView record.
func (f *fixture) peHeaders() {
	h := make([]byte, pageSize)
	copy(h, "MZ")
	le.PutUint32(h[0x3c:], 0x80)
	copy(h[0x80:], "PE\x00\x00")
	le.PutUint16(h[0x84:], 0x8664)
	le.PutUint16(h[0x86:], 1)
	le.PutUint16(h[0x94:], 0xf0)
	opt := 0x98
	le.PutUint16(h[opt:], 0x20b)
	le.PutUint32(h[opt+56:], 3*pageSize)
	le.PutUint32(h[opt+112:], 0x2000)    // export directory
	le.PutUint32(h[opt+116:], 0x100)     //
	le.PutUint32(h[opt+112+48:], 0x2400) // debug directory
	le.PutUint32(h[opt+112+52:], 28)
	sec := opt + 0xf0
	copy(h[sec:], ".text")
	le.PutUint32(h[sec+8:], pageSize)
	le.PutUint32(h[sec+12:], pageSize)
	f.write(f.kern, fxKernel, h)

	d := make([]byte, pageSize)
	names := []string{"NtBuildNumber", "PsInitialSystemProcess", "PsLoadedModuleList"}
	le.PutUint32(d[24:], uint32(len(names)))
	le.PutUint32(d[28:], 0x2040)
	le.PutUint32(d[32:], 0x2060)
	le.PutUint32(d[36:], 0x2080)
	for i, n := range names {
		at := 0x20a0 + 0x20*i
		copy(d[at-0x2000:], n)
		le.PutUint32(d[0x40+4*i:], uint32(0x1000+8*i))
		le.PutUint32(d[0x60+4*i:], uint32(at))
		le.PutUint16(d[0x80+2*i:], uint16(i))
	}
	dbg := d[0x400:]
	le.PutUint32(dbg[12:], 2)
	le.PutUint32(dbg[16:], uint32(25+len("ntkrnlmp.pdb")))
	le.PutUint32(dbg[20:], 0x2440)
	rec := d[0x440:]
	copy(rec, "RSDS")
	le.PutUint32(rec[4:], 0x00112233)
	le.PutUint16(rec[8:], 0x4455)
	le.PutUint16(rec[10:], 0x6677)
	copy(rec[12:], []byte{0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	le.PutUint32(rec[20:], 1)
	copy(rec[24:], "ntkrnlmp.pdb")
	f.write(f.kern, fxKernel+0x2000, d)
}

func (f *fixture) check() []string { return Check(bytes.NewReader(f.ram), f.l, f.t) }

func TestFixtureIsSound(t *testing.T) {
	if p := newFixture(0x150000).check(); len(p) > 0 {
		t.Fatalf("%d problems:\n%s", len(p), strings.Join(p, "\n"))
	}
}

// Every rule, broken on purpose, is reported.
func TestCheckNoticesEachRule(t *testing.T) {
	for _, tc := range []struct {
		name   string
		root   uint64
		break_ func(*fixture)
		want   string
	}{
		{"pointer clobbered", 0, func(f *fixture) { f.put(f.kern, f.head+8, f.entry+0x10) }, "holds 0xffffa00000000020"},
		{"list not linked back", 0, func(f *fixture) { f.put(f.kern, f.entry+8, f.entry) }, "which points back at"},
		{"fast reference", 0, func(f *fixture) { f.put(f.kern, f.entry+0x20, f.head) }, "holds 0xfffff80000002f00"},
		{"pointer to nothing", 0, func(f *fixture) {
			for i, k := range f.l.Links {
				if k.Space == "pid 8" {
					f.l.Links[i].Value = fxUserData + 0x800
				}
			}
			f.put(f.proc, fxUserData+0x18, fxUserData+0x800)
		}, "inside no listed object"},
		{"pointer into the wrong space", 0, func(f *fixture) {
			for i := range f.l.Links {
				if f.l.Links[i].Target != "" {
					f.l.Links[i].Target = ""
				}
			}
		}, "targets 0x10000, inside no listed object"},
		{"pointer into an unlisted space", 0, func(f *fixture) {
			for i := range f.l.Links {
				if f.l.Links[i].Target != "" {
					f.l.Links[i].Target = "pid 9"
				}
			}
		}, "targets the unlisted space pid 9"},
		{"code value", 0, func(f *fixture) { f.put(f.kern, f.entry+0x30, 0x7ff600002000) }, "holds 0x7ff600002000"},
		{"link kind", 0, func(f *fixture) { f.l.Links[0].Kind = "rope" }, `kind "rope"`},
		{"objects overlap", 0, func(f *fixture) { f.object("stray", "x", "kernel", f.entry+0x40, 0x20) }, "share physical bytes"},
		{"object unmapped", 0, func(f *fixture) { f.object("far", "x", "kernel", fxPool+0x10000, 8) }, "is not mapped at"},
		{"object not inside", 0, func(f *fixture) { f.l.Objects[len(f.l.Objects)-1].In = "kuser" }, "does not lie inside kuser"},
		{"object space", 0, func(f *fixture) { f.object("lost", "x", "pid 9", 0, 8) }, "unlisted space pid 9"},
		{"pool tag", 0, func(f *fixture) { f.write(f.kern, f.blockHeader+poolTag, []byte("Thre")) }, `tag "Thre"`},
		{"pool size", 0, func(f *fixture) { f.write(f.kern, f.blockHeader+poolBlockSize, []byte{3}) }, "gives 48 bytes, not 96"},
		{"identical table", 0, func(f *fixture) {
			t := f.get(f.kern+0x100*8) & frameMask
			for i := range uint64(entries) {
				f.set(t+i*8, f.kuser|present)
			}
		}, "512 identical entries"},
		{"beyond RAM", 0, func(f *fixture) {
			t := f.get(f.kern+0x101*8) & frameMask
			f.set(t, fxRAM|present)
		}, "beyond RAM"},
		{"top-level large page", 0, func(f *fixture) { f.set(f.kern+0x10*8, 0x200000|present|largeBit) }, "maps a large page"},
		{"two self-references", 0, func(f *fixture) { f.set(f.kern+0x1ee*8, f.kern|present|writable) }, "refers to itself 2 times"},
		{"self-reference index", 0, func(f *fixture) {
			f.set(f.kern+fxSelf*8, 0)
			f.set(f.kern+0x1ff*8, f.kern|present|writable|noExecute)
		}, "outside 0x100-0x1fe"},
		{"few kernel entries", 0, func(f *fixture) {
			for _, i := range []uint64{0x100, 0x101, 0x102} {
				f.set(f.kern+i*8, f.get(f.kern+i*8)|noExecute)
			}
		}, "fewer than 6"},
		{"few empty entries", 0, func(f *fixture) {
			t := f.get(f.kern+0x100*8) & frameMask
			for i := range uint64(200) {
				f.set(f.kern+i*8, t|present)
			}
		}, "empty entries in its user half"},
		{"root outside window", 0x100000, func(f *fixture) {}, "lies outside 0x150000-0xfff000"},
		{"root not the DTB", 0, func(f *fixture) { f.t.DTB++ }, "is not the truth's DTB"},
		{"kernel half not shared", 0, func(f *fixture) { f.set(f.proc+0x102*8, 0) }, "differs from the kernel's"},
		{"process self-reference", 0, func(f *fixture) { f.set(f.proc+fxSelf*8, 0) }, "does not refer to itself once"},
		{"user data page", 0, func(f *fixture) {
			t := f.get(f.proc+index(kuserUser, 3)*8) & frameMask
			t = f.get(t+index(kuserUser, 2)*8) & frameMask
			t = f.get(t+index(kuserUser, 1)*8) & frameMask
			f.set(t+index(kuserUser, 0)*8, f.frame()|present|userBit)
		}, "pid 8: the shared user data page"},
		{"start block jump", 0, func(f *fixture) { f.set(0x1000, 0x90) }, "does not begin with its jump"},
		{"start block table", 0, func(f *fixture) { f.set(0x1000+stubCR3, f.proc) }, "holds the table"},
		{"no MZ", 0, func(f *fixture) { f.write(f.kern, fxKernel, []byte("ZM")) }, "does not start with MZ"},
		{"section past image", 0, func(f *fixture) { f.put(f.kern, fxKernel+0x98+0xf0+8, 0x5000) }, "past SizeOfImage"},
		{"another PDB", 0, func(f *fixture) { f.t.PDB.GUID = "FF" + fxGUID[2:] }, "not the truth's ntkrnlmp.pdb"},
		{"debug record far", 0, func(f *fixture) {
			b := make([]byte, 4)
			le.PutUint32(b, 0x500000)
			f.write(f.kern, fxKernel+0x2400+20, b)
		}, "beyond its first 4 MiB"},
		{"export missing", 0, func(f *fixture) { f.write(f.kern, fxKernel+0x20c0, []byte("Px")) }, "does not export PsInitialSystemProcess"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tc.root
			if root == 0 {
				root = 0x150000
			}
			f := newFixture(root)
			tc.break_(f)
			p := strings.Join(f.check(), "\n")
			if !strings.Contains(p, tc.want) {
				t.Fatalf("got:\n%s\nwant a problem with %q", p, tc.want)
			}
		})
	}
}
