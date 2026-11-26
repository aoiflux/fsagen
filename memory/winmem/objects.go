package winmem

import (
	"strings"

	"github.com/aoiflux/fsagen/memory/listing"
)

// The object manager's structures: a type object for each kind of object
// the image holds, the table that maps a header's type index to its type,
// the table that finds a header's optional parts, and handle tables.

// objectTypes are the kinds of object the kernel knows, in the order it
// creates their type objects at boot: the type at position i has index
// i+2 in ObTypeIndexTable, whose entry 0 is empty and entry 1 holds the
// kernel's marker 0xbad0b0b0. Readers walk the table until its first empty
// entry, so it has no gaps. [A: the order of Windows 10 and later; the
// image's own table is what readers decode an index by.]
var objectTypes = []string{
	"Type", "Directory", "SymbolicLink", "Token", "Job", "Process", "Thread",
	"UserApcReserve", "IoCompletionReserve", "DebugObject", "Event", "Mutant", "Callback",
	"Semaphore", "Timer", "IRTimer", "Profile", "KeyedEvent", "WindowStation", "Desktop",
	"Composition", "RawInputManager", "TpWorkerFactory", "Adapter", "Controller", "Device",
	"Driver", "IoCompletion", "WaitCompletionPacket", "File", "TmTm", "TmTx", "TmRm", "TmEn",
	"Section", "Session", "Partition", "Key", "ALPC Port", "PowerRequest", "WmiGuid",
	"EtwRegistration", "EtwConsumer",
}

// typeIndex is a type's index in ObTypeIndexTable.
func typeIndex(name string) uint64 {
	for i, n := range objectTypes {
		if n == name {
			return uint64(i) + 2
		}
	}
	panic("no object type " + name)
}

// typeTableMarker is what the kernel keeps in ObTypeIndexTable's entry 1.
const typeTableMarker = 0xbad0b0b0

// objectTags are the pool tags of the types whose objects the image
// allocates; any other type's tag is its name's first four letters.
var objectTags = map[string]string{"Type": "ObjT", "Directory": "Dire", "SymbolicLink": "Symb", "Token": "Toke"}

// optionalHeaders are the object header's optional parts, by their bit in
// InfoMask; each lies before the header, lowest bit nearest.
var optionalHeaders = []string{
	"_OBJECT_HEADER_CREATOR_INFO", "_OBJECT_HEADER_NAME_INFO", "_OBJECT_HEADER_HANDLE_INFO",
	"_OBJECT_HEADER_QUOTA_INFO", "_OBJECT_HEADER_PROCESS_INFO", "_OBJECT_HEADER_AUDIT_INFO",
	"_OBJECT_HEADER_EXTENDED_INFO", "_OBJECT_HEADER_PADDING_INFO",
}

// buildObjectTypes writes the type objects, ObTypeIndexTable, the globals
// that point at the types, and ObpInfoMaskToOffset: for each InfoMask, how
// far before the header its optional parts reach (the sum of the sizes of
// the parts it names).
func (mc *machine) buildObjectTypes() {
	p, k := mc.p, mc.k
	table := mc.gva("ObTypeIndexTable")
	size := p.Size("_OBJECT_TYPE")
	mc.kern.w64(table+8, typeTableMarker)
	for _, name := range objectTypes {
		t := mc.pooled("ObjT", typeIndex("Type"), size)
		mc.types[name] = t
		set := func(path string, v uint64) { k.set("_OBJECT_TYPE", t, path, v) }
		k.listInit(t + p.Off("_OBJECT_TYPE", "TypeList"))
		// The name's buffer is a pool block of its own, as the object
		// manager allocates names ("ObNm").
		k.ustr(t+p.Off("_OBJECT_TYPE", "Name"), mc.pooled("ObNm", 0, uint64(len(utf16z(name)))), name)
		set("Index", typeIndex(name))
		tag := objectTags[name]
		if tag == "" {
			tag = (name + "    ")[:4]
		}
		set("Key", uint64(le.Uint32([]byte(tag))))
		k.pointer(table+8*typeIndex(name), t)
	}
	mc.setPointer("ObpTypeObjectType", mc.types["Type"])
	mc.setPointer("PsProcessType", mc.types["Process"])
	mc.setPointer("PsThreadType", mc.types["Thread"])
	if p.Has("IoFileObjectType") {
		mc.setPointer("IoFileObjectType", mc.types["File"])
	}

	var sizes [8]uint64
	for bit, typ := range optionalHeaders {
		if p.Has(typ) {
			sizes[bit] = p.Size(typ)
		}
	}
	offsets := make([]byte, 256)
	for mask := range offsets {
		var n uint64
		for bit := range 8 {
			if mask&(1<<bit) != 0 {
				n += sizes[bit]
			}
		}
		offsets[mask] = byte(n)
	}
	mc.kern.write(mc.gva("ObpInfoMaskToOffset"), offsets)
}

// countObject adds one object to its type's count.
func (mc *machine) countObject(typeName string) {
	t := mc.types[typeName]
	at := t + mc.p.Off("_OBJECT_TYPE", "TotalNumberOfObjects")
	mc.kern.putUint(at, 4, mc.kern.getUint(at, 4)+1)
}

// setPointer stores a pointer in a global.
func (mc *machine) setPointer(name string, v uint64) { mc.k.pointer(mc.gva(name), v) }

// handleTable is a handle table: its _HANDLE_TABLE and its pages of
// entries, sixteen bytes each, 256 to a page. Handle h is entry h/4; entry
// 0 of each page is not a handle.
type handleTable struct {
	at    uint64
	pages []uint64
	// level1 is the page of page pointers once the table outgrows one page.
	level1 uint64
}

const entriesPerPage = pageSize / 16

// newHandleTable writes an empty handle table of one page for a process
// (owner zero for the kernel's own tables).
func (mc *machine) newHandleTable(owner, pid uint64) *handleTable {
	p, k := mc.p, mc.k
	ht := &handleTable{at: mc.pooled("Obtb", 0, p.Size("_HANDLE_TABLE"))}
	set := func(path string, v uint64) { k.set("_HANDLE_TABLE", ht.at, path, v) }
	if owner != 0 {
		set("QuotaProcess", owner)
	}
	set("UniqueProcessId", pid)
	k.listInit(ht.at + p.Off("_HANDLE_TABLE", "HandleTableList"))
	mc.growHandleTable(ht, 1)
	return ht
}

// growHandleTable gives the table at least n pages of entries: a table of
// one page points at it with level 0; a larger one at a page of page
// pointers with level 1.
func (mc *machine) growHandleTable(ht *handleTable, n int) {
	for len(ht.pages) < n {
		page := mc.paged.allocPages(pageSize)
		mc.rec.object(mc.kern, "handle table page", page, pageSize, nil)
		ht.pages = append(ht.pages, page)
	}
	code := ht.pages[0]
	if len(ht.pages) > 1 {
		if len(ht.pages) > pageSize/8 {
			panic("a handle table of more than one level-1 page")
		}
		if ht.level1 == 0 {
			ht.level1 = mc.paged.allocPages(pageSize)
			mc.rec.object(mc.kern, "handle table directory", ht.level1, pageSize, nil)
		}
		for i, pg := range ht.pages {
			mc.k.pointer(ht.level1+8*uint64(i), pg)
		}
		code = ht.level1 | 1
	}
	mc.k.set("_HANDLE_TABLE", ht.at, "TableCode", code)
	mc.k.set("_HANDLE_TABLE", ht.at, "NextHandleNeedingPool", uint64(len(ht.pages))*entriesPerPage*4)
	mc.rec.link(mc.kern, ht.at+mc.p.Off("_HANDLE_TABLE", "TableCode"), code&^7, listing.FastRef)
}

// setHandle fills the entry of handle value h with an object: target is
// the address the entry encodes (an object's header in a process's table,
// its body in the id table), access the rights it grants.
func (mc *machine) setHandle(ht *handleTable, h, target, access uint64) {
	i := h / 4
	if h == 0 || h%4 != 0 || i%entriesPerPage == 0 {
		panic("not a handle value an entry can hold")
	}
	mc.growHandleTable(ht, int(i/entriesPerPage)+1)
	e := ht.pages[i/entriesPerPage] + (i%entriesPerPage)*16
	set := func(path string, v uint64) { mc.k.set("_HANDLE_TABLE_ENTRY", e, path, v) }
	set("Unlocked", 1)
	set("ObjectPointerBits", target>>4&(1<<44-1))
	set("GrantedAccessBits", access)
}

// nextHandle is the lowest free handle value of a table that hands them
// out in order.
func (ht *handleTable) nextHandle(used int) uint64 {
	n := uint64(used) + 1
	n += n / entriesPerPage // skip each page's entry 0
	if n%entriesPerPage == 0 {
		n++
	}
	return 4 * n
}

// processAllAccess is PROCESS_ALL_ACCESS, the access csrss.exe holds its
// process handles with.
const processAllAccess = 0x1fffff

// buildCidTable writes PspCidTable: the table of process and thread ids,
// each id's entry pointing at its object's body [A: as the kernel's id
// table does, unlike a process's handle table, whose entries point at
// object headers].
func (mc *machine) buildCidTable() {
	ht := mc.newHandleTable(0, 0)
	for _, pr := range mc.procs {
		mc.setHandle(ht, uint64(pr.h.PID), pr.eproc, 0)
		for _, th := range pr.threads {
			mc.setHandle(ht, uint64(th.h.TID), th.ethread, 0)
		}
	}
	mc.setPointer("PspCidTable", ht.at)
}

// buildCsrssHandles gives each csrss.exe a handle to every process of its
// session that started after it, as the Windows subsystem keeps one for
// each process it serves.
func (mc *machine) buildCsrssHandles() {
	bodyAt := mc.p.Off("_OBJECT_HEADER", "Body")
	for i, c := range mc.procs {
		if !c.h.UserSpace || !strings.EqualFold(fileName(c.h.Image), "csrss.exe") {
			continue
		}
		used := 0
		for _, pr := range mc.procs[i+1:] {
			if pr.h.Session != c.h.Session {
				continue
			}
			h := c.handles.nextHandle(used)
			used++
			mc.setHandle(c.handles, h, pr.eproc-bodyAt, processAllAccess)
			hc := pr.eproc - bodyAt + mc.p.Off("_OBJECT_HEADER", "HandleCount")
			mc.kern.putUint(hc, 8, mc.kern.getUint(hc, 8)+1)
			pc := pr.eproc - bodyAt + mc.p.Off("_OBJECT_HEADER", "PointerCount")
			mc.kern.putUint(pc, 8, mc.kern.getUint(pc, 8)+1)
			c.held = append(c.held, heldHandle{value: h, target: pr, access: processAllAccess})
			countHandle := mc.types["Process"] + mc.p.Off("_OBJECT_TYPE", "TotalNumberOfHandles")
			mc.kern.putUint(countHandle, 4, mc.kern.getUint(countHandle, 4)+1)
		}
	}
}

// heldHandle is a handle a process holds.
type heldHandle struct {
	value  uint64
	target *proc
	access uint64
}

// mmProtectToValue is MmProtectToValue: the page protection
// (PAGE_*) of each of the memory manager's 32 protection codes. A code's
// low three bits are the access (no access, read-only, execute,
// execute-read, read-write, write-copy, execute-read-write,
// execute-write-copy); its next two say no-cache, guard or write-combine.
// A code whose access is "no access" is PAGE_NOACCESS whatever its other
// bits.
func mmProtectToValue() []byte {
	access := []uint32{0x01, 0x02, 0x10, 0x20, 0x04, 0x08, 0x40, 0x80}
	modifier := []uint32{0, 0x200, 0x100, 0x400}
	out := make([]byte, 4*32)
	for code := range 32 {
		v := access[code&7]
		if code&7 != 0 {
			v |= modifier[code>>3]
		}
		le.PutUint32(out[4*code:], v)
	}
	return out
}
