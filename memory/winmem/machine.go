package winmem

import (
	"fmt"
	"slices"
	"time"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/profile"
	"github.com/aoiflux/fsagen/memory/truth"
)

const (
	// lowStubPA is where the boot processor's start block lies.
	lowStubPA = 0x1000
	// kuserVA and kuserUserVA are KUSER_SHARED_DATA's fixed addresses in
	// the kernel and in every process.
	kuserVA     = 0xfffff78000000000
	kuserUserVA = 0x7ffe0000
	// kernelLow and kernelSpan bound where the kernel image lies: 2 MiB
	// aligned inside 0xFFFFF800'00000000-0xFFFFF807'FFFFFFFF.
	kernelLow  = 0xfffff80000000000
	kernelSpan = 0x800000000

	kernelPDB        = "ntkrnlmp.pdb"
	kernelStackBytes = 0x6000
)

// sessionSpace is where 26100's session space keeps the session's id and
// its process list, which its PDB does not type: as 14393's PDB types
// _MM_SESSION_SPACE (SessionId at 8, ProcessList at 0x10), the offsets the
// readers take for 26100 too.
var sessionSpace = struct{ id, list, size uint64 }{8, 0x10, pageSize}

// pooledTypes names what each pool tag the generator allocates holds.
var pooledTypes = map[string]string{
	"Proc": "_EPROCESS", "Thre": "_ETHREAD", "Toke": "_TOKEN", "MmLd": "_KLDR_DATA_TABLE_ENTRY",
	"ObjT": "_OBJECT_TYPE", "Obtb": "_HANDLE_TABLE", "VadS": "_MMVAD_SHORT", "Vad ": "_MMVAD",
	"File": "_FILE_OBJECT", "MmCi": "_CONTROL_AREA", "MmSm": "_SEGMENT", "ObNm": "object name",
}

// The kernel PDB's public symbols carry no types; these are the declared
// widths of the globals the generator writes (ULONG, UCHAR, LARGE_INTEGER,
// pointers).
var globalWidths = map[string]uint64{
	"NtBuildNumber":          4,
	"KeNumberProcessors":     4,
	"ObHeaderCookie":         1,
	"KeBootTime":             8,
	"MmHighestUserAddress":   8,
	"MmSystemRangeStart":     8,
	"MmUserProbeAddress":     8,
	"KdpDataBlockEncoded":    1,
	"PsInitialSystemProcess": 8,
}

// layout is where things lie, drawn from the image's key.
type layout struct {
	firstFrame uint64 // the kernel's top page table, the first frame handed out
	kernelPhys uint64
	kernelBase uint64
	selfRef    uint64 // the top page table's slot that maps the table itself
	// The kernel regions, each in a top-level slot of its own.
	npPool, pagedPool, stacks, sessions uint64
	stamp                               uint32 // the kernel image's TimeDateStamp (U11: the PDB has none)
	cookie                              uint64 // ObHeaderCookie
	ramRuns                             [][2]uint64
}

func drawLayout(cfg Config, p *profile.Profile) layout {
	s := cfg.Key.Derive("layout").Stream()
	mapped := (p.ImageSize() + largePage - 1) &^ (largePage - 1)
	if cfg.RAM < 0x1000000+mapped+0x1000000 {
		panic(fmt.Sprintf("%d MiB of RAM cannot hold a %d MiB kernel and its machine", cfg.RAM>>20, mapped>>20))
	}
	l := layout{
		// Inside 0x150000-0xFFF000, the window both kernel-root scans cover.
		firstFrame: 0x150000 + uint64(s.IntN(0x300))*pageSize,
		kernelPhys: 0x1000000 + uint64(s.IntN(int((cfg.RAM-mapped-0x1000000)/largePage)))*largePage,
		kernelBase: kernelLow + uint64(s.IntN(int((kernelSpan-mapped)/largePage)))*largePage,
		stamp:      uint32(s.Uint64()),
		cookie:     uint64(1 + s.IntN(255)),
		// Frame 0 and the legacy 0xA0000-0xFFFFF hole are not RAM.
		ramRuns: [][2]uint64{{0x1000, 0x9f000}, {0x100000, cfg.RAM}},
	}
	// The self-map and the four regions each take a distinct top-level slot
	// of the kernel half, below KUSER's (0x1EF) and the kernel's (0x1F0).
	slots := []uint64{}
	for len(slots) < 5 {
		i := uint64(0x100 + s.IntN(0x1ef-0x100))
		if !slices.Contains(slots, i) {
			slots = append(slots, i)
		}
	}
	region := func(slot uint64) uint64 {
		return 0xffff000000000000 | slot<<39 | uint64(s.IntN(0x7e00))<<24
	}
	l.selfRef = slots[0]
	l.npPool, l.pagedPool, l.stacks, l.sessions = region(slots[1]), region(slots[2]), region(slots[3]), region(slots[4])
	return l
}

func filetime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000
}

type machine struct {
	h     *host.Host
	p     *profile.Profile
	facts buildFacts
	cfg   Config
	l     layout

	m       *physMem
	kern    *space
	k       typed
	ksize   uint64
	np      *bump
	paged   *bump
	stacks  *bump
	kuser   uint64 // the KUSER_SHARED_DATA frame
	prcbs   []uint64
	kdbg    uint64
	session map[int]uint64 // each session's space, by id
	procs   []*proc
	rec     *recorder
	images  *imageBases
	// types are the type objects, by name; mapped the image files mapped,
	// by lower-cased path.
	types  map[string]uint64
	mapped map[string]*mapped
}

func (mc *machine) gva(name string) uint64 { return mc.l.kernelBase + mc.p.RVA(name) }

func (mc *machine) setGlobal(name string, v uint64) {
	w, ok := globalWidths[name]
	if !ok {
		panic("winmem: no declared width for global " + name)
	}
	mc.kern.putUint(mc.gva(name), w, v)
}

func newMachine(h *host.Host, p *profile.Profile, facts buildFacts, cfg Config) *machine {
	l := drawLayout(cfg, p)
	run := (p.ImageSize() + largePage - 1) &^ (largePage - 1)
	m := &physMem{b: make([]byte, cfg.RAM), next: l.firstFrame, skip: [2]uint64{l.kernelPhys, l.kernelPhys + run}, runs: l.ramRuns}
	rec := newRecorder()
	kern := &space{m: m, cr3: m.frame(), name: kernelSpace, rec: rec}
	if kern.cr3 != l.firstFrame {
		panic("the kernel's top page table is not the first frame")
	}
	m.setU64(kern.cr3+l.selfRef*8, kern.cr3|ptP|ptRW|ptA|ptD|ptNX)
	mc := &machine{h: h, p: p, facts: facts, cfg: cfg, l: l, m: m, kern: kern, k: typed{s: kern, p: p},
		rec: rec, session: map[int]uint64{}, types: map[string]uint64{}, mapped: map[string]*mapped{}}
	// Every kernel region's second-level table exists before any process
	// copies the kernel half, so later kernel mappings reach every process.
	for _, va := range []uint64{l.npPool, l.pagedPool, l.stacks, l.sessions, kuserVA, l.kernelBase} {
		kern.next(kern.cr3, idx(va, 3), upperFlags(va))
	}
	mc.np = &bump{s: kern, next: l.npPool, leaf: kernelData}
	mc.paged = &bump{s: kern, next: l.pagedPool, leaf: kernelData}
	mc.stacks = &bump{s: kern, next: l.stacks, leaf: kernelData}
	mc.images = newImageBases(cfg.Key)
	return mc
}

func (mc *machine) build() {
	mc.buildKernelImage()
	mc.buildKUSER()
	mc.buildLowStub()
	mc.buildGlobals()
	mc.writeKDBG()
	mc.buildModuleList()
	mc.buildPRCBs()
	mc.buildObjectTypes()
	mc.kern.write(mc.gva("MmProtectToValue"), mmProtectToValue())
	live := mc.liveProcesses()
	var ids []int
	for _, p := range live {
		if p.Session >= 0 && !slices.Contains(ids, p.Session) {
			ids = append(ids, p.Session)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		mc.session[id] = mc.buildSession(uint64(id))
	}
	mc.k.listInit(mc.gva("PsActiveProcessHead"))
	mc.k.listInit(mc.gva("KiProcessListHead"))
	for _, p := range live {
		mc.procs = append(mc.procs, mc.buildProcess(p))
	}
	mc.buildCsrssHandles()
	mc.buildCidTable()
	sys := mc.procs[0]
	if sys.h.ID != host.RoleSystem {
		panic("the first process is not System")
	}
	mc.setGlobal("PsInitialSystemProcess", sys.eproc)
	// Each processor is running one of System's threads.
	for i, prcb := range mc.prcbs {
		mc.k.set("_KPRCB", prcb, "CurrentThread", sys.threads[i%len(sys.threads)].ethread)
	}
}

// liveProcesses are the host's processes running at the capture time, in
// start order, System first.
func (mc *machine) liveProcesses() []*host.Process {
	var out []*host.Process
	for _, p := range mc.h.Processes {
		if p.Live(mc.cfg.Capture) {
			out = append(out, p)
		}
	}
	return out
}

func (mc *machine) buildKernelImage() {
	secs := mc.p.Sections
	l := mc.l
	mc.ksize = mc.p.ImageSize()
	mapped := (mc.ksize + largePage - 1) &^ (largePage - 1)
	if mapped < 0x400000 || mapped > 0x1800000 {
		panic(fmt.Sprintf("a kernel run of %#x bytes", mapped))
	}
	for off := uint64(0); off < mapped; off += largePage {
		mc.kern.map2m(l.kernelBase+off, l.kernelPhys+off, ptP|ptRW|ptA|ptD|ptG)
	}
	mc.rec.object(mc.kern, "PE image", l.kernelBase, mc.ksize, nil)
	img := mc.m.b[l.kernelPhys : l.kernelPhys+mapped]
	for _, s := range secs {
		if s.Characteristics&scnCode != 0 {
			for i := s.VirtualAddress; i < s.VirtualAddress+s.VirtualSize; i++ {
				img[i] = 0xcc
			}
		}
	}

	headers := uint32(1 << 31)
	var rdata, edata profile.Section
	for _, s := range secs {
		if s.RawSize > 0 && s.RawPointer < headers {
			headers = s.RawPointer
		}
		switch s.Name {
		case ".rdata":
			rdata = s
		case ".edata":
			edata = s
		}
	}
	if rdata.VirtualAddress == 0 || edata.VirtualAddress == 0 || rdata.VirtualAddress+0x1000 > 0x400000 {
		panic("the kernel image has no .rdata in its first 4 MiB or no .edata")
	}
	// The CodeView record sits early in .rdata, inside the first 4 MiB of
	// the image as the readers require.
	debugRVA := rdata.VirtualAddress + 0x100
	debug := debugDirectory(debugRVA, rdata.RawPointer+0x100, l.stamp, guidBytes(mc.p.PDB.GUID), mc.p.PDB.Age, kernelPDB)
	copy(img[debugRVA:], debug)

	exports := map[string]uint32{}
	for _, n := range []string{"KeBugCheckEx", "KeNumberProcessors", "NtBuildNumber", "PsInitialSystemProcess", "PsLoadedModuleList"} {
		exports[n] = uint32(mc.p.RVA(n))
	}
	exp := exportDirectory(edata.VirtualAddress, l.stamp, "ntoskrnl.exe", exports)
	if uint32(len(exp)) > edata.VirtualSize {
		panic("the export directory overflows .edata")
	}
	copy(img[edata.VirtualAddress:], exp)

	hdr := peHeaderPage(peSpec{
		base:            l.kernelBase,
		entry:           uint32(mc.p.RVA("KiSystemStartup")),
		sizeOfImage:     uint32(mc.ksize),
		sizeOfHeaders:   headers,
		fileAlignment:   pageSize,
		timestamp:       l.stamp,
		characteristics: 0x0022, // executable, large-address aware
		subsystem:       1,      // native
		dllChars:        0x4160, // high-entropy VA, dynamic base, NX, CFG
		sections:        secs,
		export:          dataDir{edata.VirtualAddress, uint32(len(exp))},
		debug:           dataDir{debugRVA, debugBytes},
	})
	copy(img, hdr)
}

func (mc *machine) buildKUSER() {
	mc.kuser = mc.m.frame()
	mc.kern.map4k(kuserVA, mc.kuser, kernelData)
	mc.kern.map4k(kuserUserVA, mc.kuser, userRO)
	mc.rec.object(mc.kern, "_KUSER_SHARED_DATA", kuserVA, pageSize, nil)
	t, at := mc.k, uint64(kuserVA)
	set := func(path string, v uint64) { t.set("_KUSER_SHARED_DATA", at, path, v) }
	up := uint64(mc.cfg.Capture.Sub(mc.h.Boot) / 100)
	now := filetime(mc.cfg.Capture)
	set("TickCountMultiplier", 0x0fa00000)
	set("InterruptTime.LowPart", up&0xffffffff)
	set("InterruptTime.High1Time", up>>32)
	set("InterruptTime.High2Time", up>>32)
	set("SystemTime.LowPart", now&0xffffffff)
	set("SystemTime.High1Time", now>>32)
	set("SystemTime.High2Time", now>>32)
	set("ImageNumberLow", 0x8664)
	set("ImageNumberHigh", 0x8664)
	t.bytes("_KUSER_SHARED_DATA", at, "NtSystemRoot", utf16le(`C:\Windows`))
	set("NtProductType", 1)
	set("ProductTypeIsValid", 1)
	set("NativeProcessorArchitecture", 9)
	set("NtMajorVersion", 10)
	set("NtMinorVersion", 0)
	if mc.p.Has("_KUSER_SHARED_DATA.NtBuildNumber") {
		set("NtBuildNumber", uint64(mc.cfg.Build))
	}
	set("ActiveProcessorCount", host.Processors)
	set("ActiveGroupCount", 1)
	set("NumberOfPhysicalPages", mc.ramPages())
	set("TickCountQuad", up/156250)
}

func (mc *machine) ramPages() uint64 {
	var n uint64
	for _, r := range mc.l.ramRuns {
		n += (r[1] - r[0]) / pageSize
	}
	return n
}

// buildLowStub writes the processor start block the boot processor leaves
// in low memory. The PDB does not type it; the fields are the ones the
// readers document: a 16-bit near jump at 0 (E9, rel16 0x06xx), the
// completion flag at 4, the long-mode target (the kernel entry) at 0x70 and
// the kernel CR3 at 0xA0.
func (mc *machine) buildLowStub() {
	b := mc.m.b[lowStubPA:]
	b[0], b[1], b[2] = 0xe9, 0xa0, 0x06
	le.PutUint32(b[4:], 1)
	le.PutUint64(b[0x70:], mc.gva("KiSystemStartup"))
	le.PutUint64(b[0xa0:], mc.kern.cr3)
}

func (mc *machine) buildGlobals() {
	build := uint64(mc.cfg.Build)
	mc.setGlobal("NtBuildNumber", 0xf0000000|build)
	mc.setGlobal("KeNumberProcessors", host.Processors)
	mc.setGlobal("ObHeaderCookie", mc.l.cookie)
	mc.setGlobal("KeBootTime", filetime(mc.h.Boot))
	mc.setGlobal("MmHighestUserAddress", 0x7ffffffeffff)
	mc.setGlobal("MmSystemRangeStart", kernelHalfStart)
	mc.setGlobal("MmUserProbeAddress", 0x7fffffff0000)
	mc.setGlobal("KdpDataBlockEncoded", 0) // KDBG stays plain text (plan §3.6 deviation)
	mc.k.listInit(mc.gva("PsLoadedModuleList"))

	// KdVersionBlock (_DBGKD_GET_VERSION64, typed by the PDB).
	vb := mc.gva("KdVersionBlock")
	set := func(path string, v uint64) { mc.k.set("_DBGKD_GET_VERSION64", vb, path, v) }
	set("MajorVersion", 0xf)
	set("MinorVersion", build)
	set("ProtocolVersion", 6)
	set("KdSecondaryVersion", 2)
	set("Flags", 0x47) // MP, DATA, PTR64, PARTITIONS
	set("MachineType", 0x8664)
	set("MaxPacketType", 0x0c)
	set("MaxStateChange", 3)
	set("MaxManipulate", 0x33)
	set("KernBase", mc.l.kernelBase)
	set("PsLoadedModuleList", mc.gva("PsLoadedModuleList"))
	set("DebuggerDataList", mc.gva("KdpDebuggerDataListHead"))

	mc.kdbg = mc.gva("KdDebuggerDataBlock")
	mc.k.listInit(mc.gva("KdpDebuggerDataListHead"))
	mc.k.listAppend(mc.gva("KdpDebuggerDataListHead"), mc.kdbg)
}

// writeKDBG fills KDDEBUGGER_DATA64 by the public wdbgexts.h layout, which
// the PDB does not type. Fields the model has no value for stay zero.
func (mc *machine) writeKDBG() {
	k := mc.kern
	at := mc.kdbg
	k.putUint(at+0x10, 4, 0x4742444b) // OwnerTag "KDBG"
	k.putUint(at+0x14, 4, uint64(mc.facts.kdbgSize))
	q := func(off uint64, v uint64) { k.w64(at+off, v) }
	q(0x18, mc.l.kernelBase)
	q(0x48, mc.gva("PsLoadedModuleList"))
	q(0x50, mc.gva("PsActiveProcessHead"))
	q(0x58, mc.gva("PspCidTable"))
	q(0x98, mc.gva("ObpRootDirectoryObject"))
	q(0xa0, mc.gva("ObpTypeObjectType"))
	q(0xc0, mc.gva("MmPfnDatabase"))
	q(0x1c8, mc.gva("MmHighestUserAddress"))
	q(0x1d0, mc.gva("MmSystemRangeStart"))
	q(0x1d8, mc.gva("MmUserProbeAddress"))
	q(0x218, mc.gva("KiProcessorBlock"))
	// NtBuildLab and CmNtCSDVersion: the block points at the kernel's own
	// globals; the build-lab text is the build's, with no service pack.
	q(0x208, mc.gva("NtBuildLab"))
	k.write(mc.gva("NtBuildLab"), append([]byte(mc.facts.lab), 0))
	q(0x268, mc.gva("CmNtCSDVersion"))
	h := func(off uint64, v uint64) { k.putUint(at+off, 2, v) }
	p := mc.p
	h(0x29a, p.Off("_KTHREAD", "Teb"))
	h(0x29c, p.Off("_KTHREAD", "KernelStack"))
	h(0x29e, p.Off("_KTHREAD", "InitialStack"))
	h(0x2a0, p.Off("_KTHREAD", "ApcState.Process"))
	h(0x2a2, p.Off("_KTHREAD", "State"))
	h(0x2a8, p.Size("_EPROCESS"))
	h(0x2aa, p.Off("_EPROCESS", "Peb"))
	h(0x2ac, p.Off("_EPROCESS", "InheritedFromUniqueProcessId"))
	h(0x2ae, p.Off("_EPROCESS", "Pcb.DirectoryTableBase"))
	h(0x2b0, p.Size("_KPRCB"))
	h(0x2b4, p.Off("_KPRCB", "CurrentThread"))
	h(0x2be, p.Off("_KPRCB", "Number"))
	h(0x2c0, p.Size("_ETHREAD"))
}

func (mc *machine) buildModuleList() {
	const fullName, baseName = `\SystemRoot\system32\ntoskrnl.exe`, `ntoskrnl.exe`
	size := mc.p.Size("_KLDR_DATA_TABLE_ENTRY")
	strBytes := uint64(2*len(fullName) + 2 + 2*len(baseName) + 2)
	e := mc.pooled("MmLd", 0, size+strBytes)
	t := mc.k
	set := func(path string, v uint64) { t.set("_KLDR_DATA_TABLE_ENTRY", e, path, v) }
	set("DllBase", mc.l.kernelBase)
	set("EntryPoint", mc.gva("KiSystemStartup"))
	set("SizeOfImage", mc.ksize)
	set("TimeDateStamp", uint64(mc.l.stamp))
	set("LoadCount", 1)
	buf := e + size
	n := t.ustr(e+mc.p.Off("_KLDR_DATA_TABLE_ENTRY", "FullDllName"), buf, fullName)
	t.ustr(e+mc.p.Off("_KLDR_DATA_TABLE_ENTRY", "BaseDllName"), buf+n, baseName)
	t.listAppend(mc.gva("PsLoadedModuleList"), e+mc.p.Off("_KLDR_DATA_TABLE_ENTRY", "InLoadOrderLinks"))
}

// buildPRCBs writes each processor's control region and its block, and
// lists the blocks in KiProcessorBlock.
func (mc *machine) buildPRCBs() {
	size := mc.p.Size("_KPCR")
	for i := range uint64(host.Processors) {
		pcr := mc.np.allocPages(size)
		mc.rec.object(mc.kern, "_KPCR", pcr, size, nil)
		prcb := pcr + mc.p.Off("_KPCR", "Prcb")
		set := func(path string, v uint64) { mc.k.set("_KPCR", pcr, path, v) }
		set("Self", pcr)
		set("CurrentPrcb", prcb)
		set("KdVersionBlock", mc.gva("KdVersionBlock"))
		set("MajorVersion", 1)
		set("MinorVersion", 1)
		mc.k.set("_KPRCB", prcb, "Number", i)
		mc.k.pointer(mc.gva("KiProcessorBlock")+8*i, prcb)
		mc.prcbs = append(mc.prcbs, prcb)
	}
}

// buildSession writes a session's space: its id and its process list,
// through the PDB's _MM_SESSION_SPACE where the build types it.
func (mc *machine) buildSession(id uint64) uint64 {
	idOff, listOff, size := sessionSpace.id, sessionSpace.list, sessionSpace.size
	if mc.p.Has("_MM_SESSION_SPACE") {
		idOff, listOff = mc.p.Off("_MM_SESSION_SPACE", "SessionId"), mc.p.Off("_MM_SESSION_SPACE", "ProcessList")
		size = mc.p.Size("_MM_SESSION_SPACE")
	}
	pages := (size + pageSize - 1) &^ (pageSize - 1)
	va := mc.l.sessions + id*((pages+0xffff)&^0xffff)
	mc.kern.mapNew(va, pages, kernelData)
	mc.rec.object(mc.kern, "session space", va, size, nil)
	mc.kern.putUint(va+idOff, 4, id)
	mc.k.listInit(va + listOff)
	return va
}

// sessionList is where a session space's process list lies.
func (mc *machine) sessionList(space uint64) uint64 {
	if mc.p.Has("_MM_SESSION_SPACE") {
		return space + mc.p.Off("_MM_SESSION_SPACE", "ProcessList")
	}
	return space + sessionSpace.list
}

// pooled allocates a nonpaged pool block holding a _POOL_HEADER, then, when
// typeIndex is nonzero, an _OBJECT_HEADER, then the body, and returns the
// body's address.
func (mc *machine) pooled(tag string, typeIndex uint64, body uint64) uint64 {
	hdr := uint64(0)
	bodyAt := mc.p.Off("_OBJECT_HEADER", "Body")
	if typeIndex != 0 {
		hdr = bodyAt
	}
	total := (0x10 + hdr + body + 15) &^ 15
	if total > 0xff0 {
		panic(fmt.Sprintf("a %s block of %#x bytes is not a small pool block", tag, total))
	}
	blk := mc.np.alloc(total)
	pool := &listing.Pool{Header: truth.Addr(blk), Tag: tag, Bytes: total}
	t := mc.k
	t.set("_POOL_HEADER", blk, "BlockSize", total/16)
	t.set("_POOL_HEADER", blk, "PoolType", 2) // nonpaged
	t.bytes("_POOL_HEADER", blk, "PoolTag", []byte(tag))
	if typeIndex == 0 {
		mc.rec.object(mc.kern, pooledTypes[tag], blk+0x10, body, pool)
		return blk + 0x10
	}
	oh := blk + 0x10
	mc.rec.object(mc.kern, "_OBJECT_HEADER", oh, bodyAt, pool)
	mc.rec.object(mc.kern, pooledTypes[tag], oh+bodyAt, body, pool)
	t.set("_OBJECT_HEADER", oh, "PointerCount", 1)
	t.set("_OBJECT_HEADER", oh, "TypeIndex", typeIndex^mc.l.cookie^(oh>>8&0xff))
	return oh + bodyAt
}
