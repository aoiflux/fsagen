package winmem

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/profile"
	"github.com/aoiflux/fsagen/prng"
)

// userImageStamp is every user image header's TimeDateStamp; the loader
// copies it into the image's loader entry, as cdb checks.
const userImageStamp = 0x6a1f0c3e

// proc is a process as the image holds it.
type proc struct {
	h       *host.Process
	s       *space
	eproc   uint64
	peb     uint64
	heap    uint64
	stacks  uint64
	threads []*thread
	modules []module
	handles *handleTable
	held    []heldHandle
	regions []*region
}

type thread struct {
	h       *host.Thread
	ethread uint64
	teb     uint64
	stack   uint64 // the user stack's reservation
	// start and win32Start are where the thread began in the kernel's view
	// and in its own code's.
	start, win32Start uint64
}

// module is an image mapped in a process: the host's image at the base
// the machine loaded it at.
type module struct {
	path       string
	base, size uint64
	// init says the image is on the loader's initialization list: every
	// DLL is, the program is not.
	init bool
}

// imageBases is where each image lies. Windows relocates an image once per
// boot and maps it at that base in every process that loads it, so a base
// is drawn per path: a program's in 0x7FF6'0000'0000-0x7FF7'FFFF'0000, the
// DLLs top-down from below 0x7FFE'0000'0000 so no two overlap.
type imageBases struct {
	key     prng.Key
	exe     map[string]uint64
	dll     map[string]uint64
	dllNext uint64
}

func newImageBases(k prng.Key) *imageBases {
	s := k.Derive("dll-top").Stream()
	return &imageBases{key: k, exe: map[string]uint64{}, dll: map[string]uint64{},
		dllNext: 0x7ffd00000000 - uint64(s.IntN(0x8000))<<16}
}

func (b *imageBases) base(path string, size uint64, program bool) uint64 {
	key := strings.ToLower(path)
	if program {
		if v, ok := b.exe[key]; ok {
			return v
		}
		s := b.key.Derive("exe-base", key).Stream()
		v := 0x7ff600000000 + uint64(s.IntN(0x1ffff-int(size>>16)))<<16
		b.exe[key] = v
		return v
	}
	if v, ok := b.dll[key]; ok {
		return v
	}
	s := b.key.Derive("dll-gap", key).Stream()
	b.dllNext -= ((size + 0xffff) &^ 0xffff) + uint64(s.IntN(0x40))<<16
	b.dll[key] = b.dllNext
	return b.dllNext
}

// newProcessSpace shares the kernel half and has its own self-map.
func (mc *machine) newProcessSpace(name string) *space {
	s := &space{m: mc.m, cr3: mc.m.frame(), rec: mc.rec, name: name}
	for i := uint64(256); i < 512; i++ {
		mc.m.setU64(s.cr3+i*8, mc.m.u64(mc.kern.cr3+i*8))
	}
	mc.m.setU64(s.cr3+mc.l.selfRef*8, s.cr3|ptP|ptRW|ptA|ptD|ptNX)
	s.map4k(kuserUserVA, mc.kuser, userRO)
	return s
}

// liveThreads are a process's threads that had started by the capture.
func (mc *machine) liveThreads(p *host.Process) []*host.Thread {
	var out []*host.Thread
	for _, t := range p.Threads {
		if !t.Start.After(mc.cfg.Capture) {
			out = append(out, t)
		}
	}
	return out
}

func (mc *machine) buildProcess(hp *host.Process) *proc {
	pr := &proc{h: hp, s: mc.kern}
	if hp.PID != 4 {
		pr.s = mc.newProcessSpace(fmt.Sprintf("pid %d", hp.PID))
		mc.rec.cur = pr.s.name
		defer func() { mc.rec.cur = "" }()
	}
	for _, t := range mc.liveThreads(hp) {
		pr.threads = append(pr.threads, &thread{h: t})
	}
	p, k := mc.p, mc.k
	pr.eproc = mc.pooled("Proc", typeIndex("Process"), p.Size("_EPROCESS"))
	e := pr.eproc
	set := func(path string, v uint64) { k.set("_EPROCESS", e, path, v) }
	set("Pcb.Header.Type", 3) // ProcessObject
	k.listInit(e + p.Off("_EPROCESS", "Pcb.Header.WaitListHead"))
	set("Pcb.DirectoryTableBase", pr.s.cr3)
	k.listInit(e + p.Off("_EPROCESS", "Pcb.ThreadListHead"))
	k.listInit(e + p.Off("_EPROCESS", "ThreadListHead"))
	set("UniqueProcessId", uint64(hp.PID))
	set("InheritedFromUniqueProcessId", uint64(hp.PPID))
	k.bytes("_EPROCESS", e, "ImageFileName", []byte(StoredName(imageName(hp))))
	mc.countObject("Process")
	set("CreateTime", filetime(hp.Start))
	set("ExitStatus", 0x103) // STATUS_PENDING: still running
	set("ActiveThreads", uint64(len(pr.threads)))
	if hp.Session >= 0 {
		// A process in a session points at the session space and says so in
		// its flags; WinDbg trusts the flag, not the pointer (found in M1).
		space := mc.session[hp.Session]
		set("Session", space)
		set("ProcessInSession", 1)
		k.listAppend(mc.sessionList(space), e+p.Off("_EPROCESS", "SessionProcessLinks"))
	}
	// _EX_FAST_REF: the token's address with a reference count in the low
	// four bits.
	tok := mc.buildToken(hp)
	set("Token.Value", tok|7)
	mc.rec.link(mc.kern, e+p.Off("_EPROCESS", "Token.Value"), tok, listing.FastRef)
	if nt := KernelPath(hp); nt != "" {
		// SeAuditProcessCreationInfo.ImageFileName: an OBJECT_NAME_INFORMATION
		// (a UNICODE_STRING and its buffer) in paged pool [A: no pool header].
		n := 16 + uint64(2*len(nt)+2)
		at := mc.paged.alloc(n)
		mc.rec.object(mc.kern, "_OBJECT_NAME_INFORMATION", at, n, nil)
		k.ustr(at, at+16, nt)
		set("SeAuditProcessCreationInfo.ImageFileName", at)
	}
	k.listAppend(mc.gva("PsActiveProcessHead"), e+p.Off("_EPROCESS", "ActiveProcessLinks"))
	k.listAppend(mc.gva("KiProcessListHead"), e+p.Off("_EPROCESS", "Pcb.ProcessListEntry"))
	pr.handles = mc.newHandleTable(e, uint64(hp.PID))
	set("ObjectTable", pr.handles.at)

	if hp.UserSpace {
		mc.buildUser(pr)
		set("Peb", pr.peb)
		set("SectionBaseAddress", pr.modules[0].base)
		if p.Has("_EPROCESS.ImageFilePointer") {
			set("ImageFilePointer", mc.mapped[strings.ToLower(pr.modules[0].path)].file)
		}
	}
	for i, t := range pr.threads {
		mc.buildThread(pr, t, i)
	}
	return pr
}

func (mc *machine) buildThread(pr *proc, th *thread, i int) {
	p, k := mc.p, mc.k
	hp := pr.h
	t := mc.pooled("Thre", typeIndex("Thread"), p.Size("_ETHREAD"))
	mc.countObject("Thread")
	th.ethread = t
	set := func(path string, v uint64) { k.set("_ETHREAD", t, path, v) }
	set("Tcb.Header.Type", 6) // ThreadObject
	k.listInit(t + p.Off("_ETHREAD", "Tcb.Header.WaitListHead"))
	set("Tcb.Process", pr.eproc)
	set("Tcb.ApcState.Process", pr.eproc)
	set("Tcb.State", 5) // Waiting
	stack := mc.stacks.allocPages(kernelStackBytes)
	mc.rec.object(mc.kern, "kernel stack", stack, kernelStackBytes, nil)
	top := stack + kernelStackBytes
	set("Tcb.StackLimit", stack)
	set("Tcb.StackBase", top)
	set("Tcb.InitialStack", top-0x200)
	set("Tcb.KernelStack", top-0x200-0x400)
	set("Cid.UniqueProcess", uint64(hp.PID))
	set("Cid.UniqueThread", uint64(th.h.TID))
	set("CreateTime", filetime(th.h.Start))
	if th.teb != 0 {
		set("Tcb.Teb", th.teb)
		set("Tcb.WaitReason", 6) // UserRequest
		// The first thread starts at the program's entry, the others in
		// ntdll.dll's thread pool [A: an address in a stub image].
		th.win32Start = pr.modules[0].base + pageSize
		if i > 0 {
			th.win32Start = pr.modules[1].base + 2*pageSize
		}
		th.start = pr.modules[1].base + pageSize
		set("Win32StartAddress", th.win32Start)
		set("StartAddress", th.start)
	} else {
		th.start = mc.gva("KiSystemStartup")
		set("StartAddress", th.start)
	}
	k.listAppend(pr.eproc+p.Off("_EPROCESS", "Pcb.ThreadListHead"), t+p.Off("_ETHREAD", "Tcb.ThreadListEntry"))
	k.listAppend(pr.eproc+p.Off("_EPROCESS", "ThreadListHead"), t+p.Off("_ETHREAD", "ThreadListEntry"))
}

// userPlace is where a process's PEB (its TEBs follow it) and heap lie,
// drawn per process from the image's key.
func (mc *machine) userPlace(hp *host.Process) (peb, heap, stacks uint64) {
	s := mc.cfg.Key.Derive("user", hp.ID).Stream()
	peb = uint64(0x10+s.IntN(0xe0))<<32 | uint64(s.IntN(0xffff))<<16
	heap = 0x10000000000 | uint64(s.IntN(0xffff))<<24
	stacks = uint64(1+s.IntN(0xe))<<32 | uint64(s.IntN(0xe00))<<20
	return peb, heap, stacks
}

// heapReserve is each process heap's reservation.
const heapReserve = 0x100000

// buildUser lays out a user process: its images' header pages, PEB, a TEB
// per thread, the process parameters, environment and the loader's lists
// in the process heap.
func (mc *machine) buildUser(pr *proc) {
	hp := pr.h
	s := pr.s
	p := mc.p
	u := typed{s: s, p: p}
	pr.peb, pr.heap, pr.stacks = mc.userPlace(hp)

	for i, m := range hp.Modules {
		base := mc.images.base(m.Path, m.Size, i == 0)
		pr.modules = append(pr.modules, module{path: m.Path, base: base, size: m.Size, init: i > 0})
	}
	for i, md := range pr.modules {
		chars, dllChars, subsystem, entry := uint16(0x0022), uint16(0xc160), uint16(2), uint32(pageSize)
		if i > 0 {
			chars, dllChars, entry = 0x2022, 0x4160, 0
		}
		if strings.EqualFold(fileName(md.path), "smss.exe") || i == 1 {
			subsystem = 1 // native
		}
		hdr := peHeaderPage(peSpec{
			base: md.base, entry: entry, sizeOfImage: uint32(md.size), sizeOfHeaders: 0x400,
			fileAlignment: 0x200, timestamp: userImageStamp, characteristics: chars,
			subsystem: subsystem, dllChars: dllChars,
			sections: imageSections(md.size),
		})
		f := mc.m.frame()
		copy(mc.m.b[f:], hdr)
		s.map4k(md.base, f, userRO)
		mc.rec.object(s, "PE headers", md.base, pageSize, nil)
	}

	heap := &bump{s: s, next: pr.heap, leaf: userData}

	// PEB, then a TEB per thread after it.
	pebPages := (p.Size("_PEB") + pageSize - 1) &^ (pageSize - 1)
	tebPages := (p.Size("_TEB") + pageSize - 1) &^ (pageSize - 1)
	s.mapNew(pr.peb, pebPages, userData)
	mc.rec.object(s, "_PEB", pr.peb, p.Size("_PEB"), nil)
	for i, th := range pr.threads {
		th.teb = pr.peb + 0x2000 + uint64(i)*tebPages
		s.mapNew(th.teb, tebPages, userData)
		mc.rec.object(s, "_TEB", th.teb, p.Size("_TEB"), nil)
		teb := func(path string, v uint64) { u.set("_TEB", th.teb, path, v) }
		teb("NtTib.Self", th.teb)
		// The thread's stack: a reservation with its top pages committed.
		th.stack = pr.stacks + uint64(i)*0x100000
		top := th.stack + userStackReserve
		s.mapNew(top-userStackCommit, userStackCommit, userData)
		mc.rec.object(s, "user stack", top-userStackCommit, userStackCommit, nil)
		teb("NtTib.StackBase", top)
		teb("NtTib.StackLimit", top-userStackCommit)
		teb("ClientId.UniqueProcess", uint64(hp.PID))
		teb("ClientId.UniqueThread", uint64(th.h.TID))
		teb("ProcessEnvironmentBlock", pr.peb)
	}
	peb := func(path string, v uint64) { u.set("_PEB", pr.peb, path, v) }
	peb("ImageBaseAddress", pr.modules[0].base)
	peb("ProcessHeap", pr.heap)
	peb("OSMajorVersion", 10)
	peb("OSMinorVersion", 0)
	peb("OSBuildNumber", uint64(mc.cfg.Build))
	peb("OSPlatformId", 2)
	sub := uint64(2)
	if strings.EqualFold(fileName(hp.Image), "smss.exe") {
		sub = 1
	}
	peb("ImageSubsystem", sub)
	peb("ImageSubsystemMajorVersion", 10)
	peb("NumberOfProcessors", host.Processors)
	if hp.Session >= 0 {
		peb("SessionId", uint64(hp.Session))
	}

	// Process parameters, normalized, with their strings after them; the
	// environment block after those.
	env := environmentBlock(hp.Environment)
	strs := []string{hp.Cwd, hp.Image, hp.CommandLine, hp.Image}
	need := p.Size("_RTL_USER_PROCESS_PARAMETERS")
	for _, x := range strs {
		need += uint64(len(utf16z(x)))
	}
	pp := heap.alloc(need)
	envAt := heap.alloc(uint64(len(env)))
	mc.rec.object(s, "_RTL_USER_PROCESS_PARAMETERS", pp, need, nil)
	mc.rec.object(s, "environment block", envAt, uint64(len(env)), nil)
	s.write(envAt, env)
	rpp := func(path string, v uint64) { u.set("_RTL_USER_PROCESS_PARAMETERS", pp, path, v) }
	rpp("MaximumLength", need)
	rpp("Length", need)
	rpp("Flags", 1) // normalized
	rpp("Environment", envAt)
	rpp("EnvironmentSize", uint64(len(env)))
	buf := pp + p.Size("_RTL_USER_PROCESS_PARAMETERS")
	for i, path := range []string{"CurrentDirectory.DosPath", "ImagePathName", "CommandLine", "WindowTitle"} {
		buf += u.ustr(pp+p.Off("_RTL_USER_PROCESS_PARAMETERS", path), buf, strs[i])
	}
	peb("ProcessParameters", pp)

	// Loader data: the images in load order on the load and memory lists,
	// the DLLs on the initialization list.
	ldr := heap.alloc(p.Size("_PEB_LDR_DATA"))
	mc.rec.object(s, "_PEB_LDR_DATA", ldr, p.Size("_PEB_LDR_DATA"), nil)
	u.set("_PEB_LDR_DATA", ldr, "Length", p.Size("_PEB_LDR_DATA"))
	u.set("_PEB_LDR_DATA", ldr, "Initialized", 1)
	for _, l := range []string{"InLoadOrderModuleList", "InMemoryOrderModuleList", "InInitializationOrderModuleList"} {
		u.listInit(ldr + p.Off("_PEB_LDR_DATA", l))
	}
	peb("Ldr", ldr)
	for i, md := range pr.modules {
		esz := p.Size("_LDR_DATA_TABLE_ENTRY")
		name := fileName(md.path)
		n := esz + uint64(len(utf16z(md.path))+len(utf16z(name)))
		ent := heap.alloc(n)
		mc.rec.object(s, "_LDR_DATA_TABLE_ENTRY", ent, n, nil)
		set := func(path string, v uint64) { u.set("_LDR_DATA_TABLE_ENTRY", ent, path, v) }
		set("DllBase", md.base)
		set("SizeOfImage", md.size)
		if i == 0 {
			set("EntryPoint", md.base+pageSize)
		}
		set("ObsoleteLoadCount", 0xffff)
		set("TimeDateStamp", userImageStamp) // equals the image header's, as cdb checks
		set("LoadTime", filetime(hp.Start))
		w := u.ustr(ent+p.Off("_LDR_DATA_TABLE_ENTRY", "FullDllName"), ent+esz, md.path)
		u.ustr(ent+p.Off("_LDR_DATA_TABLE_ENTRY", "BaseDllName"), ent+esz+w, name)
		u.listAppend(ldr+p.Off("_PEB_LDR_DATA", "InLoadOrderModuleList"), ent+p.Off("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks"))
		u.listAppend(ldr+p.Off("_PEB_LDR_DATA", "InMemoryOrderModuleList"), ent+p.Off("_LDR_DATA_TABLE_ENTRY", "InMemoryOrderLinks"))
		if md.init {
			u.listAppend(ldr+p.Off("_PEB_LDR_DATA", "InInitializationOrderModuleList"), ent+p.Off("_LDR_DATA_TABLE_ENTRY", "InInitializationOrderLinks"))
		}
	}
	if heap.next > pr.heap+heapReserve {
		panic("a process heap outgrew its reservation")
	}

	// The VADs: one per image, mapping the image file, and the private
	// regions.
	var rs []*region
	for _, md := range pr.modules {
		rs = append(rs, &region{start: md.base, end: md.base + md.size - 1, image: mc.mapImage(md.path, md.size), protection: mmExecuteWriteCopy})
	}
	mc.buildVADs(pr, append(rs, mc.userRegions(pr, tebPages, heapReserve)...))
}

// imageSections is a stub image's section table: code in the first half,
// data in the second.
func imageSections(size uint64) []profile.Section {
	half := uint32(size / 2)
	return []profile.Section{
		{Name: ".text", VirtualSize: half - pageSize, VirtualAddress: pageSize, RawSize: half - pageSize, RawPointer: 0x400, Characteristics: 0x60000020},
		{Name: ".data", VirtualSize: half, VirtualAddress: half, RawSize: 0x200, RawPointer: half - pageSize + 0x400, Characteristics: 0xc0000040},
	}
}

// buildToken writes a primary token with the process's session and its
// account's SID (one SID_AND_ATTRIBUTES entry, the SID after it).
func (mc *machine) buildToken(hp *host.Process) uint64 {
	p, k := mc.p, mc.k
	size := p.Size("_TOKEN")
	sid := sidBytes(hp.User.SID)
	tok := mc.pooled("Toke", typeIndex("Token"), size+16+uint64(len(sid)))
	mc.countObject("Token")
	set := func(path string, v uint64) { k.set("_TOKEN", tok, path, v) }
	set("TokenType", 1) // TokenPrimary
	if hp.Session >= 0 {
		set("SessionId", uint64(hp.Session))
	}
	saa := tok + size
	set("UserAndGroupCount", 1)
	set("UserAndGroups", saa)
	k.set("_SID_AND_ATTRIBUTES", saa, "Sid", saa+16)
	k.s.write(saa+16, sid)
	return tok
}

// sidBytes encodes "S-1-<authority>-<sub>..." as a binary SID.
func sidBytes(text string) []byte {
	parts := strings.Split(text, "-")
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil || parts[0] != "S" || parts[1] != "1" {
		panic("not a SID: " + text)
	}
	b := []byte{1, byte(len(parts) - 3), 0, 0, 0, 0, 0, 0}
	for i := range 6 {
		b[2+i] = byte(auth >> (8 * (5 - i)))
	}
	for _, s := range parts[3:] {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			panic("not a SID: " + text)
		}
		b = le.AppendUint32(b, uint32(v))
	}
	return b
}

// StoredName is the image name as _EPROCESS.ImageFileName keeps it: 15
// bytes with the NUL, so at most 14 characters.
func StoredName(name string) string {
	if len(name) > 14 {
		return name[:14]
	}
	return name
}

// imageName is a process's image file name: System and Registry by their
// own names, every other by its program's.
func imageName(p *host.Process) string { return fileName(p.Image) }

// KernelPath is the device path the kernel records as a process's image
// for auditing: \Device\HarddiskVolumeN\..., the volume of the program's
// drive (C: is HarddiskVolume3, as on a disk with an EFI system partition
// and a recovery partition before it, and later letters follow). A process
// without a program file (System, Registry) has none.
func KernelPath(p *host.Process) string {
	img := p.Image
	if len(img) < 3 || img[1] != ':' || img[2] != '\\' {
		return ""
	}
	d := img[0] | 0x20
	if d < 'c' || d > 'z' {
		return ""
	}
	return fmt.Sprintf(`\Device\HarddiskVolume%d%s`, 3+int(d-'c'), img[2:])
}

// environmentBlock is an environment block: NUL-terminated UTF-16 strings,
// then a NUL.
func environmentBlock(vars []string) []byte {
	var b []byte
	for _, v := range vars {
		b = append(b, utf16z(v)...)
	}
	return append(b, 0, 0)
}

func fileName(p string) string { return p[strings.LastIndexAny(p, `\/`)+1:] }
