package winmem

import (
	"slices"
	"strings"

	"github.com/aoiflux/fsagen/memory/listing"
)

// A process's address space is described by its VADs: one node per
// reserved region in a balanced tree keyed by address, each in a pool
// block of its own whose tag says its shape ("VadS" a short VAD for
// private memory, "Vad " a full one for a mapped image). An image VAD
// reaches its file through the image's control area, which every process
// mapping the image shares, and the control area's file object.

// The memory manager's protection codes the generator uses (see
// mmProtectToValue).
const (
	mmReadOnly         = 1
	mmReadWrite        = 4
	mmExecuteWriteCopy = 7

	vadNone  = 0 // VadType of private memory
	vadImage = 2 // VadImageMap
)

// protectionName is each protection code's PAGE_ constant.
var protectionName = map[uint64]string{
	mmReadOnly: "PAGE_READONLY", mmReadWrite: "PAGE_READWRITE", mmExecuteWriteCopy: "PAGE_EXECUTE_WRITECOPY",
}

// region is a reserved range of a process's address space.
type region struct {
	start, end uint64 // end is the last byte
	image      *mapped
	protection uint64
	vad        uint64
}

// mapped is an image file the machine has mapped: its file object and its
// control area, shared by every process that maps it.
type mapped struct {
	path    string
	file    uint64
	control uint64
	sub     uint64
	views   []uint64 // the VADs mapping it
}

// devicePath is a file's name as its file object records it: the path on
// its volume, without the drive.
func devicePath(path string) string {
	if len(path) > 2 && path[1] == ':' {
		return path[2:]
	}
	return path
}

// mapImage returns the image's file object and control area, writing them
// when the image is first mapped.
func (mc *machine) mapImage(path string, size uint64) *mapped {
	key := strings.ToLower(path)
	if m, ok := mc.mapped[key]; ok {
		return m
	}
	p, k := mc.p, mc.k
	m := &mapped{path: path}
	mc.mapped[key] = m

	// The file object, its name and its section object pointers in one
	// block.
	name := utf16z(devicePath(path))
	fsize := p.Size("_FILE_OBJECT")
	sopAt := fsize + uint64(len(name)+15)&^15
	m.file = mc.pooled("File", typeIndex("File"), sopAt+p.Size("_SECTION_OBJECT_POINTERS"))
	mc.countObject("File")
	f := func(path string, v uint64) { k.set("_FILE_OBJECT", m.file, path, v) }
	f("Type", 5) // IO_TYPE_FILE
	f("Size", fsize)
	f("Flags", 0x40042) // synchronous, cache supported, opened for image [A]
	k.ustr(m.file+p.Off("_FILE_OBJECT", "FileName"), m.file+fsize, devicePath(path))
	sop := m.file + sopAt
	f("SectionObjectPointer", sop)

	// The control area with its one subsection after it, and its segment.
	csize, ssize := p.Size("_CONTROL_AREA"), p.Size("_SUBSECTION")
	m.control = mc.pooled("MmCi", 0, csize+ssize)
	m.sub = m.control + csize
	seg := mc.pooled("MmSm", 0, p.Size("_SEGMENT"))
	ca := func(path string, v uint64) { k.set("_CONTROL_AREA", m.control, path, v) }
	ca("Segment", seg)
	k.listInit(m.control + p.Off("_CONTROL_AREA", "ListHead"))
	ca("NumberOfSectionReferences", 1)
	ca("u.Flags.File", 1)
	ca("u.Flags.Image", 1)
	ca("FilePointer.Value", m.file|1)
	mc.rec.link(mc.kern, m.control+p.Off("_CONTROL_AREA", "FilePointer.Value"), m.file, listing.FastRef)
	pages := (size + pageSize - 1) / pageSize
	// The subsection's prototype PTEs, one per page of the image, in paged
	// pool; zero, as the image's pages are not in memory [A].
	protos := mc.paged.allocPages(8 * pages)
	mc.rec.object(mc.kern, "prototype PTEs", protos, 8*pages, nil)
	k.set("_SUBSECTION", m.sub, "ControlArea", m.control)
	k.set("_SUBSECTION", m.sub, "SubsectionBase", protos)
	k.set("_SUBSECTION", m.sub, "PtesInSubsection", pages)
	k.set("_SEGMENT", seg, "ControlArea", m.control)
	k.set("_SEGMENT", seg, "TotalNumberOfPtes", pages)
	k.set("_SEGMENT", seg, "SizeOfSegment", pages*pageSize)
	k.set("_SECTION_OBJECT_POINTERS", sop, "ImageSectionObject", m.control)
	return m
}

// userRegions lays out a process's private regions besides its images:
// the PEB, each TEB, the heap, each thread's stack and KUSER_SHARED_DATA's
// user view.
func (mc *machine) userRegions(pr *proc, tebPages, heapReserve uint64) []*region {
	rs := []*region{{start: pr.peb, end: pr.peb + pageSize - 1, protection: mmReadWrite}}
	for _, th := range pr.threads {
		rs = append(rs, &region{start: th.teb, end: th.teb + tebPages - 1, protection: mmReadWrite})
		rs = append(rs, &region{start: th.stack, end: th.stack + userStackReserve - 1, protection: mmReadWrite})
	}
	rs = append(rs, &region{start: pr.heap, end: pr.heap + heapReserve - 1, protection: mmReadWrite})
	rs = append(rs, &region{start: kuserUserVA, end: kuserUserVA + pageSize - 1, protection: mmReadOnly})
	return rs
}

// userStackReserve is a thread's stack reservation; its top
// userStackCommit bytes are committed.
const (
	userStackReserve = 0x40000
	userStackCommit  = 0x2000
)

// buildVADs writes a process's VADs, their tree, and its counts.
func (mc *machine) buildVADs(pr *proc, rs []*region) {
	p, k := mc.p, mc.k
	slices.SortFunc(rs, func(a, b *region) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	for i := 1; i < len(rs); i++ {
		if rs[i].start <= rs[i-1].end {
			panic("two regions of one process overlap")
		}
	}
	for _, r := range rs {
		if r.image != nil {
			r.vad = mc.pooled("Vad ", 0, p.Size("_MMVAD"))
			v := func(path string, x uint64) { k.set("_MMVAD", r.vad, path, x) }
			v("Subsection", r.image.sub)
			if p.Has("_MMVAD.FileObject") {
				v("FileObject", r.image.file)
			}
			v("VadsProcess", pr.eproc)
			k.listAppend(r.image.control+p.Off("_CONTROL_AREA", "ListHead"), r.vad+p.Off("_MMVAD", "ViewLinks"))
			r.image.views = append(r.image.views, r.vad)
			for _, field := range []string{"NumberOfMappedViews", "NumberOfUserReferences"} {
				at := r.image.control + p.Off("_CONTROL_AREA", field)
				m := p.Member("_CONTROL_AREA", field)
				k.s.putUint(at, m.Width, k.s.getUint(at, m.Width)+1)
			}
		} else {
			r.vad = mc.pooled("VadS", 0, p.Size("_MMVAD_SHORT"))
		}
		s := func(path string, x uint64) { k.set("_MMVAD_SHORT", r.vad, path, x) }
		sv, ev := r.start>>12, r.end>>12
		s("StartingVpn", sv&0xffffffff)
		s("EndingVpn", ev&0xffffffff)
		s("StartingVpnHigh", sv>>32)
		s("EndingVpnHigh", ev>>32)
		s("u.VadFlags.Protection", r.protection)
		if r.image != nil {
			s("u.VadFlags.VadType", vadImage)
		} else {
			s("u.VadFlags.VadType", vadNone)
			s("u.VadFlags.PrivateMemory", 1)
		}
	}
	root, _ := mc.vadTree(rs, 0)
	k.set("_EPROCESS", pr.eproc, "VadRoot.Root", root)
	k.set("_EPROCESS", pr.eproc, "VadCount", uint64(len(rs)))
	pr.regions = rs
}

// vadTree links the sorted regions into a balanced tree under parent and
// returns its root and height. A node's parent field keeps its balance
// (the right subtree's height less the left's) in its low two bits.
func (mc *machine) vadTree(rs []*region, parent uint64) (uint64, int) {
	if len(rs) == 0 {
		return 0, 0
	}
	mid := len(rs) / 2
	node := rs[mid].vad + mc.p.Off("_MMVAD_SHORT", "VadNode")
	left, lh := mc.vadTree(rs[:mid], node)
	right, rh := mc.vadTree(rs[mid+1:], node)
	n := func(path string, v uint64) { mc.k.set("_RTL_BALANCED_NODE", node, path, v) }
	n("Left", left)
	n("Right", right)
	n("ParentValue", parent|uint64(rh-lh)&3)
	if parent != 0 {
		mc.rec.link(mc.kern, node+mc.p.Off("_RTL_BALANCED_NODE", "ParentValue"), parent, listing.FastRef)
	}
	return node, 1 + max(lh, rh)
}
