package winmem

import (
	"bufio"
	"fmt"
	"io"

	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/truth"
)

// WriteRaw writes the image as a raw file: physical memory from address
// zero, the holes as zeros.
func (img *Image) WriteRaw(w io.Writer) error {
	_, err := w.Write(img.mc.m.b)
	return err
}

// WriteCrashDump writes the image as a full 64-bit crash dump (DumpType 1):
// a 0x2000-byte header, then the RAM runs' pages in order. The header is
// the documented _DUMP_HEADER64; unused header bytes carry the "PAGE" fill
// Windows leaves in them. The dump records a manually initiated crash (bug
// check 0xE2), the way a full dump is taken on purpose.
func (img *Image) WriteCrashDump(w io.Writer) error {
	mc := img.mc
	h := make([]byte, 0x2000)
	for i := 0; i < len(h); i += 4 {
		copy(h[i:], "PAGE")
	}
	pages := mc.ramPages()
	copy(h[0:], "PAGEDU64")
	le.PutUint32(h[0x08:], 0xf)
	le.PutUint32(h[0x0c:], mc.cfg.Build)
	le.PutUint64(h[0x10:], mc.kern.cr3)
	le.PutUint64(h[0x18:], 0) // PfnDataBase: not modelled
	le.PutUint64(h[0x20:], mc.gva("PsLoadedModuleList"))
	le.PutUint64(h[0x28:], mc.gva("PsActiveProcessHead"))
	le.PutUint32(h[0x30:], 0x8664)
	le.PutUint32(h[0x34:], uint32(len(mc.prcbs)))
	le.PutUint32(h[0x38:], 0xe2) // MANUALLY_INITIATED_CRASH
	for off := 0x40; off < 0x60; off += 8 {
		le.PutUint64(h[off:], 0)
	}
	le.PutUint64(h[0x80:], mc.kdbg)
	// _PHYSICAL_MEMORY_DESCRIPTOR64 at 0x88.
	le.PutUint32(h[0x88:], uint32(len(mc.l.ramRuns)))
	le.PutUint32(h[0x8c:], 0)
	le.PutUint64(h[0x90:], pages)
	for i, r := range mc.l.ramRuns {
		le.PutUint64(h[0x98+16*i:], r[0]/pageSize)
		le.PutUint64(h[0x98+16*i+8:], (r[1]-r[0])/pageSize)
	}
	// CONTEXT (x64) at 0x348: the bug-checking processor's registers.
	ctx := h[0x348 : 0x348+0x4d0]
	clear(ctx)
	le.PutUint32(ctx[0x30:], 0x10000b) // CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS
	le.PutUint16(ctx[0x38:], 0x10)
	le.PutUint16(ctx[0x3a:], 0x2b)
	le.PutUint16(ctx[0x3c:], 0x2b)
	le.PutUint16(ctx[0x3e:], 0x53)
	le.PutUint16(ctx[0x40:], 0x2b)
	le.PutUint16(ctx[0x42:], 0x18)
	le.PutUint32(ctx[0x44:], 0x40282)
	sys := mc.procs[0].threads[0]
	stackBase := mc.kern.r64(sys.ethread + mc.p.Off("_ETHREAD", "Tcb.StackBase"))
	le.PutUint64(ctx[0x98:], stackBase-0x200-0x400)  // Rsp
	le.PutUint64(ctx[0xf8:], mc.gva("KeBugCheckEx")) // Rip
	// EXCEPTION_RECORD64: a non-continuable breakpoint at the context's
	// Rip, the shape a real full dump carries.
	clear(h[0xf00:0xf98])
	le.PutUint32(h[0xf00:], 0x80000003)
	le.PutUint32(h[0xf04:], 1)
	le.PutUint64(h[0xf10:], mc.gva("KeBugCheckEx"))
	le.PutUint32(h[0xf98:], 1)
	le.PutUint64(h[0xfa0:], 0x2000+pages*pageSize)
	le.PutUint64(h[0xfa8:], filetime(mc.cfg.Capture))
	clear(h[0xfb0:0x1030]) // Comment
	le.PutUint64(h[0x1030:], uint64(mc.cfg.Capture.Sub(mc.h.Boot)/100))
	clear(h[0x1038:0x1060])
	le.PutUint32(h[0x1040:], 1) // ProductType: WinNt

	bw := bufio.NewWriterSize(w, 1<<20)
	if _, err := bw.Write(h); err != nil {
		return err
	}
	for _, r := range mc.l.ramRuns {
		if _, err := bw.Write(mc.m.b[r[0]:r[1]]); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// Truth is what the image holds, in the form readers are scored against,
// with the containers it was written as. It must pass the truth's own
// checks.
func (img *Image) Truth(containers []truth.Container) (*truth.Truth, error) {
	mc := img.mc
	t := &truth.Truth{
		Version: truth.Version, OS: "windows", Build: mc.cfg.Build,
		PDB:        truth.PDB{Name: mc.p.PDB.Name, GUID: mc.p.PDB.GUID, Age: mc.p.PDB.Age},
		KernelBase: truth.Addr(mc.l.kernelBase), DTB: truth.Addr(mc.kern.cr3),
		Boot: mc.h.Boot, Capture: mc.cfg.Capture, Containers: containers,
	}
	for _, pr := range mc.procs {
		hp := pr.h
		p := truth.Process{
			PID: uint64(hp.PID), PPID: uint64(hp.PPID), Name: imageName(hp), Create: hp.Start, Session: int64(hp.Session),
			Object: truth.Addr(pr.eproc), ObjectPA: truth.Addr(mc.kern.pa(pr.eproc)), DTB: truth.Addr(pr.s.cr3),
			UserSpace: hp.UserSpace, KernelPath: KernelPath(hp), Host: hp.ID,
		}
		for _, th := range pr.threads {
			p.Threads = append(p.Threads, truth.Thread{TID: uint64(th.h.TID), Create: th.h.Start,
				Object: truth.Addr(th.ethread), ObjectPA: truth.Addr(mc.kern.pa(th.ethread)),
				Start: truth.Addr(th.start), Win32Start: truth.Addr(th.win32Start)})
		}
		if hp.UserSpace {
			p.Cmdline, p.ImagePath = hp.CommandLine, hp.Image
			p.Cwd, p.Environment = hp.Cwd, hp.Environment
		}
		for _, r := range pr.regions {
			reg := truth.Region{Start: truth.Addr(r.start), End: truth.Addr(r.end), Kind: truth.Private,
				Protection: protectionName[r.protection], Tag: "VadS", Object: truth.Addr(r.vad)}
			if r.image != nil {
				reg.Kind, reg.Tag, reg.Path = truth.Image, "Vad ", devicePath(r.image.path)
			}
			p.Regions = append(p.Regions, reg)
		}
		for _, h := range pr.held {
			p.Handles = append(p.Handles, truth.Handle{Value: h.value, Type: "Process", Access: h.access,
				Object: truth.Addr(h.target.eproc), PID: uint64(h.target.h.PID)})
		}
		for _, md := range pr.modules {
			lists := []string{"load", "memory"}
			if md.init {
				lists = append(lists, "init")
			}
			p.Libraries = append(p.Libraries, truth.Library{Base: truth.Addr(md.base), Size: md.size, Path: md.path, Lists: lists})
		}
		t.Processes = append(t.Processes, p)
	}
	if problems := t.Check(); len(problems) > 0 {
		return nil, fmt.Errorf("winmem: the truth breaks its invariants: %v", problems)
	}
	return t, nil
}

// Listing is the image's structure listing, with the spaces in build order.
func (img *Image) Listing() *listing.Listing {
	mc := img.mc
	l := &listing.Listing{Version: listing.Version, RAM: mc.cfg.RAM, LowStub: lowStubPA}
	l.Spaces = append(l.Spaces, listing.Space{Name: kernelSpace, CR3: truth.Addr(mc.kern.cr3)})
	for _, pr := range mc.procs {
		if pr.s != mc.kern {
			l.Spaces = append(l.Spaces, listing.Space{Name: pr.s.name, CR3: truth.Addr(pr.s.cr3)})
		}
	}
	l.Objects, l.Links = mc.rec.objects, mc.rec.order
	return l
}
