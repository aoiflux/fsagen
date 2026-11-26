// Package winmem writes the memory image of a Windows host: the machine of
// a run's host model (package host) at one moment, the capture time, as an
// x86-64 Windows kernel of a real build would hold it, so that memory
// forensics tools read the model back.
//
// The image claims a real kernel build: the kernel image's identity (its
// PDB's GUID and age, its section table) and every structure's layout come
// from that build's profile (package memory/profile), facts derived from
// the public kernel PDB. The kernel image itself is a stub: headers, an
// export table naming what the image fills, a CodeView record, and code
// sections of 0xCC. Nothing in the image is Microsoft code, and nothing in
// this package is copied from a memory forensics tool.
//
// Layouts the PDB does not type come from public headers or from the
// readers' documented requirements, and say so where they are written: the
// processor start block, KDDEBUGGER_DATA64 (wdbgexts.h), the crash dump
// header, and 26100's session space.
//
// Where things lie (the kernel's base, its top page table, the self-map
// slot, the pools, every process's images, PEB and heap) is drawn from the
// image's own random key, so one seed gives one image, byte for byte.
package winmem

import (
	"fmt"
	"slices"
	"time"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/profile"
	"github.com/aoiflux/fsagen/prng"
)

// Config is what an image is of, beside the host.
type Config struct {
	// Build is the Windows build the image claims; a profile must exist
	// for it. It must be the host's build.
	Build uint32
	// RAM is the machine's physical memory in bytes, a multiple of 2 MiB:
	// DefaultRAM when zero.
	RAM uint64
	// Capture is when the image was taken: after the host's boot.
	Capture time.Time
	// Key is the image's random key.
	Key prng.Key
}

const (
	// DefaultRAM is the physical memory of an image whose configuration
	// names none.
	DefaultRAM = 64 << 20
	// MinRAM and MaxRAM bound the physical memory an image may have.
	MinRAM = 48 << 20
	MaxRAM = 4 << 30
)

// Image is a generated memory image.
type Image struct {
	mc *machine
}

// Generate lays out the host's machine at the capture time.
func Generate(h *host.Host, cfg Config) (img *Image, err error) {
	if h.OS != host.Windows {
		return nil, fmt.Errorf("winmem: the host runs %s; only a Windows host has a memory image", h.OS)
	}
	if cfg.Build != h.Build {
		return nil, fmt.Errorf("winmem: the image claims build %d but the host runs %d", cfg.Build, h.Build)
	}
	p, err := profile.Windows(cfg.Build)
	if err != nil {
		return nil, err
	}
	facts, ok := builds[cfg.Build]
	if !ok {
		return nil, fmt.Errorf("winmem: build %d has a profile but no build facts", cfg.Build)
	}
	if cfg.RAM == 0 {
		cfg.RAM = DefaultRAM
	}
	if cfg.RAM < MinRAM || cfg.RAM > MaxRAM || cfg.RAM%largePage != 0 {
		return nil, fmt.Errorf("winmem: %d bytes of RAM (want %d MiB to %d GiB, a multiple of 2 MiB)", cfg.RAM, MinRAM>>20, MaxRAM>>30)
	}
	if !cfg.Capture.After(h.Boot) {
		return nil, fmt.Errorf("winmem: capture time %s is not after boot (%s)", host.Stamp(cfg.Capture), host.Stamp(h.Boot))
	}
	// The writers panic on a layout they cannot place, which is a bug or
	// a machine too large for its RAM; report it as an error.
	defer func() {
		if r := recover(); r != nil {
			img, err = nil, fmt.Errorf("winmem: %v", r)
		}
	}()
	mc := newMachine(h, p, facts, cfg)
	mc.build()
	return &Image{mc: mc}, nil
}

// buildFacts are what a build's image holds that its PDB does not say:
// public facts about the build, kept here so what a second build costs by
// hand can be counted (plan gate G2).
type buildFacts struct {
	// lab is NtBuildLab, the build's branch and date as winver and the
	// registry's BuildLabEx show it.
	lab string
	// kdbgSize is KDDEBUGGER_DATA64's Size field [A: the structure only
	// grows; the readers do not check it].
	kdbgSize uint32
}

var builds = map[uint32]buildFacts{
	14393: {lab: "14393.0.amd64fre.rs1_release.160715-1616", kdbgSize: 0x360},
	26100: {lab: "26100.1.amd64fre.ge_release.240331-1435", kdbgSize: 0x368},
}

// Builds lists the builds an image can claim.
func Builds() []uint32 {
	var out []uint32
	for _, b := range profile.Builds() {
		if _, ok := builds[b]; ok {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
}
