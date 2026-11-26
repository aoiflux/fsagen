package winmem

import (
	"sort"

	"github.com/aoiflux/fsagen/memory/profile"
)

const (
	scnCode    = 0x00000020
	coffBytes  = 20
	optBytes   = 0xf0
	secBytes   = 40
	debugBytes = 28
)

type dataDir struct{ rva, size uint32 }

// peSpec is what a PE32+ header page needs. The header is the image's first
// page as the loader leaves it mapped: ImageBase is where the image lies.
type peSpec struct {
	base            uint64
	entry           uint32
	sizeOfImage     uint32
	sizeOfHeaders   uint32
	fileAlignment   uint32
	timestamp       uint32
	characteristics uint16
	subsystem       uint16
	dllChars        uint16
	sections        []profile.Section
	export, debug   dataDir
}

const lfanew = 0x100

func peHeaderPage(s peSpec) []byte {
	b := make([]byte, pageSize)
	copy(b, "MZ")
	le.PutUint32(b[0x3c:], lfanew)
	copy(b[lfanew:], "PE\x00\x00")
	coff := b[lfanew+4:]
	le.PutUint16(coff[0:], 0x8664)
	le.PutUint16(coff[2:], uint16(len(s.sections)))
	le.PutUint32(coff[4:], s.timestamp)
	le.PutUint16(coff[16:], optBytes)
	le.PutUint16(coff[18:], s.characteristics)

	var code, init uint32
	baseOfCode := uint32(0)
	for _, sec := range s.sections {
		if sec.Characteristics&scnCode != 0 {
			code += sec.RawSize
			if baseOfCode == 0 {
				baseOfCode = sec.VirtualAddress
			}
		} else {
			init += sec.RawSize
		}
	}
	o := b[lfanew+4+coffBytes:]
	le.PutUint16(o[0:], 0x20b)
	o[2], o[3] = 14, 38
	le.PutUint32(o[4:], code)
	le.PutUint32(o[8:], init)
	le.PutUint32(o[16:], s.entry)
	le.PutUint32(o[20:], baseOfCode)
	le.PutUint64(o[24:], s.base)
	le.PutUint32(o[32:], pageSize)
	le.PutUint32(o[36:], s.fileAlignment)
	for _, at := range []int{40, 44, 48} {
		le.PutUint16(o[at:], 10)
	}
	le.PutUint32(o[56:], s.sizeOfImage)
	le.PutUint32(o[60:], s.sizeOfHeaders)
	le.PutUint16(o[68:], s.subsystem)
	le.PutUint16(o[70:], s.dllChars)
	le.PutUint64(o[72:], 0x80000)
	le.PutUint64(o[80:], 0x2000)
	le.PutUint64(o[88:], 0x100000)
	le.PutUint64(o[96:], 0x1000)
	le.PutUint32(o[108:], 16)
	le.PutUint32(o[112+0*8:], s.export.rva)
	le.PutUint32(o[112+0*8+4:], s.export.size)
	le.PutUint32(o[112+6*8:], s.debug.rva)
	le.PutUint32(o[112+6*8+4:], s.debug.size)

	t := b[lfanew+4+coffBytes+optBytes:]
	for i, sec := range s.sections {
		e := t[i*secBytes:]
		copy(e[:8], sec.Name)
		le.PutUint32(e[8:], sec.VirtualSize)
		le.PutUint32(e[12:], sec.VirtualAddress)
		le.PutUint32(e[16:], sec.RawSize)
		le.PutUint32(e[20:], sec.RawPointer)
		le.PutUint32(e[36:], sec.Characteristics)
	}
	return b
}

// debugDirectory is one IMAGE_DEBUG_DIRECTORY of type CODEVIEW and the RSDS
// record it points to, placed back to back at rva.
func debugDirectory(rva, rawPointer, timestamp uint32, guid [16]byte, age uint32, pdb string) []byte {
	rsds := make([]byte, 24, 24+len(pdb)+1)
	copy(rsds, "RSDS")
	copy(rsds[4:], guid[:])
	le.PutUint32(rsds[20:], age)
	rsds = append(append(rsds, pdb...), 0)

	b := make([]byte, debugBytes, debugBytes+len(rsds))
	le.PutUint32(b[4:], timestamp)
	le.PutUint32(b[12:], 2) // IMAGE_DEBUG_TYPE_CODEVIEW
	le.PutUint32(b[16:], uint32(len(rsds)))
	le.PutUint32(b[20:], rva+debugBytes)
	le.PutUint32(b[24:], rawPointer+debugBytes)
	return append(b, rsds...)
}

// exportDirectory builds an IMAGE_EXPORT_DIRECTORY at rva naming only the
// given exports, in name order with ordinals from 1.
func exportDirectory(rva, timestamp uint32, module string, exports map[string]uint32) []byte {
	names := make([]string, 0, len(exports))
	for n := range exports {
		names = append(names, n)
	}
	sort.Strings(names)
	n := uint32(len(names))
	const dirBytes = 40
	funcs := uint32(dirBytes)
	nameRVAs := funcs + 4*n
	ords := nameRVAs + 4*n
	strs := ords + 2*n
	b := make([]byte, strs)
	le.PutUint32(b[4:], timestamp)
	le.PutUint32(b[16:], 1)
	le.PutUint32(b[20:], n)
	le.PutUint32(b[24:], n)
	le.PutUint32(b[28:], rva+funcs)
	le.PutUint32(b[32:], rva+nameRVAs)
	le.PutUint32(b[36:], rva+ords)
	le.PutUint32(b[12:], rva+uint32(len(b)))
	b = append(append(b, module...), 0)
	for i, name := range names {
		le.PutUint32(b[funcs+4*uint32(i):], exports[name])
		le.PutUint32(b[nameRVAs+4*uint32(i):], rva+uint32(len(b)))
		le.PutUint16(b[ords+2*uint32(i):], uint16(i))
		b = append(append(b, name...), 0)
	}
	return b
}

// guidBytes turns the PDB's GUID text (32 hex digits, as the table names it)
// into the on-disk GUID layout: Data1-3 little-endian, Data4 as written.
func guidBytes(text string) [16]byte {
	var raw [16]byte
	for i := range raw {
		var v byte
		for _, c := range text[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'A' && c <= 'F':
				v |= byte(c-'A') + 10
			case c >= 'a' && c <= 'f':
				v |= byte(c-'a') + 10
			default:
				panic("guid: not hex: " + text)
			}
		}
		raw[i] = v
	}
	var g [16]byte
	g[0], g[1], g[2], g[3] = raw[3], raw[2], raw[1], raw[0]
	g[4], g[5] = raw[5], raw[4]
	g[6], g[7] = raw[7], raw[6]
	copy(g[8:], raw[8:])
	return g
}
