package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aoiflux/fsagen/memory/profile"
)

// The committed profiles are what this tool derives from the kernels' PDBs
// and libvapour's tables of them, byte for byte. Without a build's inputs
// on this machine its check is skipped.
func TestCommittedProfilesAreCurrent(t *testing.T) {
	for _, k := range profile.Kernels {
		t.Run(fmt.Sprint(k.Build), func(t *testing.T) {
			pdb, vsym := pdbPath(defaultStore(), k.PDB), vsymPath(defaultVsyms(), k.PDB)
			for _, p := range []string{pdb, vsym} {
				if _, err := os.Stat(p); err != nil {
					t.Skipf("no input: %v", err)
				}
			}
			got, err := build(k, pdb, vsym)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("..", "..", "memory", "profile", "windows", fmt.Sprintf("%d.json", k.Build)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the committed profile differs from what the PDB gives; run memprofile -build %d", k.Build)
			}
		})
	}
}

// testPDB builds a small MSF 7.00 file holding a PDB info stream, a DBI
// stream whose optional debug header names a section header stream, and
// that stream.
type testPDB struct {
	blockSize  uint32
	magic      string
	guid       [16]byte
	age        uint32
	machine    uint16
	dbiVersion int32
	slot       uint16 // the section header entry; 0 means stream 4
	sections   [][40]byte
	// dirBlocksPast moves the directory's block list past the file's end.
	dirBlocksPast bool
}

func newTestPDB() *testPDB {
	p := &testPDB{blockSize: 512, magic: msfMagic, age: 3, machine: amd64, dbiVersion: -1}
	for i := range p.guid {
		p.guid[i] = byte(0x10 + i)
	}
	for i, name := range []string{".text", "POOLCODE", ".rdata"} {
		var h [40]byte
		copy(h[:], name)
		le.PutUint32(h[8:], uint32(0x1000*(i+1)+7))
		le.PutUint32(h[12:], uint32(0x1000*(i+1)))
		le.PutUint32(h[16:], 0x200)
		le.PutUint32(h[20:], 0x400)
		le.PutUint32(h[36:], 0x60000020)
		p.sections = append(p.sections, h)
	}
	return p
}

func (p *testPDB) bytes() []byte {
	info := make([]byte, 28)
	le.PutUint32(info, 20000404)
	le.PutUint32(info[8:], p.age)
	copy(info[12:], p.guid[:])

	dbg := make([]byte, 2*11)
	for i := range 11 {
		le.PutUint16(dbg[2*i:], noStream)
	}
	slot := p.slot
	if slot == 0 {
		slot = 4
	}
	le.PutUint16(dbg[2*sectionHeaderSlot:], slot)
	dbi := make([]byte, dbiHeaderBytes+8) // 8 bytes of module info
	le.PutUint32(dbi, uint32(p.dbiVersion))
	le.PutUint32(dbi[8:], p.age)
	le.PutUint32(dbi[24:], 8)
	le.PutUint32(dbi[48:], uint32(len(dbg)))
	le.PutUint16(dbi[58:], p.machine)
	dbi = append(dbi, dbg...)

	var hdrs []byte
	for _, h := range p.sections {
		hdrs = append(hdrs, h[:]...)
	}
	streams := [][]byte{nil, info, nil, dbi, hdrs}

	bs := p.blockSize
	// Blocks: 0 superblock, 1-2 free block maps, 3 block map, 4 directory,
	// then each stream's data.
	var data [][]byte
	next := uint32(5)
	dir := binary.LittleEndian.AppendUint32(nil, uint32(len(streams)))
	var lists []byte
	for _, s := range streams {
		dir = binary.LittleEndian.AppendUint32(dir, uint32(len(s)))
		for off := 0; off < len(s); off += int(bs) {
			lists = binary.LittleEndian.AppendUint32(lists, next)
			chunk := make([]byte, bs)
			copy(chunk, s[off:])
			data = append(data, chunk)
			next++
		}
	}
	dir = append(dir, lists...)
	file := make([]byte, int(bs)*int(next))
	copy(file, p.magic)
	le.PutUint32(file[32:], bs)
	le.PutUint32(file[36:], 1)
	le.PutUint32(file[40:], next)
	le.PutUint32(file[44:], uint32(len(dir)))
	le.PutUint32(file[52:], 3)
	dirBlock := uint32(4)
	if p.dirBlocksPast {
		dirBlock = next + 10
	}
	le.PutUint32(file[3*bs:], dirBlock)
	copy(file[4*bs:], dir)
	for i, d := range data {
		copy(file[(5+i)*int(bs):], d)
	}
	return file
}

func TestReadPDB(t *testing.T) {
	data := newTestPDB().bytes()
	f, err := readPDB(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if f.guid != "131211101514171618191A1B1C1D1E1F" || f.age != 3 {
		t.Errorf("identity %s age %d", f.guid, f.age)
	}
	want := []profile.Section{
		{Name: ".text", VirtualSize: 0x1007, VirtualAddress: 0x1000, RawSize: 0x200, RawPointer: 0x400, Characteristics: 0x60000020},
		{Name: "POOLCODE", VirtualSize: 0x2007, VirtualAddress: 0x2000, RawSize: 0x200, RawPointer: 0x400, Characteristics: 0x60000020},
		{Name: ".rdata", VirtualSize: 0x3007, VirtualAddress: 0x3000, RawSize: 0x200, RawPointer: 0x400, Characteristics: 0x60000020},
	}
	if fmt.Sprint(f.sections) != fmt.Sprint(want) {
		t.Errorf("sections %+v, want %+v", f.sections, want)
	}
}

// Each fault in a PDB is refused with a reason, never read as facts.
func TestReadPDBRefusesABrokenFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testPDB)
		cut    int
		want   string
	}{
		{"magic", func(p *testPDB) { p.magic = "Microsoft C/C++ program database 2.00\r\n" }, 0, "not an MSF 7.00"},
		{"block size", func(p *testPDB) { p.blockSize = 300 }, 0, "block size 300"},
		{"old DBI header", func(p *testPDB) { p.dbiVersion = 0 }, 0, "old-format"},
		{"not x64", func(p *testPDB) { p.machine = 0x14c }, 0, "not x64"},
		{"no section header stream", func(p *testPDB) { p.slot = noStream }, 0, "no section header stream"},
		{"section header stream missing", func(p *testPDB) { p.slot = 9 }, 0, "no stream 9"},
		{"ragged section headers", func(p *testPDB) { p.sections = nil }, 0, "section header stream of 0 bytes"},
		{"directory past the end", func(p *testPDB) { p.dirBlocksPast = true }, 0, "past the end"},
		{"truncated", nil, 512 * 6, "claims"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPDB()
			if tc.change != nil {
				tc.change(p)
			}
			data := p.bytes()
			if tc.cut > 0 {
				data = data[:tc.cut]
			}
			_, err := readPDB(bytes.NewReader(data), int64(len(data)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error naming %q", err, tc.want)
			}
		})
	}
}
