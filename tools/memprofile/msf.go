package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aoiflux/fsagen/memory/profile"
)

// A PDB is a multi-stream file (MSF 7.00): a superblock, a directory of
// streams, and each stream spread over fixed-size blocks. This reader takes
// only what a profile needs from it, written from the public descriptions
// of the format (LLVM's "The MSF File Format", "The PDB Info Stream" and
// "The DBI Stream" documents):
//
//   - the PDB info stream (stream 1): the GUID;
//   - the DBI stream (stream 3): the age, the machine, and the optional
//     debug header, whose sixth entry is the stream holding the image's
//     section headers.

var le = binary.LittleEndian

// msfMagic is the first 32 bytes of an MSF 7.00 file.
const msfMagic = "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"

const (
	pdbInfoStream = 1
	dbiStream     = 3

	dbiHeaderBytes = 64
	// sectionHeaderSlot is the optional debug header's entry for the
	// section header stream (DbgHeaderType::SectionHdr).
	sectionHeaderSlot = 5
	noStream          = 0xffff
	sectionBytes      = 40
	amd64             = 0x8664
)

type msf struct {
	r         io.ReaderAt
	size      int64
	blockSize uint32
	sizes     []uint32
	blocks    [][]uint32
}

func openMSF(r io.ReaderAt, size int64) (*msf, error) {
	sb := make([]byte, 56)
	if _, err := r.ReadAt(sb, 0); err != nil {
		return nil, fmt.Errorf("msf superblock: %w", err)
	}
	if string(sb[:32]) != msfMagic {
		return nil, errors.New("not an MSF 7.00 file")
	}
	m := &msf{r: r, size: size, blockSize: le.Uint32(sb[32:])}
	switch m.blockSize {
	case 512, 1024, 2048, 4096:
	default:
		return nil, fmt.Errorf("msf block size %d", m.blockSize)
	}
	numBlocks := le.Uint32(sb[40:])
	if int64(numBlocks)*int64(m.blockSize) > size {
		return nil, fmt.Errorf("msf claims %d blocks of %d bytes, the file has %d", numBlocks, m.blockSize, size)
	}
	dirBytes := le.Uint32(sb[44:])
	mapBlock := le.Uint32(sb[52:])
	n := (dirBytes + m.blockSize - 1) / m.blockSize
	if uint64(n)*4 > uint64(m.blockSize) {
		return nil, fmt.Errorf("msf directory of %d bytes does not fit one block map block", dirBytes)
	}
	bm, err := m.block(mapBlock)
	if err != nil {
		return nil, fmt.Errorf("msf block map: %w", err)
	}
	var dir []byte
	for i := range n {
		b, err := m.block(le.Uint32(bm[4*i:]))
		if err != nil {
			return nil, fmt.Errorf("msf directory: %w", err)
		}
		dir = append(dir, b...)
	}
	dir = dir[:dirBytes]
	if len(dir) < 4 {
		return nil, errors.New("msf directory is empty")
	}
	count := le.Uint32(dir)
	at := 4 + 4*int(count)
	if at > len(dir) {
		return nil, fmt.Errorf("msf directory of %d bytes cannot hold %d streams", len(dir), count)
	}
	m.sizes = make([]uint32, count)
	m.blocks = make([][]uint32, count)
	for i := range m.sizes {
		m.sizes[i] = le.Uint32(dir[4+4*i:])
	}
	for i, sz := range m.sizes {
		if sz == 0xffffffff {
			continue
		}
		k := int((sz + m.blockSize - 1) / m.blockSize)
		if at+4*k > len(dir) {
			return nil, fmt.Errorf("msf directory ends inside stream %d's block list", i)
		}
		m.blocks[i] = make([]uint32, k)
		for j := range k {
			m.blocks[i][j] = le.Uint32(dir[at+4*j:])
		}
		at += 4 * k
	}
	return m, nil
}

func (m *msf) block(i uint32) ([]byte, error) {
	off := int64(i) * int64(m.blockSize)
	if off+int64(m.blockSize) > m.size {
		return nil, fmt.Errorf("block %d lies past the end of the file", i)
	}
	b := make([]byte, m.blockSize)
	if _, err := m.r.ReadAt(b, off); err != nil {
		return nil, err
	}
	return b, nil
}

func (m *msf) stream(i int) ([]byte, error) {
	if i < 0 || i >= len(m.sizes) || m.sizes[i] == 0xffffffff {
		return nil, fmt.Errorf("msf has no stream %d", i)
	}
	var out []byte
	for _, b := range m.blocks[i] {
		data, err := m.block(b)
		if err != nil {
			return nil, fmt.Errorf("stream %d: %w", i, err)
		}
		out = append(out, data...)
	}
	return out[:m.sizes[i]], nil
}

// pdbFacts are what a profile takes from the PDB file itself.
type pdbFacts struct {
	guid     string
	age      uint32
	sections []profile.Section
}

func readPDB(r io.ReaderAt, size int64) (*pdbFacts, error) {
	m, err := openMSF(r, size)
	if err != nil {
		return nil, err
	}
	info, err := m.stream(pdbInfoStream)
	if err != nil {
		return nil, err
	}
	if len(info) < 28 {
		return nil, errors.New("PDB info stream is too short")
	}
	g := info[12:28]
	f := &pdbFacts{guid: fmt.Sprintf("%08X%04X%04X%X", le.Uint32(g), le.Uint16(g[4:]), le.Uint16(g[6:]), g[8:16])}

	dbi, err := m.stream(dbiStream)
	if err != nil {
		return nil, err
	}
	if len(dbi) < dbiHeaderBytes {
		return nil, errors.New("DBI stream is too short")
	}
	if int32(le.Uint32(dbi)) != -1 {
		return nil, errors.New("DBI stream has an old-format header")
	}
	f.age = le.Uint32(dbi[8:])
	if machine := le.Uint16(dbi[58:]); machine != amd64 {
		return nil, fmt.Errorf("DBI machine %#x is not x64", machine)
	}
	// The substreams follow the header in this order: module info, section
	// contributions, section map, source info, type server map, EC, then
	// the optional debug header.
	at := int64(dbiHeaderBytes)
	for _, field := range []int{24, 28, 32, 36, 40, 52} {
		at += int64(int32(le.Uint32(dbi[field:])))
	}
	dbgBytes := int64(int32(le.Uint32(dbi[48:])))
	if at < dbiHeaderBytes || dbgBytes < 0 || at+dbgBytes > int64(len(dbi)) {
		return nil, errors.New("DBI substream sizes overrun the stream")
	}
	dbg := dbi[at : at+dbgBytes]
	if len(dbg) < 2*(sectionHeaderSlot+1) {
		return nil, errors.New("DBI optional debug header has no section header entry")
	}
	idx := le.Uint16(dbg[2*sectionHeaderSlot:])
	if idx == noStream {
		return nil, errors.New("PDB has no section header stream")
	}
	hdrs, err := m.stream(int(idx))
	if err != nil {
		return nil, err
	}
	if len(hdrs)%sectionBytes != 0 || len(hdrs) == 0 {
		return nil, fmt.Errorf("section header stream of %d bytes", len(hdrs))
	}
	for i := 0; i < len(hdrs); i += sectionBytes {
		h := hdrs[i:]
		f.sections = append(f.sections, profile.Section{
			Name:            strings.TrimRight(string(bytes.TrimRight(h[:8], "\x00")), " "),
			VirtualSize:     le.Uint32(h[8:]),
			VirtualAddress:  le.Uint32(h[12:]),
			RawSize:         le.Uint32(h[16:]),
			RawPointer:      le.Uint32(h[20:]),
			Characteristics: le.Uint32(h[36:]),
		})
	}
	return f, nil
}
