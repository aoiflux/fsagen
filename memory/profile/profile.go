// Package profile holds what the memory generator knows about each Windows
// kernel build it can claim: facts derived from that build's public kernel
// PDB and nothing else. A profile names the PDB (the identity readers fetch
// symbols by), the kernel image's section table, the size of every
// structure the generator lays out and the place of every member it writes,
// and the image-relative address of every global it fills.
//
// The profiles are generated, never written by hand: tools/memprofile (a
// module of its own, so the root module needs no PDB reader) reads the
// PDB and libvapour's table of it, resolves the needs listed in needs.go,
// and writes windows/<build>.json, which this package embeds. A test in
// that module regenerates each profile and requires the committed file to
// match.
//
// Asking a profile for something it does not hold is a bug in the
// generator, not a property of the image, so the accessors panic. What a
// build may lack is asked with Has first.
package profile

import (
	"embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Format is the profile file's version; it changes whenever a field changes
// meaning.
const Format = 1

// Profile is one kernel build's derived facts.
type Profile struct {
	Format int `json:"format"`
	// Build is the build number the kernel reports (NtBuildNumber's low
	// bits, KUSER_SHARED_DATA.NtBuildNumber).
	Build uint32 `json:"build"`
	PDB   PDB    `json:"pdb"`
	// Source says where the facts came from, with no local path.
	Source string `json:"source"`
	// Sections is the kernel image's section table, from the PDB's section
	// header stream, in image order.
	Sections []Section `json:"sections"`
	// Types are the structures the generator lays out, by name.
	Types map[string]*Type `json:"types"`
	// Symbols are image-relative addresses of the globals and functions the
	// generator fills or points at, by name.
	Symbols map[string]uint64 `json:"symbols"`
	// Absent lists the optional needs this build's PDB does not answer:
	// "Type", "Type.Member" or a symbol's name.
	Absent []string `json:"absent,omitempty"`
}

// PDB names the kernel's symbol file.
type PDB struct {
	Name string `json:"name"`
	GUID string `json:"guid"`
	Age  uint32 `json:"age"`
}

// Key is the symbol server's key for the PDB: its GUID then its age in
// hexadecimal.
func (p PDB) Key() string { return fmt.Sprintf("%s%X", p.GUID, p.Age) }

// Section is one IMAGE_SECTION_HEADER of the kernel image.
type Section struct {
	Name            string `json:"name"`
	VirtualSize     uint32 `json:"virtual_size"`
	VirtualAddress  uint32 `json:"virtual_address"`
	RawSize         uint32 `json:"raw_size"`
	RawPointer      uint32 `json:"raw_pointer"`
	Characteristics uint32 `json:"characteristics"`
}

// Type is a structure's size and the members the generator uses, each by
// its dotted path through embedded structures ("Pcb.DirectoryTableBase").
type Type struct {
	Size    uint64             `json:"size"`
	Members map[string]*Member `json:"members,omitempty"`
}

// Member is where a member lies in its outermost structure.
type Member struct {
	Offset uint64 `json:"offset"`
	// Width is the member's size in bytes; for a bit field, the size of the
	// integer holding it.
	Width  uint64 `json:"width"`
	BitPos uint8  `json:"bit_pos,omitempty"`
	BitLen uint8  `json:"bit_len,omitempty"`
	// Pointer says the member's type is a pointer.
	Pointer bool `json:"pointer,omitempty"`
}

//go:embed windows/*.json
var files embed.FS

var (
	loadOnce sync.Once
	loaded   map[uint32]*Profile
	loadErr  error
)

// Windows returns the profile of a Windows kernel build.
func Windows(build uint32) (*Profile, error) {
	loadOnce.Do(func() { loaded, loadErr = loadAll() })
	if loadErr != nil {
		return nil, loadErr
	}
	p, ok := loaded[build]
	if !ok {
		return nil, fmt.Errorf("profile: no profile for Windows build %d (have %v)", build, Builds())
	}
	return p, nil
}

// Builds lists the builds a profile exists for, in increasing order.
func Builds() []uint32 {
	out := make([]uint32, 0, len(Kernels))
	for _, k := range Kernels {
		out = append(out, k.Build)
	}
	slices.Sort(out)
	return out
}

func loadAll() (map[uint32]*Profile, error) {
	out := map[uint32]*Profile{}
	for _, k := range Kernels {
		data, err := files.ReadFile(fmt.Sprintf("windows/%d.json", k.Build))
		if err != nil {
			return nil, fmt.Errorf("profile: build %d: %w", k.Build, err)
		}
		p, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("profile: build %d: %w", k.Build, err)
		}
		if p.Build != k.Build || p.PDB != k.PDB {
			return nil, fmt.Errorf("profile: windows/%d.json is build %d of %s %s, want %s %s", k.Build, p.Build, p.PDB.Name, p.PDB.Key(), k.PDB.Name, k.PDB.Key())
		}
		out[k.Build] = p
	}
	return out, nil
}

// Parse decodes a profile and checks that it answers every need: each
// required one with a value, each optional one with a value or a mention in
// Absent, and nothing else.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if p.Format != Format {
		return nil, fmt.Errorf("format %d, this build reads %d", p.Format, Format)
	}
	if problems := p.Check(); len(problems) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return &p, nil
}

// Check lists where the profile and the needs disagree.
func (p *Profile) Check() []string {
	var out []string
	absent := map[string]bool{}
	for _, a := range p.Absent {
		if absent[a] {
			out = append(out, fmt.Sprintf("%s is listed absent twice", a))
		}
		absent[a] = true
	}
	answered := map[string]bool{}
	for _, n := range Needs {
		t, ok := p.Types[n.Type]
		answered[n.Type] = true
		if !ok {
			if !n.Optional || !absent[n.Type] {
				out = append(out, fmt.Sprintf("type %s is missing", n.Type))
			}
			continue
		}
		if absent[n.Type] {
			out = append(out, fmt.Sprintf("type %s is both present and absent", n.Type))
		}
		if t.Size == 0 {
			out = append(out, fmt.Sprintf("type %s has no size", n.Type))
		}
		for _, m := range n.Members {
			out = append(out, p.checkMember(n.Type, m, false, absent)...)
		}
		for _, m := range n.OptionalMembers {
			out = append(out, p.checkMember(n.Type, m, true, absent)...)
		}
		for name := range t.Members {
			if !slices.Contains(n.Members, name) && !slices.Contains(n.OptionalMembers, name) {
				out = append(out, fmt.Sprintf("member %s.%s is not a need", n.Type, name))
			}
		}
	}
	for name := range p.Types {
		if !answered[name] {
			out = append(out, fmt.Sprintf("type %s is not a need", name))
		}
	}
	for _, s := range NeedSymbols {
		if _, ok := p.Symbols[s]; !ok {
			out = append(out, fmt.Sprintf("symbol %s is missing", s))
		}
	}
	for _, s := range OptionalSymbols {
		_, ok := p.Symbols[s]
		if ok == absent[s] {
			out = append(out, fmt.Sprintf("symbol %s must be present or absent, not both or neither", s))
		}
	}
	for s := range p.Symbols {
		if !slices.Contains(NeedSymbols, s) && !slices.Contains(OptionalSymbols, s) {
			out = append(out, fmt.Sprintf("symbol %s is not a need", s))
		}
	}
	if len(p.Sections) == 0 {
		out = append(out, "no sections")
	}
	return out
}

func (p *Profile) checkMember(typ, path string, optional bool, absent map[string]bool) []string {
	m, ok := p.Types[typ].Members[path]
	full := typ + "." + path
	switch {
	case !ok && !(optional && absent[full]):
		return []string{fmt.Sprintf("member %s is missing", full)}
	case ok && absent[full]:
		return []string{fmt.Sprintf("member %s is both present and absent", full)}
	case ok && m.Width == 0:
		return []string{fmt.Sprintf("member %s has no width", full)}
	case ok && m.BitLen > 0 && uint64(m.BitPos)+uint64(m.BitLen) > 8*m.Width:
		return []string{fmt.Sprintf("member %s bit field does not fit its integer", full)}
	}
	return nil
}

// Member returns a member of a structure. It panics if the profile does not
// hold it.
func (p *Profile) Member(typ, path string) Member {
	t, ok := p.Types[typ]
	if !ok {
		panic(fmt.Sprintf("profile %d: no type %s", p.Build, typ))
	}
	m, ok := t.Members[path]
	if !ok {
		panic(fmt.Sprintf("profile %d: no member %s.%s", p.Build, typ, path))
	}
	return *m
}

// Off is a member's offset in its outermost structure.
func (p *Profile) Off(typ, path string) uint64 { return p.Member(typ, path).Offset }

// Size is a structure's size.
func (p *Profile) Size(typ string) uint64 {
	t, ok := p.Types[typ]
	if !ok {
		panic(fmt.Sprintf("profile %d: no type %s", p.Build, typ))
	}
	return t.Size
}

// RVA is a global's or a function's image-relative address.
func (p *Profile) RVA(name string) uint64 {
	v, ok := p.Symbols[name]
	if !ok {
		panic(fmt.Sprintf("profile %d: no symbol %s", p.Build, name))
	}
	return v
}

// Has says whether the build's PDB answers a need: a type ("_MM_SESSION_SPACE"),
// a member ("_EPROCESS.ImageFilePointer") or a symbol.
func (p *Profile) Has(name string) bool {
	if _, ok := p.Symbols[name]; ok {
		return true
	}
	if t, ok := p.Types[name]; ok {
		return t != nil
	}
	typ, path, ok := strings.Cut(name, ".")
	if !ok {
		return false
	}
	t, ok := p.Types[typ]
	if !ok {
		return false
	}
	_, ok = t.Members[path]
	return ok
}

// ImageSize is the kernel image's SizeOfImage: the end of its last section,
// rounded up to a page.
func (p *Profile) ImageSize() uint64 {
	var end uint64
	for _, s := range p.Sections {
		end = max(end, uint64(s.VirtualAddress)+(uint64(s.VirtualSize)+0xfff)&^0xfff)
	}
	return end
}
