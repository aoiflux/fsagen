// Command memprofile writes the memory generator's kernel profiles,
// memory/profile/windows/<build>.json: for each kernel build in
// profile.Kernels, the facts the generator needs from that build's public
// kernel PDB and nothing else.
//
// Two inputs per build, both found by the PDB's identity:
//
//   - the PDB itself, in a symbol store laid out as a debugger's
//     downstream store keeps it (<store>/ntkrnlmp.pdb/<GUID><age>/ntkrnlmp.pdb),
//     for the image's section headers;
//   - libvapour's table of that PDB (its .vsym cache), for structure sizes,
//     member offsets and global addresses.
//
// The module is separate from fsagen's own so that fsagen needs no PDB
// reader: only this tool and its test read PDBs.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aoiflux/libvapour/symbols"

	"github.com/aoiflux/fsagen/memory/profile"
)

func main() {
	store := flag.String("symbols", defaultStore(), "symbol store holding the kernels' PDBs")
	vsyms := flag.String("vsym", defaultVsyms(), "directory of libvapour's Windows tables")
	out := flag.String("out", filepath.Join("memory", "profile", "windows"), "directory to write <build>.json into")
	only := flag.Uint("build", 0, "write only this build's profile")
	flag.Parse()
	failed := false
	for _, k := range profile.Kernels {
		if *only != 0 && uint32(*only) != k.Build {
			continue
		}
		data, err := build(k, pdbPath(*store, k.PDB), vsymPath(*vsyms, k.PDB))
		if err == nil {
			err = os.WriteFile(filepath.Join(*out, fmt.Sprintf("%d.json", k.Build)), data, 0o644)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "memprofile: build %d: %v\n", k.Build, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// defaultStore is the debuggers' default downstream store on Windows; the
// environment variable FSAGEN_SYMBOLS names another.
func defaultStore() string {
	if s := os.Getenv("FSAGEN_SYMBOLS"); s != "" {
		return s
	}
	return filepath.Join(os.Getenv("ProgramData"), "dbg", "sym")
}

// defaultVsyms is libvapour's cache of Windows tables.
func defaultVsyms() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "libvapour", "symbols", "windows", "10")
}

func pdbPath(store string, p profile.PDB) string {
	return filepath.Join(store, p.Name, p.Key(), p.Name)
}

func vsymPath(dir string, p profile.PDB) string {
	return filepath.Join(dir, fmt.Sprintf("%s-%s-%d.vsym", strings.TrimSuffix(p.Name, ".pdb"), p.GUID, p.Age))
}

// build derives one kernel's profile and returns it encoded.
func build(k profile.Kernel, pdb, vsym string) ([]byte, error) {
	f, err := os.Open(pdb)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	facts, err := readPDB(f, st.Size())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pdb, err)
	}
	if facts.guid != k.PDB.GUID || facts.age != k.PDB.Age {
		return nil, fmt.Errorf("%s is %s age %d, want %s age %d", pdb, facts.guid, facts.age, k.PDB.GUID, k.PDB.Age)
	}
	t, err := symbols.ReadFile(vsym)
	if err != nil {
		return nil, err
	}
	if b, ok := t.WindowsPDB(); !ok || b.GUID != k.PDB.GUID || b.Age != k.PDB.Age {
		return nil, fmt.Errorf("%s is not the table of %s %s", vsym, k.PDB.Name, k.PDB.Key())
	}
	p, err := derive(k, t, facts.sections)
	if err != nil {
		return nil, err
	}
	return encode(p)
}

// derive resolves every need against the table.
func derive(k profile.Kernel, t *symbols.Table, sections []profile.Section) (*profile.Profile, error) {
	p := &profile.Profile{
		Format: profile.Format, Build: k.Build, PDB: k.PDB,
		Source:   fmt.Sprintf("derived by tools/memprofile from %s %s: section header stream, type records, public symbols", k.PDB.Name, k.PDB.Key()),
		Sections: sections,
		Types:    map[string]*profile.Type{},
		Symbols:  map[string]uint64{},
	}
	var problems []string
	for _, n := range profile.Needs {
		size, err := t.SizeOf(n.Type)
		if err != nil {
			if n.Optional && unknown(err) {
				p.Absent = append(p.Absent, n.Type)
				continue
			}
			problems = append(problems, fmt.Sprintf("type %s: %v", n.Type, err))
			continue
		}
		typ := &profile.Type{Size: size, Members: map[string]*profile.Member{}}
		p.Types[n.Type] = typ
		for _, path := range slices.Concat(n.Members, n.OptionalMembers) {
			m, err := resolve(t, n.Type, path)
			switch {
			case err == nil:
				typ.Members[path] = &m
			case unknown(err) && slices.Contains(n.OptionalMembers, path):
				p.Absent = append(p.Absent, n.Type+"."+path)
			default:
				problems = append(problems, fmt.Sprintf("%s.%s: %v", n.Type, path, err))
			}
		}
		if len(typ.Members) == 0 {
			typ.Members = nil
		}
	}
	for _, name := range slices.Concat(profile.NeedSymbols, profile.OptionalSymbols) {
		s, err := t.LookupSymbol(name)
		switch {
		case err == nil:
			p.Symbols[name] = s.Address
		case slices.Contains(profile.OptionalSymbols, name):
			p.Absent = append(p.Absent, name)
		default:
			problems = append(problems, fmt.Sprintf("symbol %s: %v", name, err))
		}
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	slices.Sort(p.Absent)
	if problems := p.Check(); len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	return p, nil
}

func unknown(err error) bool {
	var ut symbols.UnknownTypeError
	var uf symbols.UnknownFieldError
	return errors.As(err, &ut) || errors.As(err, &uf)
}

// resolve follows a dotted member path through embedded structures and
// unions, adding up offsets.
func resolve(t *symbols.Table, typ, path string) (profile.Member, error) {
	var off uint64
	cur := typ
	parts := strings.Split(path, ".")
	for i := 0; i < len(parts); i++ {
		name := parts[i]
		// A member of an unnamed union: the table holds the union's offset
		// only, and the member starts there.
		if i+1 < len(parts)-1 {
			if member, ok := profile.UnionMembers[cur+"."+name+"."+parts[i+1]]; ok {
				f, err := t.Field(cur, name)
				if err != nil {
					return profile.Member{}, err
				}
				off += f.Offset
				cur = member
				i++
				continue
			}
		}
		f, err := t.Field(cur, name)
		if err != nil {
			return profile.Member{}, err
		}
		off += f.Offset
		if i == len(parts)-1 {
			w, err := t.FieldSize(cur, name)
			if err != nil {
				return profile.Member{}, fmt.Errorf("width: %w", err)
			}
			return profile.Member{Offset: off, Width: w, BitPos: f.Type.BitOffset, BitLen: f.Type.BitLength, Pointer: f.Type.IsPointer}, nil
		}
		if f.Type.IsPointer || f.Type.IsArray {
			return profile.Member{}, fmt.Errorf("%s walks through a pointer or an array at %s", path, name)
		}
		cur = f.Type.Name
	}
	return profile.Member{}, errors.New("empty member path")
}

// encode writes a profile as the committed file holds it: indented, keys
// sorted, a final newline.
func encode(p *profile.Profile) ([]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
