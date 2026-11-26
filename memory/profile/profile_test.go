package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEveryKernelHasAProfile(t *testing.T) {
	for _, k := range Kernels {
		p, err := Windows(k.Build)
		if err != nil {
			t.Fatal(err)
		}
		if p.PDB != k.PDB {
			t.Errorf("build %d: PDB %+v, want %+v", k.Build, p.PDB, k.PDB)
		}
		// The placement rules: a kernel image mapped as a run of large pages
		// between 4 and 24 MiB, and every structure the generator pools
		// small enough for a small pool block.
		if size := p.ImageSize(); size < 0x200000 || size > 0x1800000 {
			t.Errorf("build %d: image of %#x bytes", k.Build, size)
		}
		for _, typ := range []string{"_EPROCESS", "_ETHREAD", "_TOKEN", "_KLDR_DATA_TABLE_ENTRY"} {
			if p.Size(typ) > 0xf00 {
				t.Errorf("build %d: %s of %#x bytes", k.Build, typ, p.Size(typ))
			}
		}
	}
	if _, err := Windows(19045); err == nil {
		t.Error("a build with no profile loaded")
	}
}

// The facts the M1 spike measured on 26100 with llvm-pdbutil and the PDB's
// table, and the 14393 session space the PDB types.
func TestKnownFacts(t *testing.T) {
	p26, err := Windows(26100)
	if err != nil {
		t.Fatal(err)
	}
	p14, err := Windows(14393)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(p26.Sections); got != 36 {
		t.Errorf("26100 has %d sections, want 36", got)
	}
	if s := p26.Sections[0]; s.Name != ".rdata" || s.VirtualAddress != 0x1000 || s.VirtualSize != 876848 {
		t.Errorf("26100 first section %+v", s)
	}
	if p26.Has("_MM_SESSION_SPACE") || !p14.Has("_MM_SESSION_SPACE") {
		t.Error("only 14393's PDB types the session space")
	}
	if p14.Off("_MM_SESSION_SPACE", "SessionId") != 8 || p14.Off("_MM_SESSION_SPACE", "ProcessList") != 0x10 {
		t.Error("14393 session space is not SessionId at 8 and ProcessList at 0x10")
	}
	for _, p := range []*Profile{p14, p26} {
		if !p.Has("_EPROCESS.ImageFileName") || !p.Has("PsActiveProcessHead") || p.Has("_EPROCESS.NoSuchMember") || p.Has("NoSuchSymbol") {
			t.Errorf("build %d: Has answers wrongly", p.Build)
		}
		if m := p.Member("_EPROCESS", "ImageFileName"); m.Width != 15 || m.Pointer {
			t.Errorf("build %d: ImageFileName %+v", p.Build, m)
		}
		if m := p.Member("_EPROCESS", "ProcessInSession"); m.BitLen != 1 || m.Width != 4 {
			t.Errorf("build %d: ProcessInSession %+v", p.Build, m)
		}
		if m := p.Member("_MMVAD_SHORT", "u.VadFlags.Protection"); m.BitLen != 5 {
			t.Errorf("build %d: VAD protection %+v", p.Build, m)
		}
		if !p.Member("_EPROCESS", "Peb").Pointer {
			t.Errorf("build %d: Peb is not a pointer", p.Build)
		}
	}
}

func TestAccessorsRefuseWhatTheProfileLacks(t *testing.T) {
	p, err := Windows(26100)
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(){
		"type":          func() { p.Size("_NO_SUCH_TYPE") },
		"member":        func() { p.Off("_EPROCESS", "NoSuchMember") },
		"absent type":   func() { p.Off("_MM_SESSION_SPACE", "SessionId") },
		"member's type": func() { p.Member("_NO_SUCH_TYPE", "X") },
		"symbol":        func() { p.RVA("NoSuchSymbol") },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		})
	}
}

// Each change to a valid profile is refused when parsed.
func TestParseRefusesABrokenProfile(t *testing.T) {
	good, err := files.ReadFile("windows/26100.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(m map[string]any)
		want   string
	}{
		{"other format", func(m map[string]any) { m["format"] = 2 }, "format 2"},
		{"unknown field", func(m map[string]any) { m["extra"] = 1 }, "unknown field"},
		{"required member missing", func(m map[string]any) { delete(members(m, "_EPROCESS"), "Peb") }, "_EPROCESS.Peb is missing"},
		{"member not a need", func(m map[string]any) {
			members(m, "_EPROCESS")["Spare"] = map[string]any{"offset": 1, "width": 1}
		}, "_EPROCESS.Spare is not a need"},
		{"type not a need", func(m map[string]any) {
			m["types"].(map[string]any)["_SPARE"] = map[string]any{"size": 8}
		}, "type _SPARE is not a need"},
		{"required type missing", func(m map[string]any) { delete(m["types"].(map[string]any), "_ETHREAD") }, "type _ETHREAD is missing"},
		{"optional type neither present nor absent", func(m map[string]any) { m["absent"] = []any{} }, "type _MM_SESSION_SPACE is missing"},
		{"optional member neither present nor absent", func(m map[string]any) {
			delete(members(m, "_EPROCESS"), "ImageFilePointer")
		}, "_EPROCESS.ImageFilePointer is missing"},
		{"present and absent", func(m map[string]any) {
			m["absent"] = []any{"_MM_SESSION_SPACE", "_EPROCESS.ImageFilePointer"}
		}, "both present and absent"},
		{"listed absent twice", func(m map[string]any) {
			m["absent"] = []any{"_MM_SESSION_SPACE", "_MM_SESSION_SPACE"}
		}, "absent twice"},
		{"zero width", func(m map[string]any) {
			members(m, "_EPROCESS")["Peb"].(map[string]any)["width"] = 0
		}, "Peb has no width"},
		{"bit field overflows", func(m map[string]any) {
			members(m, "_EPROCESS")["ProcessInSession"].(map[string]any)["bit_pos"] = 31
			members(m, "_EPROCESS")["ProcessInSession"].(map[string]any)["bit_len"] = 2
		}, "does not fit"},
		{"zero size", func(m map[string]any) {
			m["types"].(map[string]any)["_EPROCESS"].(map[string]any)["size"] = 0
		}, "_EPROCESS has no size"},
		{"symbol missing", func(m map[string]any) { delete(m["symbols"].(map[string]any), "PsActiveProcessHead") }, "symbol PsActiveProcessHead is missing"},
		{"symbol not a need", func(m map[string]any) { m["symbols"].(map[string]any)["Spare"] = 1 }, "symbol Spare is not a need"},
		{"no sections", func(m map[string]any) { m["sections"] = []any{} }, "no sections"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(good, &m); err != nil {
				t.Fatal(err)
			}
			tc.change(m)
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Parse(data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

func members(m map[string]any, typ string) map[string]any {
	return m["types"].(map[string]any)[typ].(map[string]any)["members"].(map[string]any)
}
