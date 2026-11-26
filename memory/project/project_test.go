package project

import (
	"strings"
	"testing"
	"time"

	"github.com/aoiflux/fsagen/memory/truth"
)

var boot = time.Date(2026, 3, 12, 5, 0, 0, 0, time.UTC)

func sample() *truth.Truth {
	th := []truth.Thread{{TID: 1, Create: boot}}
	return &truth.Truth{
		Version: truth.Version, OS: "windows", Build: 26100, Boot: boot, Capture: boot.Add(time.Hour),
		Containers: []truth.Container{{Kind: truth.Raw, File: "x.raw"}, {Kind: truth.CrashDump, File: "x.dmp"}},
		Processes: []truth.Process{
			{PID: 4, Name: "System", Create: boot, Session: -1, Object: 0xffff1000, DTB: 0x1ad000, Threads: th},
			{PID: 1012, PPID: 704, Name: "fontdrvhost.exe", Create: boot.Add(16*time.Second + 1234567*time.Nanosecond), Session: -1,
				Object: 0xffff2000, DTB: 0x300000, UserSpace: true, Cmdline: `"fontdrvhost.exe"`, ImagePath: `C:\Windows\System32\fontdrvhost.exe`,
				KernelPath: `\Device\HarddiskVolume3\Windows\System32\fontdrvhost.exe`, Threads: th,
				Libraries: []truth.Library{{Base: 0x7ff600000000, Size: 0x20000, Path: `C:\Windows\System32\fontdrvhost.exe`, Lists: []string{"load"}}}},
			{PID: 2000, PPID: 4, Name: "gone.exe", Create: boot.Add(time.Minute), Exit: boot.Add(2 * time.Minute), Session: 0, Threads: th},
		},
	}
}

func find(t *testing.T, rs []Record, key string) Record {
	t.Helper()
	for _, r := range rs {
		if r.Key == key {
			return r
		}
	}
	t.Fatalf("no record %q in %v", key, rs)
	return Record{}
}

func TestEveryReaderLoads(t *testing.T) {
	readers := Readers()
	if strings.Join(readers, " ") != "cdb libvapour memprocfs vol3" {
		t.Fatalf("readers %v", readers)
	}
	for _, r := range readers {
		if _, err := Load(r); err != nil {
			t.Error(err)
		}
	}
}

// Each transform shows the truth the way its reader does, and a field a
// reader cannot show, or an entity outside a rule's scope, is not expected.
func TestProjections(t *testing.T) {
	x := sample()
	load := func(r string) []Record {
		rules, err := Load(r)
		if err != nil {
			t.Fatal(err)
		}
		return rules.Expected(x)
	}
	vol := load("vol3")
	font := find(t, vol, "process pid 1012")
	if font.Fields["name"] != "fontdrvhost.ex" {
		t.Errorf("vol3 name %q", font.Fields["name"])
	}
	if font.Fields["create_time"] != "2026-03-12T05:00:16.001234Z" {
		t.Errorf("vol3 time %q, want it cut to the microsecond", font.Fields["create_time"])
	}
	if _, ok := find(t, vol, "process pid 4").Fields["cmdline"]; ok {
		t.Error("vol3 expects a command line of System, which has no user space")
	}
	if font.Fields["session"] != NoSession {
		t.Errorf("vol3 session %q", font.Fields["session"])
	}
	for _, r := range vol {
		if r.Fields["pid"] == "2000" {
			t.Error("an exited process is expected of a list")
		}
	}
	lib := find(t, vol, "library pid 1012 base 0x7ff600000000")
	if lib.Fields["size"] != "131072" || lib.Fields["path"] != `C:\Windows\System32\fontdrvhost.exe` {
		t.Errorf("library %v", lib.Fields)
	}

	mp := find(t, load("memprocfs"), "process pid 1012")
	if mp.Fields["session"] != "0" {
		t.Errorf("memprocfs session %q, want the token's 0", mp.Fields["session"])
	}

	cdb := load("cdb")
	if got := find(t, cdb, "process pid 1012").Fields["name"]; got != "fontdrvhost.exe" {
		t.Errorf("cdb name %q, want the audit name in full", got)
	}
	if got := find(t, cdb, "process pid 4").Fields["name"]; got != "System" {
		t.Errorf("cdb name of System %q", got)
	}
	if _, ok := find(t, cdb, "process pid 4").Fields["session"]; ok {
		t.Error("cdb is expected to show a session it never shows")
	}
	rules, _ := Load("cdb")
	if rules.Opens(truth.Raw) || !rules.Opens(truth.CrashDump) {
		t.Error("cdb opens raw images, or not crash dumps")
	}

	lv := find(t, load("libvapour"), "process pid 1012")
	if lv.Fields["create_time"] != "2026-03-12T05:00:16.001234567Z" {
		t.Errorf("libvapour time %q, want it exact", lv.Fields["create_time"])
	}
}

func TestParseRefuses(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"reader", "reader: other\ncontainers: [raw]\n", `names the reader "other"`},
		{"no container", "reader: x\n", "no container"},
		{"container", "reader: x\ncontainers: [vmem]\n", `unknown container "vmem"`},
		{"kind", "reader: x\ncontainers: [raw]\nkinds:\n  socket: {key: [pid]}\n", `unknown kind "socket"`},
		{"no key", "reader: x\ncontainers: [raw]\nkinds:\n  process: {}\n", "has no key"},
		{"field", "reader: x\ncontainers: [raw]\nkinds:\n  process:\n    key: [pid]\n    fields: {colour: {shows: as-is}}\n", `"colour" is not a process field`},
		{"transform", "reader: x\ncontainers: [raw]\nkinds:\n  process:\n    key: [pid]\n    fields: {name: {shows: upper, evidence: e}}\n", `shows "upper"`},
		{"evidence", "reader: x\ncontainers: [raw]\nkinds:\n  process:\n    key: [pid]\n    fields: {name: {shows: stored-name}}\n", "needs evidence"},
		{"key scored", "reader: x\ncontainers: [raw]\nkinds:\n  process:\n    key: [pid]\n    fields: {pid: {shows: as-is}}\n", "both key and scored"},
		{"unknown setting", "reader: x\ncontainers: [raw]\nextra: 1\n", "not found"},
		{"resolution", "reader: x\ncontainers: [raw]\nkinds:\n  process:\n    key: [pid]\n    fields: {create_time: {shows: as-is, resolution: soon, evidence: e}}\n", `resolution "soon"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse("x", []byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
