package truth

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var boot = time.Date(2026, 3, 12, 5, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return boot.Add(d) }

// sample is a small machine: System, smss.exe, a session manager's exited
// child's csrss.exe, and one user process.
func sample() *Truth {
	thread := func(tid uint64, d time.Duration) []Thread {
		return []Thread{{TID: tid, Create: at(d), Object: 0xffffa00000001000 + Addr(tid)}}
	}
	return &Truth{
		Version: Version, OS: "windows", Build: 26100,
		PDB:        PDB{Name: "ntkrnlmp.pdb", GUID: "00112233445566778899AABBCCDDEEFF", Age: 1},
		KernelBase: 0xfffff80000000000, DTB: 0x1ad000,
		Boot: boot, Capture: at(2 * time.Hour),
		Containers: []Container{{Kind: Raw, File: "image.raw", SHA256: strings.Repeat("0", 64)}},
		Processes: []Process{
			{PID: 4, Name: "System", Create: boot, Session: -1, Object: 0xffffa00000002000, DTB: 0x1ad000, Threads: thread(8, 0)},
			{PID: 436, PPID: 4, Name: "smss.exe", Create: at(12 * time.Second), Session: -1, Object: 0xffffa00000003000, DTB: 0x200000,
				UserSpace: true, Cmdline: `\SystemRoot\System32\smss.exe`, Threads: thread(440, 12*time.Second)},
			{PID: 616, PPID: 520, Name: "csrss.exe", Create: at(14 * time.Second), Session: 0, Object: 0xffffa00000004000, DTB: 0x300000,
				UserSpace: true, Threads: thread(620, 14*time.Second),
				Handles: []Handle{{Value: 4, Type: "Process", Access: 0x1fffff, Object: 0xffffa00000005000, PID: 5124}}},
			{PID: 5124, PPID: 616, Name: "notes.exe", Create: at(time.Hour + 123456700), Session: 1, Object: 0xffffa00000005000, DTB: 0x400000,
				UserSpace: true, Cmdline: `notes.exe --open minutes.txt`, ImagePath: `C:\Program Files\notes\notes.exe`,
				Cwd: `C:\Program Files\notes\`, Environment: []string{`Path=C:\Windows`, "USERNAME=clerk"},
				Threads:   thread(5128, time.Hour+123456700),
				Libraries: []Library{{Base: 0x7ff612340000, Size: 0x22000, Path: `C:\Program Files\notes\notes.exe`, Lists: []string{"load", "memory"}}},
				Regions: []Region{
					{Start: 0x1000000000, End: 0x1000000fff, Kind: Private, Protection: "PAGE_READWRITE", Tag: "VadS", Object: 0xffffa00000006000},
					{Start: 0x7ff612340000, End: 0x7ff612361fff, Kind: Image, Protection: "PAGE_EXECUTE_WRITECOPY", Tag: "Vad ",
						Path: `\Program Files\notes\notes.exe`, Object: 0xffffa00000007000},
				},
				Host: "process:notes"},
		},
	}
}

func TestSampleIsSound(t *testing.T) {
	if p := sample().Check(); len(p) > 0 {
		t.Fatal(p)
	}
}

// A truth written and read back is the same, to the nanosecond and the
// address bit, and its addresses are hexadecimal strings.
func TestRoundTrip(t *testing.T) {
	want := sample()
	path := filepath.Join(t.TempDir(), FileName)
	if err := want.Write(path); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if string(a) != string(b) {
		t.Fatalf("read back differs:\n%s\n%s", a, b)
	}
	if !strings.Contains(string(a), `"kernel_base":"0xfffff80000000000"`) {
		t.Errorf("kernel base not written as hex: %s", a)
	}
	if !got.Processes[3].Create.Equal(want.Processes[3].Create) {
		t.Errorf("creation time %v, want %v", got.Processes[3].Create, want.Processes[3].Create)
	}
}

func TestParseRefuses(t *testing.T) {
	good, _ := json.Marshal(sample())
	for _, tc := range []struct{ name, data, want string }{
		{"unknown field", strings.Replace(string(good), `"os"`, `"extra":1,"os"`, 1), "unknown field"},
		{"version", strings.Replace(string(good), `"version":1`, `"version":2`, 1), "version 2"},
		{"address", strings.Replace(string(good), `"dtb":"0x1ad000"`, `"dtb":"1ad000"`, 1), "not 0x"},
		{"invariant", strings.Replace(string(good), `"pid":436`, `"pid":437`, 1), "not a nonzero multiple of four"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// Each invariant, broken on purpose, is noticed: on the truth, and so also
// on a reader's observations, which take the same check.
func TestCheckNoticesEachInvariant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(*Truth)
		want   string
	}{
		{"odd id", func(x *Truth) { x.Processes[1].PID = 437 }, "not a nonzero multiple of four"},
		{"zero id", func(x *Truth) { x.Processes[1].PID = 0 }, "not a nonzero multiple of four"},
		{"shared id", func(x *Truth) { x.Processes[3].PID = 616 }, "2 running processes hold the id 616"},
		{"before boot", func(x *Truth) { x.Processes[1].Create = boot.Add(-time.Second) }, "outside boot to capture"},
		{"after capture", func(x *Truth) { x.Processes[3].Create = x.Capture.Add(time.Nanosecond) }, "outside boot to capture"},
		{"exit before create", func(x *Truth) { x.Processes[3].Exit = x.Processes[3].Create.Add(-time.Second) }, "before its creation"},
		{"no thread", func(x *Truth) { x.Processes[2].Threads = nil }, "running with no thread"},
		{"own parent", func(x *Truth) { x.Processes[3].PPID = 5124 }, "its own parent"},
		{"parent later", func(x *Truth) { x.Processes[2].PPID = 5124 }, "created after it"},
		{"cycle", func(x *Truth) {
			x.Processes[2].Create, x.Processes[2].PPID = x.Processes[3].Create, 5124
		}, "ancestry that loops"},
		{"user fields without user space", func(x *Truth) { x.Processes[0].Cmdline = "System" }, "no user space"},
		{"capture before boot", func(x *Truth) { x.Capture = boot.Add(-time.Hour) }, "capture is before boot"},
		{"no container", func(x *Truth) { x.Containers = nil }, "no container"},
		{"container kind", func(x *Truth) { x.Containers[0].Kind = "vmem" }, `kind "vmem"`},
		{"region backwards", func(x *Truth) { r := &x.Processes[3].Regions[0]; r.End = r.Start - 1 }, "ends before it starts"},
		{"regions overlap", func(x *Truth) { x.Processes[3].Regions[0].End = x.Processes[3].Regions[1].Start }, "overlaps"},
		{"region kind", func(x *Truth) { x.Processes[3].Regions[0].Kind = "mapped" }, `kind "mapped"`},
		{"image without file", func(x *Truth) { x.Processes[3].Regions[1].Path = "" }, "names no file"},
		{"library without region", func(x *Truth) { x.Processes[3].Regions = x.Processes[3].Regions[:1] }, "no image region covering it"},
		{"library larger than its region", func(x *Truth) { x.Processes[3].Libraries[0].Size += 0x1000 }, "no image region covering it"},
		{"thread id twice", func(x *Truth) {
			x.Processes[3].Threads = append(x.Processes[3].Threads, x.Processes[3].Threads[0])
		}, "two threads have the id 5128"},
		{"handle value", func(x *Truth) { x.Processes[2].Handles[0].Value = 6 }, "handle value 0x6"},
		{"handle twice", func(x *Truth) {
			x.Processes[2].Handles = append(x.Processes[2].Handles, x.Processes[2].Handles[0])
		}, "held twice"},
		{"environment string", func(x *Truth) {
			x.Processes[3].Environment = append(x.Processes[3].Environment, "=C:")
		}, "not NAME=value"},
		{"regions without user space", func(x *Truth) { x.Processes[0].Regions = x.Processes[3].Regions }, "no user space"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := sample()
			tc.break_(x)
			problems := strings.Join(x.Check(), "\n")
			if !strings.Contains(problems, tc.want) {
				t.Fatalf("got %q, want %q", problems, tc.want)
			}
		})
	}
}

// An exited process may hold an id a running one now has: only running
// processes must differ.
func TestExitedProcessMayShareAnID(t *testing.T) {
	x := sample()
	old := x.Processes[3]
	old.Exit, old.Create = at(30*time.Minute), at(20*time.Minute)
	x.Processes = append(x.Processes, old)
	if p := x.Check(); len(p) > 0 {
		t.Fatal(p)
	}
}
