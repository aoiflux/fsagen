package conformance

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aoiflux/libvapour"
	"github.com/aoiflux/libvapour/tools"
	"github.com/aoiflux/libvapour/tools/any/memoryranges"
	"github.com/aoiflux/libvapour/tools/any/processarguments"
	"github.com/aoiflux/libvapour/tools/any/processenvironment"
	"github.com/aoiflux/libvapour/tools/any/processlist"
	"github.com/aoiflux/libvapour/tools/windows/handlelist"
	"github.com/aoiflux/libvapour/tools/windows/librarycompare"
	"github.com/aoiflux/libvapour/tools/windows/librarylist"
	"github.com/aoiflux/libvapour/tools/windows/processcompare"
	"github.com/aoiflux/libvapour/tools/windows/threadlist"

	"github.com/aoiflux/fsagen/compile"
	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/listing"
	"github.com/aoiflux/fsagen/memory/memcheck"
	"github.com/aoiflux/fsagen/memory/observe"
	"github.com/aoiflux/fsagen/memory/project"
	"github.com/aoiflux/fsagen/memory/score"
	memtruth "github.com/aoiflux/fsagen/memory/truth"
	"github.com/aoiflux/fsagen/memory/winmem"
	"github.com/aoiflux/fsagen/oracle"
	"github.com/aoiflux/fsagen/prng"
	"github.com/aoiflux/fsagen/spec"
)

// The memory battery (plans M2 and M3) runs on the memory generator's
// image of one host, once per build it can claim: the structural check
// (L1) and the process invariants (L2) hold, and every reader that is
// present recovers exactly what its projection says it should, from every
// container it opens (L3).
//
// libvapour runs in-process and always. The other readers run when found:
// on PATH (vol, cdb, and a python that imports memprocfs), or where these
// test-only environment variables say (the product reads none):
//
//	FSAGEN_VOL3          vol.py of a Volatility 3 source tree, or its vol executable
//	FSAGEN_MEMPROCFS     the MemProcFS directory holding memprocfs.py
//	FSAGEN_CDB           cdb.exe
//	FSAGEN_CDB_SYMBOLS   cdb's symbol path, for the kernel's PDB
//	FSAGEN_PYTHON        the python that runs vol.py and the MemProcFS helper
//
// Volatility 3 runs offline: its symbol table for each build's kernel must
// be in its cache already.

// The image files a run writes.
const (
	rawFile  = "memory.raw"
	dumpFile = "memory.dmp"
)

var memoryStart = time.Date(2026, 3, 12, 6, 0, 0, 0, time.UTC)

// memoryHost is the battery's machine: a desktop with one interactive
// user, a program the user runs, and one that has exited by the capture.
func memoryHost(build uint32) (*host.Host, error) {
	at := func(v string) (time.Time, error) {
		d, err := time.ParseDuration(v)
		return memoryStart.Add(d), err
	}
	in := &spec.HostSpec{
		Name: "WS-0417", Boot: "-20m",
		Users:  []spec.HostUser{{Name: "clerk"}},
		Logons: []spec.HostLogon{{ID: "console", User: "clerk", Start: "-18m"}},
		Processes: []spec.HostProcess{
			{ID: "notes", Image: `C:\Users\clerk\AppData\Local\Programs\notes\notes.exe`, Logon: "console", Start: "-7m",
				CommandLine: `"C:\Users\clerk\AppData\Local\Programs\notes\notes.exe" --open C:\Users\clerk\Documents\minutes.txt`},
			{ID: "gone", Image: `C:\Windows\System32\whoami.exe`, Logon: "console", Start: "-6m", Exit: "-5m"},
		},
	}
	h, problems := host.Build(in, memoryStart, prng.Root(7).Derive("host"), at, build)
	if len(problems) > 0 {
		return nil, fmt.Errorf("memory host: %v", problems)
	}
	return h, nil
}

// writeMemory generates the battery's image of one build into a temporary
// directory: both containers, the truth and the structure listing.
func writeMemory(build uint32) (string, error) {
	h, err := memoryHost(build)
	if err != nil {
		return "", err
	}
	out, err := os.MkdirTemp("", fmt.Sprintf("fsagen-memory-%d-", build))
	if err != nil {
		return "", err
	}
	return out, writeImage(out, h, winmem.Config{Build: build, Capture: memoryStart, Key: prng.Root(7).Derive("memory")})
}

// writeImage generates a host's image into out as a run writes it.
func writeImage(out string, h *host.Host, cfg winmem.Config) error {
	img, err := winmem.Generate(h, cfg)
	if err != nil {
		return err
	}
	var containers []memtruth.Container
	for _, c := range []struct {
		kind, file string
		write      func(io.Writer) error
	}{{memtruth.Raw, rawFile, img.WriteRaw}, {memtruth.CrashDump, dumpFile, img.WriteCrashDump}} {
		f, err := os.Create(filepath.Join(out, c.file))
		if err != nil {
			return err
		}
		sum := sha256.New()
		err = c.write(io.MultiWriter(f, sum))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		containers = append(containers, memtruth.Container{Kind: c.kind, File: c.file, SHA256: fmt.Sprintf("%x", sum.Sum(nil))})
	}
	x, err := img.Truth(containers)
	if err != nil {
		return err
	}
	if err := x.Write(filepath.Join(out, memtruth.FileName)); err != nil {
		return err
	}
	return img.Listing().Write(filepath.Join(out, listing.FileName))
}

// memoryRuns builds each build's image once per test binary.
var memoryRuns = func() map[uint32]func(*testing.T) string {
	runs := map[uint32]func(*testing.T) string{}
	for _, b := range winmem.Builds() {
		runs[b] = sync1(func() (string, error) { return writeMemory(b) })
	}
	return runs
}()

type errSkip string

func (e errSkip) Error() string { return string(e) }

func sync1(f func() (string, error)) func(*testing.T) string {
	var (
		done bool
		dir  string
		err  error
	)
	return func(t *testing.T) string {
		t.Helper()
		if !done {
			dir, err = f()
			done = true
		}
		if s, ok := err.(errSkip); ok {
			t.Skip(string(s))
		}
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
}

func loadMemory(t *testing.T, build uint32) (string, *memtruth.Truth, *listing.Listing) {
	t.Helper()
	dir := memoryRuns[build](t)
	x, err := memtruth.Read(filepath.Join(dir, memtruth.FileName))
	if err != nil {
		t.Fatal(err)
	}
	l, err := listing.Read(filepath.Join(dir, listing.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return dir, x, l
}

// eachBuild runs f once per build the generator can claim.
func eachBuild(t *testing.T, f func(t *testing.T, build uint32)) {
	for _, b := range winmem.Builds() {
		t.Run(strconv.Itoa(int(b)), func(t *testing.T) { f(t, b) })
	}
}

// processOf is the index of the truth's process rendering a host process.
func processOf(t *testing.T, x *memtruth.Truth, id string) int {
	t.Helper()
	for i, p := range x.Processes {
		if p.Host == id {
			return i
		}
	}
	t.Fatalf("no process renders host process %s", id)
	return -1
}

func TestMemoryStructure(t *testing.T) {
	eachBuild(t, func(t *testing.T, build uint32) {
		dir, x, l := loadMemory(t, build)
		raw, err := os.Open(filepath.Join(dir, rawFile))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		for _, p := range memcheck.Check(raw, l, x) {
			t.Error(p)
		}
		t.Logf("%s: %d spaces, %d objects, %d links checked", dir, len(l.Spaces), len(l.Objects), len(l.Links))
	})
}

// reader runs one reader on one container and returns its records, or
// skips when the reader is not present.
type memReader func(t *testing.T, image string, keys map[string][]string) []project.Record

var memReaders = map[string]memReader{
	"libvapour": readLibvapour,
	"vol3":      readVol3,
	"memprocfs": readMemProcFS,
	"cdb":       readCdb,
}

func TestMemoryBattery(t *testing.T) {
	eachBuild(t, battery)
}

func battery(t *testing.T, build uint32) {
	dir, x, _ := loadMemory(t, build)
	scoreReaders(t, dir, x)
}

// scoreReaders runs every reader present on every container it opens and
// requires each to score perfect against its projection of the truth.
func scoreReaders(t *testing.T, dir string, x *memtruth.Truth) {
	for _, name := range project.Readers() {
		rules, err := project.Load(name)
		if err != nil {
			t.Fatal(err)
		}
		read := memReaders[name]
		if read == nil {
			t.Fatalf("no runner for reader %s", name)
		}
		for _, c := range x.Containers {
			if !rules.Opens(c.Kind) {
				continue
			}
			t.Run(name+"/"+c.Kind, func(t *testing.T) {
				got := read(t, filepath.Join(dir, c.File), rules.Keys())
				for _, p := range memtruth.CheckProcesses(observedProcs(got), x.Boot, x.Capture) {
					t.Errorf("observed: %s", p)
				}
				cats := score.Score(rules.Expected(x), got, rules.Keys())
				report(t, cats)
				if !score.Perfect(cats) {
					t.Errorf("%s on the %s container does not score perfect", name, c.Kind)
				}
			})
		}
	}
}

// A wrong truth is noticed: each change to the truth makes libvapour's
// reading of the same image fall short, in the category it belongs to.
func TestMemoryBatteryNoticesAWrongTruth(t *testing.T) {
	const build = 26100
	dir, x0, _ := loadMemory(t, build)
	rules, err := project.Load("libvapour")
	if err != nil {
		t.Fatal(err)
	}
	got := readLibvapour(t, filepath.Join(dir, rawFile), rules.Keys())
	lsass, notes := processOf(t, x0, host.RoleLsass), processOf(t, x0, "notes")
	for _, tc := range []struct {
		name     string
		change   func(*memtruth.Truth)
		category string
		want     string
	}{
		{"parent", func(x *memtruth.Truth) { x.Processes[lsass].PPID += 4 }, "process fields", "ppid"},
		{"creation", func(x *memtruth.Truth) {
			x.Processes[lsass].Create = x.Processes[lsass].Create.Add(100 * time.Nanosecond)
		}, "process fields", "create_time"},
		{"command line", func(x *memtruth.Truth) { x.Processes[notes].Cmdline += " " }, "process fields", "cmdline"},
		{"library size", func(x *memtruth.Truth) { x.Processes[notes].Libraries[0].Size += pageSizeForTests }, "library fields", "size"},
		{"thread count", func(x *memtruth.Truth) { x.Processes[notes].Threads = x.Processes[notes].Threads[1:] }, "process fields", "threads"},
		{"thread creation", func(x *memtruth.Truth) {
			th := &x.Processes[notes].Threads[1]
			th.Create = th.Create.Add(time.Millisecond)
		}, "thread fields", "create_time"},
		{"region protection", func(x *memtruth.Truth) { x.Processes[notes].Regions[0].Protection = "PAGE_EXECUTE" }, "region fields", "protection"},
		{"region file", func(x *memtruth.Truth) {
			for i, r := range x.Processes[notes].Regions {
				if r.Kind == memtruth.Image {
					x.Processes[notes].Regions[i].Path += "x"
					return
				}
			}
		}, "region fields", "path"},
		{"environment value", func(x *memtruth.Truth) { x.Processes[notes].Environment[0] += "x" }, "variable fields", "value"},
		{"handle access", func(x *memtruth.Truth) {
			c := processOf(t, x, host.RoleCsrss)
			x.Processes[c].Handles[0].Access = 0x1000
		}, "handle fields", "access"},
		{"loader list", func(x *memtruth.Truth) {
			x.Processes[notes].Libraries[1].Lists = []string{"load", "memory"}
		}, "loader fields", "in_init"},
		{"csrss handle", func(x *memtruth.Truth) {
			c := processOf(t, x, host.RoleCsrss)
			x.Processes[c].Handles = x.Processes[c].Handles[1:]
		}, "compare fields", "csrss_handle"},
		{"process missing from the truth", func(x *memtruth.Truth) {
			x.Processes = append(x.Processes[:notes:notes], x.Processes[notes+1:]...)
		}, "processes", "no such process"},
		{"process the image lacks", func(x *memtruth.Truth) {
			p := x.Processes[notes]
			p.PID, p.Libraries = 9996, nil
			x.Processes = append(x.Processes, p)
		}, "processes", "process pid 9996"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, x, _ := loadMemory(t, build)
			tc.change(x)
			cats := score.Score(rules.Expected(x), got, rules.Keys())
			if score.Perfect(cats) {
				t.Fatal("a wrong truth scored perfect")
			}
			for _, c := range cats {
				if c.Name == tc.category && strings.Contains(fmt.Sprint(c.Missing, c.Extra, c.Wrong), tc.want) {
					return
				}
			}
			report(t, cats)
			t.Fatalf("no %s finding naming %q", tc.category, tc.want)
		})
	}
}

const pageSizeForTests = 0x1000

// A damaged image is noticed: the active-process list head moved to skip
// System breaks the structural check, and libvapour no longer recovers the
// model.
func TestMemoryBatteryNoticesADamagedImage(t *testing.T) {
	dir, x, l := loadMemory(t, 26100)
	data, err := os.ReadFile(filepath.Join(dir, rawFile))
	if err != nil {
		t.Fatal(err)
	}
	within := func(a memtruth.Addr, o listing.Object) bool {
		return a >= o.Address && uint64(a) < uint64(o.Address)+o.Size
	}
	var image, system listing.Object
	for _, o := range l.Objects {
		switch {
		case o.Type == "PE image" && o.Address == x.KernelBase:
			image = o
		case o.Type == "_EPROCESS" && o.Address == x.Processes[0].Object:
			system = o
		}
	}
	// The head lives in the kernel image and links forward into System; the
	// entry it reaches links forward to the next process. The active list's
	// head is the first such head the generator writes (the kernel's own
	// process list, KiProcessListHead, comes after it).
	var head, entry memtruth.Addr
	for _, k := range l.Links {
		if k.Kind == listing.List && within(k.At, image) && within(k.Value, system) {
			head, entry = k.At, k.Value
			break
		}
	}
	next := nextOf(l, entry)
	if head == 0 || next == 0 {
		t.Fatal("no active-process list head found in the listing")
	}
	pa, ok := memcheck.Translate(bytes.NewReader(data), l.RAM, uint64(l.Spaces[0].CR3), uint64(head))
	if !ok {
		t.Fatalf("%s is not mapped", head)
	}
	putU64(data[pa:], uint64(next))
	damaged := filepath.Join(t.TempDir(), "damaged.raw")
	if err := os.WriteFile(damaged, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if p := memcheck.Check(bytes.NewReader(data), l, x); len(p) == 0 {
		t.Error("the structural check passed a damaged image")
	} else {
		t.Logf("structural check: %v", p)
	}
	rules, err := project.Load("libvapour")
	if err != nil {
		t.Fatal(err)
	}
	got, err := libvapourRecords(damaged, rules.Keys())
	if err != nil {
		t.Logf("libvapour refused the damaged image: %v", err)
		return
	}
	cats := score.Score(rules.Expected(x), got, rules.Keys())
	if score.Perfect(cats) {
		t.Error("libvapour scored perfect on a damaged image")
	}
	report(t, cats)
}

// nextOf is the value of the list link stored at at.
func nextOf(l *listing.Listing, at memtruth.Addr) memtruth.Addr {
	for _, k := range l.Links {
		if k.At == at && k.Kind == listing.List {
			return k.Value
		}
	}
	return 0
}

func putU64(b []byte, v uint64) {
	for i := range 8 {
		b[i] = byte(v >> (8 * i))
	}
}

func report(t *testing.T, cats []*oracle.Category) {
	t.Helper()
	for _, c := range cats {
		t.Logf("%-15s expected %3d tp %3d fp %d fn %d", c.Name, c.Expected, c.TP, c.FP, c.FN)
		for _, m := range c.Missing {
			t.Logf("    missing %s", m)
		}
		for _, e := range c.Extra {
			t.Logf("    extra %s (line %d): %s", e.Path, e.Line, e.Reason)
		}
		for _, w := range c.Wrong {
			t.Logf("    %s %s: %q, want %q (line %d)", w.Path, w.Field, w.Found, w.Expected, w.Line)
		}
	}
}

// observedProcs turns a reader's process records into the form the
// invariants take; what the reader did not show is unknown.
func observedProcs(rs []project.Record) []memtruth.Proc {
	var out []memtruth.Proc
	for _, r := range rs {
		if r.Kind != project.Process {
			continue
		}
		p := memtruth.Proc{Threads: -1, Label: r.Key}
		p.PID, _ = strconv.ParseUint(r.Fields["pid"], 10, 64)
		p.PPID, _ = strconv.ParseUint(r.Fields["ppid"], 10, 64)
		p.Create, _ = time.Parse(time.RFC3339Nano, r.Fields["create_time"])
		p.Exit, _ = time.Parse(time.RFC3339Nano, r.Fields["exit_time"])
		if n, err := strconv.Atoi(r.Fields["threads"]); err == nil {
			p.Threads = n
		}
		out = append(out, p)
	}
	return out
}

func readLibvapour(t *testing.T, image string, keys map[string][]string) []project.Record {
	t.Helper()
	rs, err := libvapourRecords(image, keys)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// libvapourRecords opens the image offline and strict, and turns the process
// list, the command lines, the loader lists, the threads, environments,
// handles, address ranges, the loader-list comparison and the process
// cross-view into records. A field libvapour marks unreadable is left out.
func libvapourRecords(image string, keys map[string][]string) ([]project.Record, error) {
	s, err := libvapour.OpenWindowsMemory(image, libvapour.OpenConfig{OfflineOnly: true, Strict: true, CollectDiagnostics: true})
	if err != nil {
		return nil, err
	}
	defer s.Close()
	ctx := s.Context()
	procs, err := processlist.Run(ctx)
	if err != nil {
		return nil, err
	}
	var out []project.Record
	at := map[uint64]int{}
	for i, p := range procs {
		f := map[string]string{
			"pid": project.Number(p.PID), "name": p.Name,
			"object": project.Address(p.EPROCESS), "dtb": project.Address(p.DirectoryTableBase),
		}
		if !p.PPIDUnreadable {
			f["ppid"] = project.Number(p.PPID)
		}
		if !p.ThreadsUnreadable {
			f["threads"] = project.Number(uint64(p.Threads))
		}
		if !p.CreateTimeUnreadable && !p.CreateTime.IsZero() {
			f["create_time"] = project.Time(p.CreateTime)
		}
		if !p.ExitTimeUnreadable && !p.ExitTime.IsZero() {
			f["exit_time"] = project.Time(p.ExitTime)
		}
		switch p.SessionID {
		case processlist.SessionIDUnreadable:
		case processlist.SessionIDNotApplicable:
			f["session"] = project.NoSession
		default:
			f["session"] = strconv.FormatInt(p.SessionID, 10)
		}
		if !p.Wow64Unreadable {
			f["wow64"] = project.Bool(p.Wow64)
		}
		at[p.PID] = len(out)
		out = append(out, project.Record{Kind: project.Process, Key: project.MakeKey(project.Process, keys[project.Process], f), Fields: f, Line: i + 1})
	}
	args, err := processarguments.Run(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range args {
		if i, ok := at[a.PID]; ok && !a.CmdlineUnreadable && a.Cmdline != "" {
			out[i].Fields["cmdline"] = a.Cmdline
		}
	}
	dlls, err := librarylist.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, d := range dlls {
		f := map[string]string{"pid": project.Number(d.PID)}
		if !d.BaseUnreadable {
			f["base"] = project.Address(d.Base)
		}
		if !d.SizeUnreadable {
			f["size"] = project.Number(d.Size)
		}
		if !d.FullPathUnreadable {
			f["path"] = d.FullPath
		}
		out = append(out, project.Record{Kind: project.Library, Key: project.MakeKey(project.Library, keys[project.Library], f), Fields: f, Line: i + 1})
	}
	more, err := libvapourT1(ctx, keys)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

// libvapourT1 is the records of the tools that read what tier T1 adds.
func libvapourT1(ctx tools.Context, keys map[string][]string) ([]project.Record, error) {
	var out []project.Record
	add := func(kind string, f map[string]string, line int) {
		out = append(out, project.Record{Kind: kind, Key: project.MakeKey(kind, keys[kind], f), Fields: f, Line: line})
	}
	threads, err := threadlist.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, th := range threads {
		f := map[string]string{"pid": project.Number(th.PID), "tid": project.Number(th.TID), "object": project.Address(th.ETHREAD)}
		if !th.CreateTimeUnreadable && !th.CreateTime.IsZero() {
			f["create_time"] = project.Time(th.CreateTime)
		}
		if !th.StartAddressUnreadable {
			f["start_address"] = project.Address(th.StartAddress)
		}
		if !th.Win32StartAddressUnreadable && th.Win32StartAddress != 0 {
			f["win32_start_address"] = project.Address(th.Win32StartAddress)
		}
		add(project.Thread, f, i+1)
	}
	env, err := processenvironment.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, e := range env {
		add(project.Variable, map[string]string{"pid": project.Number(e.PID), "name": e.Variable, "value": e.Value}, i+1)
	}
	handles, err := handlelist.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, h := range handles {
		add(project.Handle, map[string]string{"pid": project.Number(h.PID), "value": project.Address(h.HandleValue),
			"type": h.TypeName, "access": project.Address(h.GrantedAccess)}, i+1)
	}
	mods, err := librarycompare.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, m := range mods {
		f := map[string]string{"pid": project.Number(m.PID), "base": project.Address(m.Base),
			"in_load": project.Bool(m.OnLoadOrderList), "in_memory": project.Bool(m.OnMemoryOrderList), "in_init": project.Bool(m.OnInitOrderList)}
		if !m.MappedPathUnreadable && m.MappedPath != "" {
			f["mapped_path"] = m.MappedPath
		}
		add(project.Loader, f, i+1)
	}
	ranges, err := memoryranges.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, r := range ranges {
		f := map[string]string{"pid": project.Number(r.PID), "start": project.Address(r.Start), "end": project.Address(r.End),
			"kind": r.Type, "protection": r.Protection, "tag": r.Tag, "object": project.Address(r.VadAddress)}
		if !r.NoFile && !r.PathUnreadable && r.Path != "" {
			f["path"] = r.Path
		}
		add(project.Region, f, i+1)
	}
	rows, err := processcompare.Run(ctx)
	if err != nil {
		return nil, err
	}
	for i, r := range rows {
		add(project.Compare, map[string]string{"pid": project.Number(r.PID), "active_list": project.Bool(r.ActiveList),
			"kernel_list": project.Bool(r.KernelList), "session_ring": project.Bool(r.SessionRing), "pool_scan": project.Bool(r.PoolScan),
			"thread_owner": project.Bool(r.ThreadOwner), "csrss_handle": project.Bool(r.CsrssHandle)}, i+1)
	}
	return out, nil
}

// python is the interpreter for the external readers' scripts.
func python(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("FSAGEN_PYTHON"); p != "" {
		return p
	}
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("no python")
	return ""
}

func run(t *testing.T, timeout time.Duration, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.Output(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("%s timed out after %v", filepath.Base(name), timeout)
	}
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, tail(stderr.String()))
	}
	return out
}

func tail(s string) string {
	if len(s) > 2000 {
		return "..." + s[len(s)-2000:]
	}
	return s
}

func readVol3(t *testing.T, image string, keys map[string][]string) []project.Record {
	t.Helper()
	vol := os.Getenv("FSAGEN_VOL3")
	if vol == "" {
		p, err := exec.LookPath("vol")
		if err != nil {
			t.Skip("Volatility 3 not found (vol on PATH or FSAGEN_VOL3)")
		}
		vol = p
	}
	plugin := func(name string) []byte {
		args := []string{"--offline", "-q", "-r", "json", "-f", image, name}
		if strings.EqualFold(filepath.Ext(vol), ".py") {
			return run(t, 15*time.Minute, python(t), append([]string{vol}, args...)...)
		}
		return run(t, 15*time.Minute, vol, args...)
	}
	rs, err := observe.Vol3(plugin("windows.pslist"), plugin("windows.cmdline"), plugin("windows.dlllist"), keys)
	if err != nil {
		t.Fatal(err)
	}
	t1 := map[string][]byte{}
	for kind, name := range observe.Vol3T1Plugins {
		if _, scored := keys[kind]; scored {
			t1[name] = plugin(name)
		}
	}
	more, err := observe.Vol3T1(t1, keys)
	if err != nil {
		t.Fatal(err)
	}
	return append(rs, more...)
}

func readMemProcFS(t *testing.T, image string, keys map[string][]string) []project.Record {
	t.Helper()
	py := python(t)
	dir := os.Getenv("FSAGEN_MEMPROCFS")
	if dir == "" {
		if err := exec.Command(py, "-I", "-c", "import memprocfs").Run(); err != nil {
			t.Skip("MemProcFS not found (a python that imports memprocfs, or FSAGEN_MEMPROCFS)")
		}
	}
	helper, err := filepath.Abs(filepath.Join("testdata", "memprocfs_dump.py"))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := observe.MemProcFS(run(t, 10*time.Minute, py, "-I", helper, dir, image), keys)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func readCdb(t *testing.T, image string, keys map[string][]string) []project.Record {
	t.Helper()
	cdb := os.Getenv("FSAGEN_CDB")
	if cdb == "" {
		p, err := exec.LookPath("cdb")
		if err != nil {
			t.Skip("cdb not found (on PATH or FSAGEN_CDB)")
		}
		cdb = p
	}
	// A command file: cdb splits a -c argument that holds spaces.
	script := filepath.Join(t.TempDir(), "cdb.txt")
	if err := os.WriteFile(script, []byte("!process 0 0\nq\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"-z", image, "-cf", script}
	if sym := os.Getenv("FSAGEN_CDB_SYMBOLS"); sym != "" {
		args = append(args, "-y", sym)
	}
	rs, err := observe.Cdb(run(t, 10*time.Minute, cdb, args...), keys)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rs, func(r project.Record) bool { return r.Fields["pid"] == "4" }) {
		t.Log("cdb listed no System process: are the kernel's symbols on its symbol path?")
	}
	return rs
}

// TestMemoryProductRun runs the memory example as a run does (its host and
// memory blocks compiled, the image generated with the run's key) and
// scores every reader present on what it wrote.
func TestMemoryProductRun(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "playbook-memory-image.yaml")
	prog, err := compile.Load(compile.ModePlaybook, path, compile.Options{Seed: 42})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	m := prog.Memory
	if m == nil {
		t.Fatal("the example asks for no memory image")
	}
	dir := t.TempDir()
	cfg := winmem.Config{Build: m.Build, RAM: m.RAM, Capture: m.Capture, Key: prng.Root(42).Derive("memory")}
	if err := writeImage(dir, prog.Host, cfg); err != nil {
		t.Fatal(err)
	}
	x, err := memtruth.Read(filepath.Join(dir, memtruth.FileName))
	if err != nil {
		t.Fatal(err)
	}
	l, err := listing.Read(filepath.Join(dir, listing.FileName))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.Open(filepath.Join(dir, rawFile))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, p := range memcheck.Check(raw, l, x) {
		t.Error(p)
	}
	viewer := x.Processes[processOf(t, x, "viewer")]
	if len(viewer.Threads) != 6 || len(viewer.Libraries) != 6 || !slices.Contains(viewer.Environment, "VIEWER_MODE=preview") {
		t.Errorf("viewer: %d threads, %d libraries, environment %q", len(viewer.Threads), len(viewer.Libraries), viewer.Environment)
	}
	scoreReaders(t, dir, x)
}
