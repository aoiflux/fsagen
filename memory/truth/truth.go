// Package truth is the ground truth of a generated memory image: what the
// generator put in it, written beside it as memory.json. Readers' output is
// scored against it (through each reader's projection), and the process
// invariants below run on it and on what each reader observed, so a model
// that no machine could hold and a reader that reports one are both caught.
package truth

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// FileName is the truth's name in a run's metadata directory.
	FileName = "memory.json"
	// Version is the format's version; it changes whenever a field changes
	// meaning or is removed.
	Version = 1
)

// Container kinds.
const (
	Raw       = "raw"
	CrashDump = "crashdump"
)

// Truth is everything a memory image holds that a reader is scored on.
type Truth struct {
	Version int    `json:"version"`
	OS      string `json:"os"`
	Build   uint32 `json:"build"`
	PDB     PDB    `json:"pdb"`
	// KernelBase is the kernel image's virtual base; DTB the physical
	// address of the kernel's top page table.
	KernelBase Addr        `json:"kernel_base"`
	DTB        Addr        `json:"dtb"`
	Boot       time.Time   `json:"boot"`
	Capture    time.Time   `json:"capture"`
	Containers []Container `json:"containers"`
	Processes  []Process   `json:"processes"`
}

// PDB names the kernel's symbol file: the identity a reader fetches
// symbols by.
type PDB struct {
	Name string `json:"name"`
	GUID string `json:"guid"`
	Age  uint32 `json:"age"`
}

// Container is one file holding the image.
type Container struct {
	Kind   string `json:"kind"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Process is one process the image holds.
type Process struct {
	PID  uint64 `json:"pid"`
	PPID uint64 `json:"ppid"`
	// Name is the image's file name in full; readers that show the kernel's
	// short copy see it cut (see the projections).
	Name   string    `json:"name"`
	Create time.Time `json:"create_time"`
	// Exit is zero for a running process.
	Exit time.Time `json:"exit_time,omitzero"`
	// Session is -1 for a process in no session.
	Session int64 `json:"session"`
	Object  Addr  `json:"object"`
	// ObjectPA is the physical address of the process object, where a
	// scanner of physical memory finds it.
	ObjectPA Addr `json:"object_pa"`
	DTB      Addr `json:"dtb"`
	Wow64    bool `json:"wow64,omitempty"`
	// UserSpace says the process has a user half: a PEB, parameters and
	// loaded images. The kernel's own processes have none.
	UserSpace bool   `json:"user_space,omitempty"`
	Cmdline   string `json:"cmdline,omitempty"`
	ImagePath string `json:"image_path,omitempty"`
	// KernelPath is the image's name as the kernel records it for auditing,
	// a device path.
	KernelPath string `json:"kernel_path,omitempty"`
	// Cwd and Environment are a user-space process's current directory
	// and environment block (NAME=value strings in the block's order).
	Cwd         string    `json:"cwd,omitempty"`
	Environment []string  `json:"environment,omitempty"`
	Threads     []Thread  `json:"threads"`
	Libraries   []Library `json:"libraries,omitempty"`
	// Regions are the process's reserved address ranges (its VADs), in
	// address order.
	Regions []Region `json:"regions,omitempty"`
	// Handles are the handles the process holds, by value.
	Handles []Handle `json:"handles,omitempty"`
	// Host is the id of the host model's process this one renders, when the
	// run has a host model.
	Host string `json:"host,omitempty"`
}

// Thread is one thread of a process.
type Thread struct {
	TID    uint64    `json:"tid"`
	Create time.Time `json:"create_time"`
	Object Addr      `json:"object"`
	// ObjectPA is the thread object's physical address.
	ObjectPA Addr `json:"object_pa"`
	// Start is where the kernel started the thread; Win32Start where its
	// own code begins (zero for a kernel thread).
	Start      Addr `json:"start_address"`
	Win32Start Addr `json:"win32_start_address,omitempty"`
}

// Region kinds.
const (
	Private = "private"
	Image   = "image"
)

// Region is one reserved range of a process's address space.
type Region struct {
	Start Addr `json:"start"`
	// End is the range's last byte.
	End  Addr   `json:"end"`
	Kind string `json:"kind"`
	// Protection is the range's protection as a PAGE_ constant's name.
	Protection string `json:"protection"`
	// Tag is the pool tag of the VAD describing it.
	Tag string `json:"tag"`
	// Path is a mapped image's file, as its file object names it (the path
	// on its volume).
	Path   string `json:"path,omitempty"`
	Object Addr   `json:"object"`
}

// Handle is one handle a process holds.
type Handle struct {
	Value uint64 `json:"value"`
	// Type is the object's type name.
	Type   string `json:"type"`
	Access uint64 `json:"access"`
	// Object is the object's body.
	Object Addr `json:"object"`
	// PID is, for a process handle, the process's id.
	PID uint64 `json:"pid,omitempty"`
}

// Library is one image the loader lists in a process.
type Library struct {
	Base Addr   `json:"base"`
	Size uint64 `json:"size"`
	Path string `json:"path"`
	// Lists are the loader lists holding it: "load", "memory", "init".
	Lists []string `json:"lists"`
}

// Running says whether the process had not exited at capture time.
func (p *Process) Running(capture time.Time) bool {
	return p.Exit.IsZero() || p.Exit.After(capture)
}

// Addr is a virtual or physical address. It is written as a hexadecimal
// string: a JSON number cannot hold a kernel address exactly in every
// reader.
type Addr uint64

func (a Addr) String() string { return "0x" + strconv.FormatUint(uint64(a), 16) }

func (a Addr) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

func (a *Addr) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("address: %w", err)
	}
	v, err := ParseAddr(s)
	if err != nil {
		return err
	}
	*a = v
	return nil
}

// ParseAddr reads an address written as 0x and hexadecimal digits.
func ParseAddr(s string) (Addr, error) {
	digits, ok := strings.CutPrefix(s, "0x")
	if !ok || digits == "" {
		return 0, fmt.Errorf("address %q is not 0x and hexadecimal digits", s)
	}
	v, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return 0, fmt.Errorf("address %q: %w", s, err)
	}
	return Addr(v), nil
}

// Read loads a truth file and checks it.
func Read(path string) (*Truth, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes a truth and checks it: an unknown field, another version or
// a broken invariant is an error, since scoring against such a truth would
// mean nothing.
func Parse(data []byte) (*Truth, error) {
	var t Truth
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("memory truth: %w", err)
	}
	if t.Version != Version {
		return nil, fmt.Errorf("memory truth: version %d, this build reads %d", t.Version, Version)
	}
	if problems := t.Check(); len(problems) > 0 {
		return nil, fmt.Errorf("memory truth: %s", strings.Join(problems, "; "))
	}
	return &t, nil
}

// Write stores the truth, indented, with a final newline.
func (t *Truth) Write(path string) error {
	data, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Check lists what is wrong with the truth: its own form, then the process
// invariants.
func (t *Truth) Check() []string {
	var out []string
	if t.OS != "windows" {
		out = append(out, fmt.Sprintf("os %q is not windows", t.OS))
	}
	if t.Capture.Before(t.Boot) {
		out = append(out, "capture is before boot")
	}
	kinds := map[string]bool{}
	for _, c := range t.Containers {
		switch {
		case c.Kind != Raw && c.Kind != CrashDump:
			out = append(out, fmt.Sprintf("container %s has the kind %q", c.File, c.Kind))
		case kinds[c.Kind]:
			out = append(out, fmt.Sprintf("two %s containers", c.Kind))
		}
		kinds[c.Kind] = true
	}
	if len(t.Containers) == 0 {
		out = append(out, "no container")
	}
	for _, p := range t.Processes {
		if !p.UserSpace && (p.Cmdline != "" || p.ImagePath != "" || len(p.Libraries) > 0 || len(p.Regions) > 0 || len(p.Environment) > 0) {
			out = append(out, fmt.Sprintf("process %d has no user space but a command line, path, library, region or environment", p.PID))
		}
		out = append(out, p.checkSpace()...)
	}
	return append(out, CheckProcesses(t.Procs(), t.Boot, t.Capture)...)
}

// checkSpace is what a process's own parts must satisfy: regions in order
// and apart, each library inside an image region that starts at its base,
// thread ids distinct, handle values distinct nonzero multiples of four,
// and environment strings of the form NAME=value.
func (p *Process) checkSpace() []string {
	var out []string
	bad := func(format string, args ...any) {
		out = append(out, fmt.Sprintf("process %d: ", p.PID)+fmt.Sprintf(format, args...))
	}
	for i, r := range p.Regions {
		switch {
		case r.End < r.Start:
			bad("region %s ends before it starts", r.Start)
		case i > 0 && r.Start <= p.Regions[i-1].End:
			bad("region %s overlaps or precedes the one before it", r.Start)
		case r.Kind != Private && r.Kind != Image:
			bad("region %s has the kind %q", r.Start, r.Kind)
		case r.Kind == Image && r.Path == "":
			bad("image region %s names no file", r.Start)
		}
	}
	if p.UserSpace {
		for _, l := range p.Libraries {
			i := slices.IndexFunc(p.Regions, func(r Region) bool { return r.Start == l.Base })
			if i < 0 || p.Regions[i].Kind != Image || uint64(p.Regions[i].End-p.Regions[i].Start)+1 < l.Size {
				bad("library %s at %s has no image region covering it", l.Path, l.Base)
			}
		}
	}
	tids := map[uint64]bool{}
	for _, t := range p.Threads {
		if tids[t.TID] {
			bad("two threads have the id %d", t.TID)
		}
		tids[t.TID] = true
	}
	values := map[uint64]bool{}
	for _, h := range p.Handles {
		if h.Value == 0 || h.Value%4 != 0 || values[h.Value] {
			bad("handle value %#x is zero, not a multiple of four or held twice", h.Value)
		}
		values[h.Value] = true
	}
	for _, e := range p.Environment {
		if i := strings.IndexByte(e, '='); i <= 0 {
			bad("environment string %q is not NAME=value", e)
		}
	}
	return out
}

// Procs is the truth's processes in the form the invariants take.
func (t *Truth) Procs() []Proc {
	out := make([]Proc, len(t.Processes))
	for i, p := range t.Processes {
		out[i] = Proc{PID: p.PID, PPID: p.PPID, Create: p.Create, Exit: p.Exit, Threads: len(p.Threads), Label: fmt.Sprintf("%s (%d)", p.Name, p.PID)}
	}
	return out
}

// Proc is what the invariants need of a process, so that they run alike on
// the truth and on a reader's observations.
type Proc struct {
	PID, PPID uint64
	// Create and Exit are zero when unknown (Exit also when running).
	Create, Exit time.Time
	// Threads is -1 when unknown.
	Threads int
	Label   string
}

func (p Proc) name() string {
	if p.Label != "" {
		return p.Label
	}
	return strconv.FormatUint(p.PID, 10)
}

// CheckProcesses lists the invariants a set of processes breaks: what no
// running Windows machine holds at capture time. An id is a nonzero
// multiple of four and no two running processes share one; every time lies
// between boot and capture, an exit after its creation; a running process
// has a thread; a parent id that names a running process names one created
// no later than the child (a later one would be another process reusing an
// exited parent's id, which the model must not leave ambiguous); and no
// process is its own ancestor.
func CheckProcesses(procs []Proc, boot, capture time.Time) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	running := func(p Proc) bool { return p.Exit.IsZero() || p.Exit.After(capture) }
	live := map[uint64][]int{}
	for i, p := range procs {
		if p.PID == 0 || p.PID%4 != 0 {
			bad("process %s has the id %d, not a nonzero multiple of four", p.name(), p.PID)
		}
		if !p.Create.IsZero() && (p.Create.Before(boot) || p.Create.After(capture)) {
			bad("process %s was created at %s, outside boot to capture", p.name(), p.Create.UTC().Format(time.RFC3339Nano))
		}
		if !p.Exit.IsZero() && (p.Exit.Before(p.Create) || p.Exit.After(capture)) {
			bad("process %s exited at %s, before its creation or after capture", p.name(), p.Exit.UTC().Format(time.RFC3339Nano))
		}
		if running(p) {
			live[p.PID] = append(live[p.PID], i)
			if p.Threads == 0 {
				bad("process %s is running with no thread", p.name())
			}
		}
	}
	for _, pid := range slices.Sorted(maps.Keys(live)) {
		if ids := live[pid]; len(ids) > 1 {
			bad("%d running processes hold the id %d", len(ids), pid)
		}
	}
	parent := func(p Proc) (Proc, bool) {
		ids := live[p.PPID]
		if len(ids) != 1 || p.PPID == 0 {
			return Proc{}, false
		}
		return procs[ids[0]], true
	}
	for _, p := range procs {
		if !running(p) {
			continue
		}
		if p.PPID == p.PID {
			bad("process %s is its own parent", p.name())
			continue
		}
		q, ok := parent(p)
		if !ok {
			continue
		}
		if !q.Create.IsZero() && !p.Create.IsZero() && q.Create.After(p.Create) {
			bad("process %s names the parent id %d, held by %s, created after it", p.name(), p.PPID, q.name())
		}
		seen := map[uint64]bool{p.PID: true}
		for r, ok := parent(p); ok; r, ok = parent(r) {
			if seen[r.PID] {
				bad("process %s has an ancestry that loops", p.name())
				break
			}
			seen[r.PID] = true
		}
	}
	return out
}
