// Package project turns a memory image's truth into what one reader should
// show of it: the reader's projection. Readers differ in what they can see
// and how they show it (a kernel's 14-character copy of a name, a session
// read from the token rather than the session space, a field a build's
// public symbols do not reach), so each reader has a rule file saying, for
// every field it is scored on, how the truth's value appears in its output,
// with the evidence for any rule that is not "as the truth has it". A
// field a reader cannot show is never expected of it.
//
// The rules are data, embedded from rules/<reader>.yaml. Records are the
// common form of expected and observed entities: the scorer compares them
// key by key and field by field.
package project

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/aoiflux/fsagen/memory/truth"
)

// Kinds of entity.
const (
	Process = "process"
	Library = "library"
	// Thread is a thread, as a reader that walks each process's threads
	// shows it.
	Thread = "thread"
	// Region is a reserved range of a process's address space (a VAD).
	Region = "region"
	// Variable is one variable of a process's environment.
	Variable = "variable"
	// Handle is a handle a process holds.
	Handle = "handle"
	// Loader is an image in a process as a comparison of its VADs with its
	// loader's lists shows it.
	Loader = "loader"
	// Compare is a process as a cross-view of the kernel's process lists,
	// pool, threads and csrss.exe's handles shows it.
	Compare = "compare"
	// Scanned is a process found by scanning physical memory for its pool
	// block.
	Scanned = "scanned"
)

// Fields each kind is scored on. The key fields are part of the record's
// key; the rest are compared once the key matches.
var kindFields = map[string][]string{
	Process:  {"pid", "ppid", "name", "create_time", "exit_time", "session", "threads", "cmdline", "image_path", "kernel_path", "cwd", "object", "dtb", "wow64"},
	Library:  {"pid", "base", "size", "path"},
	Thread:   {"pid", "tid", "create_time", "object", "start_address", "win32_start_address"},
	Region:   {"pid", "start", "end", "kind", "protection", "tag", "path", "object"},
	Variable: {"pid", "name", "value"},
	Handle:   {"pid", "value", "type", "access", "object", "target_pid"},
	Loader:   {"pid", "base", "in_load", "in_memory", "in_init", "mapped_path"},
	Compare:  {"pid", "active_list", "kernel_list", "session_ring", "pool_scan", "thread_owner", "csrss_handle"},
	Scanned:  {"pid", "ppid", "name", "create_time", "exit_time", "object", "object_pa"},
}

// Record is one entity as a reader should show it, or as it did.
type Record struct {
	Kind string
	// Key identifies the entity among its kind: its key fields' values.
	Key    string
	Fields map[string]string
	// Line is where in the reader's output the record came from; zero for
	// an expected record.
	Line int
}

// MakeKey builds a record's key from its key fields, in order.
func MakeKey(kind string, keys []string, fields map[string]string) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " " + fields[k]
	}
	return kind + " " + strings.Join(parts, " ")
}

// Rules is one reader's projection.
type Rules struct {
	Reader string `yaml:"reader"`
	// Containers the reader opens.
	Containers []string `yaml:"containers"`
	// Kinds the reader is scored on.
	Kinds map[string]*KindRules `yaml:"kinds"`
}

// KindRules is how a reader shows one kind of entity.
type KindRules struct {
	Key    []string         `yaml:"key"`
	Fields map[string]*Rule `yaml:"fields"`
}

// Rule is how a reader shows one field.
type Rule struct {
	// Shows is the transform: as-is, stored-name, audit-name,
	// token-session, address-48 or never.
	Shows string `yaml:"shows"`
	// When limits the rule to some entities: user-space.
	When string `yaml:"when,omitempty"`
	// Resolution cuts a time to the reader's precision, as a Go duration.
	Resolution string `yaml:"resolution,omitempty"`
	// Evidence says why the rule holds; every rule other than a plain
	// as-is needs one.
	Evidence string `yaml:"evidence,omitempty"`

	cut time.Duration
}

const (
	asIs         = "as-is"
	storedName   = "stored-name"
	auditName    = "audit-name"
	tokenSession = "token-session"
	address48    = "address-48"
	never        = "never"

	userSpace = "user-space"

	// storedNameLength is the kernel's copy of an image name:
	// _EPROCESS.ImageFileName holds 15 bytes, the last a NUL.
	storedNameLength = 14
)

//go:embed rules/*.yaml
var ruleFiles embed.FS

// Readers lists the readers that have rules, in order.
func Readers() []string {
	entries, _ := fs.ReadDir(ruleFiles, "rules")
	var out []string
	for _, e := range entries {
		out = append(out, strings.TrimSuffix(e.Name(), ".yaml"))
	}
	return out
}

// Load reads a reader's rules and checks them.
func Load(reader string) (*Rules, error) {
	data, err := ruleFiles.ReadFile(path.Join("rules", reader+".yaml"))
	if err != nil {
		return nil, fmt.Errorf("projection: no rules for reader %q", reader)
	}
	return parse(reader, data)
}

func parse(reader string, data []byte) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("projection %s: %w", reader, err)
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("projection %s: %s", reader, fmt.Sprintf(format, args...))
	}
	if r.Reader != reader {
		return nil, bad("the file names the reader %q", r.Reader)
	}
	if len(r.Containers) == 0 {
		return nil, bad("no container")
	}
	for _, c := range r.Containers {
		if c != truth.Raw && c != truth.CrashDump {
			return nil, bad("unknown container %q", c)
		}
	}
	for kind, k := range r.Kinds {
		known, ok := kindFields[kind]
		if !ok {
			return nil, bad("unknown kind %q", kind)
		}
		if len(k.Key) == 0 {
			return nil, bad("%s has no key", kind)
		}
		for _, f := range k.Key {
			if !slices.Contains(known, f) {
				return nil, bad("%s key field %q is not a %s field", kind, f, kind)
			}
			if _, dup := k.Fields[f]; dup {
				return nil, bad("%s field %q is both key and scored field", kind, f)
			}
		}
		for name, rule := range k.Fields {
			if !slices.Contains(known, name) {
				return nil, bad("%s field %q is not a %s field", kind, name, kind)
			}
			if rule == nil {
				return nil, bad("%s.%s has no rule", kind, name)
			}
			switch rule.Shows {
			case asIs, storedName, auditName, tokenSession, address48, never:
			default:
				return nil, bad("%s.%s shows %q", kind, name, rule.Shows)
			}
			if rule.When != "" && rule.When != userSpace {
				return nil, bad("%s.%s applies when %q", kind, name, rule.When)
			}
			if (rule.Shows != asIs || rule.When != "" || rule.Resolution != "") && strings.TrimSpace(rule.Evidence) == "" {
				return nil, bad("%s.%s needs evidence", kind, name)
			}
			if rule.Resolution != "" {
				d, err := time.ParseDuration(rule.Resolution)
				if err != nil || d <= 0 {
					return nil, bad("%s.%s resolution %q", kind, name, rule.Resolution)
				}
				rule.cut = d
			}
		}
	}
	return &r, nil
}

// Opens says whether the reader opens a container kind.
func (r *Rules) Opens(container string) bool { return slices.Contains(r.Containers, container) }

// Expected is what the reader should show of the truth, in a fixed order:
// kind by kind, process by process.
func (r *Rules) Expected(t *truth.Truth) []Record {
	var out []Record
	for _, kind := range kindOrder {
		k := r.Kinds[kind]
		if k == nil {
			continue
		}
		for i := range t.Processes {
			p := &t.Processes[i]
			if !p.Running(t.Capture) {
				continue
			}
			for _, all := range entities(kind, t, p) {
				out = append(out, r.record(kind, k, all, p.UserSpace))
			}
		}
	}
	return out
}

var kindOrder = []string{Process, Library, Thread, Region, Variable, Handle, Loader, Compare, Scanned}

// Kinds lists every kind of entity, in the order records of them come.
func Kinds() []string { return slices.Clone(kindOrder) }

// entities is every entity of a kind a process holds, each as all its
// fields in canonical form.
func entities(kind string, t *truth.Truth, p *truth.Process) []map[string]string {
	var out []map[string]string
	switch kind {
	case Process:
		out = append(out, ProcessFields(p))
	case Scanned:
		out = append(out, ScannedFields(p))
	case Compare:
		out = append(out, CompareFields(t, p))
	case Library:
		for _, l := range p.Libraries {
			out = append(out, LibraryFields(p, l))
		}
	case Loader:
		for _, l := range p.Libraries {
			out = append(out, LoaderFields(p, l))
		}
	case Thread:
		for _, th := range p.Threads {
			out = append(out, ThreadFields(p, th))
		}
	case Region:
		for _, reg := range p.Regions {
			out = append(out, RegionFields(p, reg))
		}
	case Variable:
		for _, e := range p.Environment {
			name, value, _ := strings.Cut(e, "=")
			out = append(out, map[string]string{"pid": Number(p.PID), "name": name, "value": value})
		}
	case Handle:
		for _, h := range p.Handles {
			out = append(out, HandleFields(p, h))
		}
	}
	return out
}

func (r *Rules) record(kind string, k *KindRules, all map[string]string, user bool) Record {
	rec := Record{Kind: kind, Fields: map[string]string{}}
	for _, f := range k.Key {
		rec.Fields[f] = all[f]
	}
	rec.Key = MakeKey(kind, k.Key, rec.Fields)
	for name, rule := range k.Fields {
		if rule.Shows == never || rule.When == userSpace && !user {
			continue
		}
		v, ok := all[name]
		if !ok {
			continue
		}
		rec.Fields[name] = rule.apply(name, v, all)
	}
	return rec
}

func (rule *Rule) apply(name, v string, all map[string]string) string {
	switch rule.Shows {
	case storedName:
		v = Stored(v)
	case auditName:
		if all["kernel_path"] == "" {
			v = Stored(v)
		}
	case tokenSession:
		if v == NoSession {
			v = "0"
		}
	case address48:
		if a, err := truth.ParseAddr(v); err == nil {
			v = Address(uint64(a) & (1<<48 - 1))
		}
	}
	if rule.cut > 0 {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			v = Time(t.Truncate(rule.cut))
		}
	}
	return v
}

// Stored is the kernel's short copy of an image name.
func Stored(name string) string {
	if len(name) > storedNameLength {
		return name[:storedNameLength]
	}
	return name
}

// NoSession is how a record shows a process in no session.
const NoSession = "none"

// The canonical forms every record uses, so expected and observed values
// compare as strings.

// Number is an integer field.
func Number(v uint64) string { return strconv.FormatUint(v, 10) }

// Address is an address field.
func Address(v uint64) string { return truth.Addr(v).String() }

// Time is a time field.
func Time(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Session is a session field.
func Session(v int64) string {
	if v < 0 {
		return NoSession
	}
	return strconv.FormatInt(v, 10)
}

// Bool is a flag field.
func Bool(v bool) string { return strconv.FormatBool(v) }

// ProcessFields is every field of a process, in canonical form; a field the
// truth leaves empty is absent.
func ProcessFields(p *truth.Process) map[string]string {
	f := map[string]string{
		"pid": Number(p.PID), "ppid": Number(p.PPID), "name": p.Name,
		"create_time": Time(p.Create), "session": Session(p.Session),
		"threads": Number(uint64(len(p.Threads))), "object": Address(uint64(p.Object)),
		"dtb": Address(uint64(p.DTB)), "wow64": Bool(p.Wow64),
	}
	if !p.Exit.IsZero() {
		f["exit_time"] = Time(p.Exit)
	}
	for k, v := range map[string]string{"cmdline": p.Cmdline, "image_path": p.ImagePath, "kernel_path": p.KernelPath, "cwd": p.Cwd} {
		if v != "" {
			f[k] = v
		}
	}
	return f
}

// ScannedFields is a process as a pool scan finds it.
func ScannedFields(p *truth.Process) map[string]string {
	f := map[string]string{"pid": Number(p.PID), "ppid": Number(p.PPID), "name": p.Name,
		"create_time": Time(p.Create), "object": Address(uint64(p.Object)), "object_pa": Address(uint64(p.ObjectPA))}
	if !p.Exit.IsZero() {
		f["exit_time"] = Time(p.Exit)
	}
	return f
}

// CompareFields is which views of the machine hold a process: every
// running process is on both the active list and the kernel's own process
// list, in its pool and the owner of its threads; one in a session is on
// its session's ring; and one whose session's csrss.exe holds a handle to
// it is held.
func CompareFields(t *truth.Truth, p *truth.Process) map[string]string {
	held := false
	for _, q := range t.Processes {
		if q.Name != "csrss.exe" || !q.Running(t.Capture) {
			continue
		}
		for _, h := range q.Handles {
			if h.Type == "Process" && h.Object == p.Object {
				held = true
			}
		}
	}
	return map[string]string{
		"pid": Number(p.PID), "active_list": Bool(true), "kernel_list": Bool(true),
		"session_ring": Bool(p.Session >= 0), "pool_scan": Bool(true), "thread_owner": Bool(len(p.Threads) > 0),
		"csrss_handle": Bool(held),
	}
}

// LoaderFields is an image as a comparison of the process's VADs with its
// loader lists shows it: which lists hold it, and the file its VAD maps.
func LoaderFields(p *truth.Process, l truth.Library) map[string]string {
	f := map[string]string{"pid": Number(p.PID), "base": Address(uint64(l.Base)),
		"in_load": Bool(slices.Contains(l.Lists, "load")), "in_memory": Bool(slices.Contains(l.Lists, "memory")),
		"in_init": Bool(slices.Contains(l.Lists, "init"))}
	for _, r := range p.Regions {
		if r.Start == l.Base && r.Kind == truth.Image {
			f["mapped_path"] = r.Path
		}
	}
	return f
}

// ThreadFields is every field of a thread of a process.
func ThreadFields(p *truth.Process, th truth.Thread) map[string]string {
	f := map[string]string{"pid": Number(p.PID), "tid": Number(th.TID), "create_time": Time(th.Create),
		"object": Address(uint64(th.Object)), "start_address": Address(uint64(th.Start))}
	if th.Win32Start != 0 {
		f["win32_start_address"] = Address(uint64(th.Win32Start))
	}
	return f
}

// RegionFields is every field of a region of a process.
func RegionFields(p *truth.Process, r truth.Region) map[string]string {
	f := map[string]string{"pid": Number(p.PID), "start": Address(uint64(r.Start)), "end": Address(uint64(r.End)),
		"kind": r.Kind, "protection": r.Protection, "tag": r.Tag, "object": Address(uint64(r.Object))}
	if r.Path != "" {
		f["path"] = r.Path
	}
	return f
}

// HandleFields is every field of a handle a process holds.
func HandleFields(p *truth.Process, h truth.Handle) map[string]string {
	f := map[string]string{"pid": Number(p.PID), "value": Address(h.Value), "type": h.Type,
		"access": Address(h.Access), "object": Address(uint64(h.Object))}
	if h.PID != 0 {
		f["target_pid"] = Number(h.PID)
	}
	return f
}

// LibraryFields is every field of a library in a process.
func LibraryFields(p *truth.Process, l truth.Library) map[string]string {
	return map[string]string{"pid": Number(p.PID), "base": Address(uint64(l.Base)), "size": Number(l.Size), "path": l.Path}
}

// Keys names each kind's key fields.
func (r *Rules) Keys() map[string][]string {
	out := map[string][]string{}
	for kind, k := range r.Kinds {
		out[kind] = k.Key
	}
	return out
}
