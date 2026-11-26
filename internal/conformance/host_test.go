package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	lnk "github.com/parsiya/golnk"
	prefetch "www.velocidex.com/golang/go-prefetch"
	"www.velocidex.com/golang/regparser"

	"github.com/aoiflux/fsagen/compile"
	"github.com/aoiflux/fsagen/manifest"
)

// The cross-artefact check (L4 on disk). fsagen fills the values artefacts
// share (process ids, logon ids, account SIDs, the computer's name, volume
// serials, run times) from one host model, and writes that model as
// host.json with a witness for each value: the artefact, the record in it,
// the artefact's own name for the value, and the entity and attribute of
// host.json it equals. This test runs every shipped example and workshop,
// reads each witnessed artefact with a parser fsagen did not write
// (Velocidex's evtx, go-prefetch and regparser, golnk, and decoders of
// utmp and audit.log written here from the formats' documentation), and
// compares what the parser finds to host.json, never to what compile put in
// the artefact's block. The gate is every value equal.

// truth is host.json as a checker reads it: entities as plain JSON objects.
type truth struct {
	Host      map[string]any   `json:"host"`
	Users     []map[string]any `json:"users"`
	Volumes   []map[string]any `json:"volumes"`
	Logons    []map[string]any `json:"logons"`
	Processes []map[string]any `json:"processes"`
	Artefacts []struct {
		Path      string `json:"path"`
		SHA256    string `json:"sha256"`
		Op        int    `json:"op"`
		Witnesses []struct {
			Record   string   `json:"record"`
			Field    string   `json:"field"`
			Entities []string `json:"entities"`
			Attr     string   `json:"attr"`
		} `json:"witnesses"`
	} `json:"artefacts"`
}

// entity finds one entity of host.json by its witness name.
func (tr *truth) entity(name string) map[string]any {
	kind, id, _ := strings.Cut(name, ":")
	find := func(list []map[string]any, key string) map[string]any {
		for _, m := range list {
			if m[key] == id {
				return m
			}
		}
		return nil
	}
	switch kind {
	case "host":
		return tr.Host
	case "user":
		return find(tr.Users, "name")
	case "volume":
		return find(tr.Volumes, "drive")
	case "logon":
		return find(tr.Logons, "id")
	case "process":
		return find(tr.Processes, "id")
	}
	return nil
}

// expected is the value host.json gives a witness: the attribute of its one
// entity, the attribute of each of several, or, for "count", how many.
func (tr *truth) expected(entities []string, attr string) (any, error) {
	if attr == "count" {
		return float64(len(entities)), nil
	}
	var out []any
	for _, name := range entities {
		e := tr.entity(name)
		if e == nil {
			return nil, fmt.Errorf("host.json has no %s", name)
		}
		v, ok := e[attr]
		if !ok {
			return nil, fmt.Errorf("host.json's %s has no %s", name, attr)
		}
		out = append(out, v)
	}
	if len(out) == 1 {
		return out[0], nil
	}
	return out, nil
}

// observed is a value a third-party parser read, with the resolution its
// format keeps times at.
type observed struct {
	v   any
	res time.Duration
	// project is what the format keeps of host.json's string, when that is
	// less than all of it (a prefetch file keeps the program's name).
	project func(string) string
}

// reader reads the value a witness names from one parsed artefact.
type reader interface {
	value(record, field string, tr *truth) (observed, error)
}

// l4 is the outcome of checking one run.
type l4 struct {
	checked, stale int
	failures       []string
}

// checkRun reads every witnessed artefact under root and compares each
// value to host.json.
func checkRun(t *testing.T, root string, tr *truth) l4 {
	t.Helper()
	var out l4
	for _, a := range tr.Artefacts {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(a.Path)))
		if err != nil {
			out.failures = append(out.failures, fmt.Sprintf("%s: %v", a.Path, err))
			continue
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != a.SHA256 {
			// A later operation changed the file; its values are no longer
			// the ones the model gave it.
			out.stale++
			continue
		}
		r, err := open(a.Path, data)
		if err != nil {
			out.failures = append(out.failures, fmt.Sprintf("%s: %v", a.Path, err))
			continue
		}
		for _, w := range a.Witnesses {
			where := fmt.Sprintf("%s: %s%s (%s %s)", a.Path, cmp(w.Record+": ", w.Record), w.Field, strings.Join(w.Entities, ","), w.Attr)
			want, err := tr.expected(w.Entities, w.Attr)
			if err != nil {
				out.failures = append(out.failures, where+": "+err.Error())
				continue
			}
			got, err := r.value(w.Record, w.Field, tr)
			if err == nil {
				err = same(got, want)
			}
			out.checked++
			if err != nil {
				out.failures = append(out.failures, where+": "+err.Error())
			}
		}
	}
	return out
}

func cmp(s, record string) string {
	if record == "" {
		return ""
	}
	return s
}

// same compares what a parser read with host.json's value.
func same(got observed, want any) error {
	if l := reflectList(got.v); len(l) == 1 {
		if _, many := want.([]any); !many {
			got.v = l[0] // a list of one, which host.json gives as its one value
		}
	}
	switch w := want.(type) {
	case []any:
		g := reflectList(got.v)
		if len(g) != len(w) {
			return fmt.Errorf("read %d values %v, host.json has %d %v", len(g), g, len(w), w)
		}
		for i := range w {
			if err := same(observed{v: g[i], res: got.res, project: got.project}, w[i]); err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
		}
		return nil
	case float64:
		n, err := number(got.v)
		if err != nil {
			return err
		}
		if n != w {
			return fmt.Errorf("read %v, host.json has %v", got.v, uint64(w))
		}
		return nil
	case string:
		if g, ok := got.v.(time.Time); ok {
			wt, err := time.Parse(time.RFC3339Nano, w)
			if err != nil {
				return fmt.Errorf("read a time %s, host.json has %q", g, w)
			}
			if d := g.Sub(wt).Abs(); d >= max(got.res, time.Nanosecond) {
				return fmt.Errorf("read %s, host.json has %s", g.UTC().Format(time.RFC3339Nano), w)
			}
			return nil
		}
		if got.project != nil {
			w = got.project(w)
		}
		if g := fmt.Sprint(got.v); g != w {
			return fmt.Errorf("read %q, host.json has %q", g, w)
		}
		return nil
	}
	return fmt.Errorf("host.json value %v (%T) is not comparable", want, want)
}

func reflectList(v any) []any {
	switch l := v.(type) {
	case []string:
		out := make([]any, len(l))
		for i := range l {
			out[i] = l[i]
		}
		return out
	case []time.Time:
		out := make([]any, len(l))
		for i := range l {
			out[i] = l[i]
		}
		return out
	case []any:
		return l
	}
	return []any{v}
}

func number(v any) (float64, error) {
	switch n := v.(type) {
	case float64:
		return n, nil
	case int:
		return float64(n), nil
	case int32:
		return float64(n), nil
	case uint32:
		return float64(n), nil
	case uint64:
		return float64(n), nil
	case string:
		s := strings.TrimSpace(n)
		base := 10
		if rest, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
			s, base = rest, 16
		}
		u, err := strconv.ParseUint(s, base, 64)
		if err != nil {
			return 0, fmt.Errorf("read %q, not a number", n)
		}
		return float64(u), nil
	}
	return 0, fmt.Errorf("read %v (%T), not a number", v, v)
}

// open parses an artefact with the parser for its format.
func open(path string, data []byte) (reader, error) {
	switch ext := strings.ToLower(filepath.Ext(path)); {
	case ext == ".evtx":
		events, err := parseVelocidex(data)
		if err != nil {
			return nil, err
		}
		return evtxReader{events}, nil
	case ext == ".pf":
		info, err := prefetch.LoadPrefetch(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("go-prefetch: %w", err)
		}
		return prefetchReader{info}, nil
	case ext == ".lnk":
		f, err := lnk.Read(bytes.NewReader(data), uint64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("golnk: %w", err)
		}
		return lnkReader{f}, nil
	case bytes.HasPrefix(data, []byte("regf")):
		reg, err := regparser.NewRegistry(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("regparser: %w", err)
		}
		return hiveReader{reg}, nil
	case bytes.HasPrefix(data, []byte("type=")):
		return readAudit(data)
	case len(data)%utmpSize == 0:
		return utmpReader(data), nil
	}
	return nil, fmt.Errorf("no parser for this file")
}

func recordIndex(record, kind string) (int, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(record, kind+" "))
	if err != nil || !strings.HasPrefix(record, kind+" ") {
		return 0, fmt.Errorf("record %q is not a %s", record, kind)
	}
	return n, nil
}

// Event logs, read by Velocidex's evtx. Its records are the events in the
// order they were written, which is the order the block lists them.
type evtxReader struct{ events []map[string]any }

func (r evtxReader) value(record, field string, _ *truth) (observed, error) {
	exact := observed{res: time.Microsecond} // Velocidex gives times as float seconds
	if record == "" {
		if field != "Computer" {
			return exact, fmt.Errorf("no file-wide field %s", field)
		}
		// The computer is the file's: every event must name the same one.
		var names []string
		for _, e := range r.events {
			names = append(names, fmt.Sprint(at(e, "System", "Computer")))
		}
		if len(names) == 0 || len(slices.Compact(slices.Clone(names))) != 1 {
			return exact, fmt.Errorf("events name computers %v", names)
		}
		exact.v = names[0]
		return exact, nil
	}
	i, err := recordIndex(record, "event")
	if err != nil {
		return exact, err
	}
	if i >= len(r.events) {
		return exact, fmt.Errorf("the log has %d events", len(r.events))
	}
	e := r.events[i]
	switch field {
	case "Execution.ProcessID":
		exact.v = at(e, "System", "Execution", "ProcessID")
	case "TimeCreated":
		f, _ := at(e, "System", "TimeCreated", "SystemTime").(float64)
		sec, frac := math.Modf(f)
		exact.v = time.Unix(int64(sec), int64(math.Round(frac*1e6))*1000).UTC()
	default:
		if list, ok := at(e, "EventData", "Data").([]any); ok {
			for _, d := range list {
				if d, ok := d.(map[string]any); ok && d["Name"] == field {
					exact.v = d["Value"]
				}
			}
		}
		if user, ok := at(e, "UserData").(map[string]any); exact.v == nil && ok {
			for _, inner := range user {
				if m, ok := inner.(map[string]any); ok {
					exact.v = m[field]
				}
			}
		}
	}
	if exact.v == nil {
		return exact, fmt.Errorf("Velocidex finds no %s", field)
	}
	return exact, nil
}

// Prefetch files, read by Velocidex's go-prefetch. It gives the run times
// newest first, and names each volume by its creation FILETIME and serial
// in the paths of the files the program loaded, never by drive letter; the
// checker finds a volume by the serial host.json gives it.
type prefetchReader struct{ info *prefetch.PrefetchInfo }

var reVolume = regexp.MustCompile(`^\\VOLUME\{([0-9a-f]{16})-([0-9a-f]{8})\}`)

func (r prefetchReader) value(record, field string, tr *truth) (observed, error) {
	exact := observed{res: 100 * time.Nanosecond}
	switch {
	case record == "" && field == "executable":
		// The file records the program's name in capitals, at most 29
		// characters; the path of its image is one of the files it loaded,
		// on its volume and in capitals.
		exact.v = r.info.Executable
		exact.project = func(image string) string {
			name := strings.ToUpper(image[strings.LastIndex(image, `\`)+1:])
			if !slices.ContainsFunc(r.info.FilesAccessed, func(f string) bool {
				return strings.HasSuffix(f, `}`+strings.ToUpper(image[2:]))
			}) {
				return image + " (not among the files it loaded)"
			}
			return name[:min(len(name), 29)]
		}
		return exact, nil
	case record == "" && field == "run_count":
		exact.v = r.info.RunCount
		return exact, nil
	case record == "" && field == "last_run_times":
		runs := slices.Clone(r.info.LastRunTimes)
		slices.Reverse(runs)
		exact.v = runs
		return exact, nil
	case strings.HasPrefix(record, "volume "):
		drive := strings.TrimPrefix(record, "volume ")
		v := tr.entity("volume:" + drive)
		if v == nil {
			return exact, fmt.Errorf("host.json has no volume %s", drive)
		}
		serial := strings.ToLower(strings.ReplaceAll(fmt.Sprint(v["serial"]), "-", ""))
		for _, f := range r.info.FilesAccessed {
			m := reVolume.FindStringSubmatch(f)
			if m == nil || m[2] != serial {
				continue
			}
			switch field {
			case "serial":
				exact.v = strings.ToUpper(m[2][:4] + "-" + m[2][4:])
			case "created":
				ft, _ := strconv.ParseUint(m[1], 16, 64)
				exact.v = filetime(ft)
			default:
				return exact, fmt.Errorf("no volume field %s", field)
			}
			return exact, nil
		}
		return exact, fmt.Errorf("no loaded file is on a volume with the serial %s", serial)
	}
	return exact, fmt.Errorf("no field %s %s", record, field)
}

func filetime(ft uint64) time.Time {
	const epoch = 116444736000000000
	return time.Unix(0, 0).Add(time.Duration(ft-epoch) * 100).UTC()
}

// Shortcuts, read by golnk. golnk prints the volume serial as the bytes in
// file order, least significant first; the machine id is the tracker
// block's, a NUL-padded string.
type lnkReader struct{ f lnk.LnkFile }

func (r lnkReader) value(record, field string, _ *truth) (observed, error) {
	var o observed
	switch field {
	case "machine_id":
		for _, b := range r.f.DataBlocks.Blocks {
			if b.Signature == 0xA0000003 && len(b.Data) >= 24 {
				o.v = string(bytes.TrimRight(b.Data[8:24], "\x00"))
				return o, nil
			}
		}
		return o, fmt.Errorf("golnk finds no tracker block")
	case "volume_serial":
		s, err := hex.DecodeString(strings.TrimPrefix(r.f.LinkInfo.VolID.DriveSerialNumber, "0x"))
		if err != nil || len(s) != 4 {
			return o, fmt.Errorf("golnk serial %q", r.f.LinkInfo.VolID.DriveSerialNumber)
		}
		o.v = fmt.Sprintf("%02X%02X-%02X%02X", s[3], s[2], s[1], s[0])
		return o, nil
	}
	return o, fmt.Errorf("no field %s", field)
}

// Hives, read by Velocidex's regparser. A UserAssist entry is a value under
// a Count key named by the program's path in ROT13, a known folder written
// as its GUID; its data is the Windows 7 layout: the run count at 4 and the
// last run as a FILETIME at 60.
type hiveReader struct{ reg *regparser.Registry }

// knownFolders are the KNOWNFOLDERIDs Explorer puts at the start of a
// UserAssist name, from Microsoft's KNOWNFOLDERID documentation.
var knownFolders = map[string]string{
	"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": `C:\Windows\System32`,
	"{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": `C:\Windows\SysWOW64`,
	"{F38BF404-1D43-42F2-9305-67DE0B28FC23}": `C:\Windows`,
	"{6D809377-6AF0-444B-8957-A3773F02200E}": `C:\Program Files`,
	"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": `C:\Program Files (x86)`,
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func (r hiveReader) value(record, field string, _ *truth) (observed, error) {
	o := observed{res: 100 * time.Nanosecond}
	path, ok := strings.CutPrefix(record, "userassist ")
	if !ok {
		return o, fmt.Errorf("no record %q", record)
	}
	root := r.reg.OpenKey(`Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`)
	if root == nil {
		return o, fmt.Errorf("regparser finds no UserAssist key")
	}
	for _, guid := range root.Subkeys() {
		count := r.reg.OpenKey(`Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\` + guid.Name() + `\Count`)
		if count == nil {
			continue
		}
		for _, v := range count.Values() {
			name := rot13(v.ValueName())
			if folder, rest, ok := strings.Cut(name, `\`); ok && knownFolders[strings.ToUpper(folder)] != "" {
				name = knownFolders[strings.ToUpper(folder)] + `\` + rest
			}
			if !strings.EqualFold(name, path) {
				continue
			}
			d := v.ValueData().Data
			if len(d) < 68 {
				return o, fmt.Errorf("UserAssist data is %d bytes", len(d))
			}
			switch field {
			case "run_count":
				o.v = binary.LittleEndian.Uint32(d[4:])
			case "last_run":
				o.v = filetime(binary.LittleEndian.Uint64(d[60:]))
			default:
				return o, fmt.Errorf("no UserAssist field %s", field)
			}
			return o, nil
		}
	}
	return o, fmt.Errorf("regparser finds no UserAssist entry for %s", path)
}

// Login records, decoded here from glibc's struct utmp on x86-64 (utmp(5)):
// 384 bytes, the type at 0, pid at 4, line at 8, user at 44, host at 76,
// session at 336, and seconds and microseconds at 340 and 344.
const utmpSize = 384

type utmpReader []byte

func (r utmpReader) value(record, field string, _ *truth) (observed, error) {
	o := observed{res: time.Microsecond}
	i, err := recordIndex(record, "record")
	if err != nil {
		return o, err
	}
	if (i+1)*utmpSize > len(r) {
		return o, fmt.Errorf("the file has %d records", len(r)/utmpSize)
	}
	rec := r[i*utmpSize : (i+1)*utmpSize]
	str := func(off, n int) string { return string(bytes.TrimRight(rec[off:off+n], "\x00")) }
	le := binary.LittleEndian
	switch field {
	case "pid":
		o.v = int32(le.Uint32(rec[4:]))
	case "line":
		o.v = str(8, 32)
	case "user":
		o.v = str(44, 32)
	case "host":
		o.v = str(76, 256)
	case "session":
		o.v = int32(le.Uint32(rec[336:]))
	case "time":
		o.v = time.Unix(int64(int32(le.Uint32(rec[340:]))), int64(int32(le.Uint32(rec[344:])))*1000).UTC()
	default:
		return o, fmt.Errorf("no field %s", field)
	}
	return o, nil
}

// Audit logs, decoded here from the line format auditd writes: each line a
// record, type=T msg=audit(SECONDS.MILLIS:SERIAL): then name=value pairs,
// the records of one event sharing a serial. A user-space message carries
// its own pairs inside msg='...'. A value is "quoted", or hex when it holds
// characters the kernel will not print bare (EXECVE arguments, CWD).
type auditReader struct{ events []map[string]any }

var reAudit = regexp.MustCompile(`^type=(\S+) msg=audit\((\d+)\.(\d{3}):(\d+)\): ?(.*)$`)

func readAudit(data []byte) (reader, error) {
	var r auditReader
	serials := map[string]int{}
	for line := range strings.SplitSeq(strings.TrimRight(string(data), "\n"), "\n") {
		m := reAudit.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("not an audit record: %q", line)
		}
		i, ok := serials[m[4]]
		if !ok {
			i = len(r.events)
			serials[m[4]] = i
			sec, _ := strconv.ParseInt(m[2], 10, 64)
			ms, _ := strconv.ParseInt(m[3], 10, 64)
			r.events = append(r.events, map[string]any{"time": time.Unix(sec, ms*int64(time.Millisecond)).UTC()})
		}
		ev := r.events[i]
		var argv []string
		for _, kv := range auditPairs(m[5]) {
			k, v := kv[0], kv[1]
			switch {
			case m[1] == "EXECVE" && strings.HasPrefix(k, "a") && k != "argc":
				argv = append(argv, auditValue(v))
			case m[1] == "CWD" && k == "cwd":
				ev["cwd"] = auditValue(v)
			default:
				if _, set := ev[k]; !set {
					ev[k] = strings.Trim(v, `"`)
				}
			}
		}
		if argv != nil {
			ev["argv"] = argv
		}
	}
	return r, nil
}

// auditPairs splits name=value pairs, opening a user-space message's
// msg='...' into its own pairs.
func auditPairs(s string) [][2]string {
	var out [][2]string
	for s != "" {
		s = strings.TrimLeft(s, " '")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		if k == "msg" {
			s = strings.TrimPrefix(rest, "'")
			continue
		}
		var v string
		if strings.HasPrefix(rest, `"`) {
			end := strings.Index(rest[1:], `"`) + 2
			v, s = rest[:end], rest[end:]
		} else {
			end := strings.IndexAny(rest, " '")
			if end < 0 {
				end = len(rest)
			}
			v, s = rest[:end], rest[end:]
		}
		out = append(out, [2]string{k, v})
	}
	return out
}

func auditValue(v string) string {
	if strings.HasPrefix(v, `"`) {
		return strings.Trim(v, `"`)
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return v
	}
	return string(b)
}

func (r auditReader) value(record, field string, _ *truth) (observed, error) {
	o := observed{res: time.Millisecond}
	i, err := recordIndex(record, "event")
	if err != nil {
		return o, err
	}
	if i >= len(r.events) {
		return o, fmt.Errorf("the log has %d events", len(r.events))
	}
	v, ok := r.events[i][field]
	if !ok {
		return o, fmt.Errorf("event has no %s", field)
	}
	o.v = v
	return o, nil
}

// exampleInputs are the shipped examples and workshops.
func exampleInputs(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, glob := range []string{"examples/*.yaml", "workshops/*.yaml"} {
		files, err := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(glob)))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, files...)
	}
	if len(out) == 0 {
		t.Fatal("no examples")
	}
	return out
}

// inputMode is how fsagen's own tests read an example: a manifest has a
// top-level operations key.
func inputMode(path string) compile.Mode {
	b, _ := os.ReadFile(path)
	if strings.HasPrefix(filepath.Base(path), "manifest") || bytes.HasPrefix(b, []byte("operations:")) || bytes.Contains(b, []byte("\noperations:")) {
		return compile.ModeManifest
	}
	return compile.ModePlaybook
}

func runInput(t *testing.T, path, root string) *truth {
	t.Helper()
	res, err := manifest.ExecuteFile(inputMode(path), root, path, compile.Options{Seed: 42, SkipUnsupported: runtime.GOOS != "windows"})
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var tr truth
	if err := json.Unmarshal(res.Host.Bytes(), &tr); err != nil {
		t.Fatalf("host.json: %v", err)
	}
	return &tr
}

// TestHostCrossArtefact is the L4 gate: in every example and workshop,
// every value an artefact took from the host model reads back, through a
// third-party parser, as host.json's value.
func TestHostCrossArtefact(t *testing.T) {
	total := 0
	for _, path := range exampleInputs(t) {
		name := strings.TrimSuffix(filepath.Base(path), ".yaml")
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			tr := runInput(t, path, root)
			res := checkRun(t, root, tr)
			total += res.checked
			for _, f := range res.failures {
				t.Error(f)
			}
			t.Logf("%d values in %d artefacts agree with host.json (%d changed later, not checked)", res.checked-len(res.failures), len(tr.Artefacts), res.stale)
		})
	}
	// The scenarios built around a host must check what they declare.
	for name, least := range map[string]int{"playbook-host-session": 60, "playbook-linux-ssh-session": 50} {
		t.Run(name+"/coverage", func(t *testing.T) {
			path := filepath.Join("..", "..", "examples", name+".yaml")
			root := t.TempDir()
			if res := checkRun(t, root, runInput(t, path, root)); res.checked < least {
				t.Errorf("%d values checked, want at least %d", res.checked, least)
			}
		})
	}
	if total == 0 {
		t.Error("no value checked in any example")
	}
}

// TestHostCrossArtefactNoticesDisagreement: the check is not vacuous. With
// host.json changed one value at a time, the artefacts no longer agree with
// it and the check says where.
func TestHostCrossArtefactNoticesDisagreement(t *testing.T) {
	for _, c := range []struct {
		example, entity, attr string
		change                func(any) any
		want                  string
	}{
		{"playbook-host-session", "process:viewer", "pid", func(v any) any { return v.(float64) + 4 }, "NewProcessId (process:viewer pid)"},
		{"playbook-host-session", "logon:console", "luid", func(v any) any { return v.(float64) + 1 }, "TargetLogonId (logon:console luid)"},
		{"playbook-host-session", "host", "netbios", func(any) any { return "OTHER" }, "machine_id (host netbios)"},
		{"playbook-host-session", "process:viewer-again", "start", func(any) any { return "2026-03-11T09:31:00Z" }, "last_run (process:viewer-again start)"},
		{"playbook-linux-ssh-session", "process:fetch", "argv", func(any) any { return []any{"curl"} }, "argv (process:fetch argv)"},
		{"playbook-linux-ssh-session", "logon:ssh-in", "line", func(any) any { return "pts/9" }, "line (logon:ssh-in line)"},
		{"playbook-linux-ssh-session", "host", "kernel", func(any) any { return "5.15.0" }, "host (host kernel)"},
	} {
		t.Run(c.example+"/"+c.entity+"."+c.attr, func(t *testing.T) {
			root := t.TempDir()
			tr := runInput(t, filepath.Join("..", "..", "examples", c.example+".yaml"), root)
			if res := checkRun(t, root, tr); len(res.failures) > 0 {
				t.Fatalf("unchanged host.json disagrees: %v", res.failures)
			}
			e := tr.entity(c.entity)
			if e == nil {
				t.Fatalf("no %s", c.entity)
			}
			e[c.attr] = c.change(e[c.attr])
			res := checkRun(t, root, tr)
			if !slices.ContainsFunc(res.failures, func(f string) bool { return strings.Contains(f, c.want) }) {
				t.Errorf("no failure at %q; got %v", c.want, res.failures)
			}
		})
	}
}
