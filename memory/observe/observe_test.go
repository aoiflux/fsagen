package observe

import (
	"strings"
	"testing"

	"github.com/aoiflux/fsagen/memory/project"
)

var keys = map[string][]string{project.Process: {"pid"}, project.Library: {"pid", "base"}}

// The samples below are written by hand in each reader's output format;
// none is a recorded reader output.

const volPslist = `[
 {"CreateTime": "2026-03-12T05:00:00+00:00", "ExitTime": null, "File output": "Disabled", "Handles": null,
  "ImageFileName": "System", "Offset(V)": 281474976710655, "PID": 4, "PPID": 0, "SessionId": null,
  "Threads": 1, "Wow64": false, "__children": []},
 {"CreateTime": "2026-03-12T05:00:16.000123+00:00", "ExitTime": "2026-03-12T05:10:00+00:00", "File output": "Disabled",
  "Handles": null, "ImageFileName": "fontdrvhost.ex", "Offset(V)": 231490452787264, "PID": 1012, "PPID": 704,
  "SessionId": 1, "Threads": 2, "Wow64": true, "__children": []}
]`

const volCmdline = `[
 {"Args": null, "PID": 4, "Process": "System", "__children": []},
 {"Args": "\"fontdrvhost.exe\"", "PID": 1012, "Process": "fontdrvhost.ex", "__children": []},
 {"Args": "ghost", "PID": 9999, "Process": "ghost", "__children": []}
]`

const volDlllist = `[
 {"Base": 140694790209536, "File output": "Disabled", "LoadCount": -1, "LoadTime": null, "Name": "fontdrvhost.exe",
  "PID": 1012, "Path": "C:\\Windows\\System32\\fontdrvhost.exe", "Process": "fontdrvhost.ex", "Size": 290816, "__children": []}
]`

func byKey(rs []project.Record) map[string]project.Record {
	out := map[string]project.Record{}
	for _, r := range rs {
		out[r.Key] = r
	}
	return out
}

func TestVol3(t *testing.T) {
	rs, err := Vol3([]byte(volPslist), []byte(volCmdline), []byte(volDlllist), keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Fatalf("%d records: %v", len(rs), rs)
	}
	m := byKey(rs)
	sys := m["process pid 4"].Fields
	if sys["session"] != project.NoSession || sys["object"] != "0xffffffffffff" || sys["create_time"] != "2026-03-12T05:00:00Z" {
		t.Errorf("System %v", sys)
	}
	if _, ok := sys["exit_time"]; ok {
		t.Error("a null exit time became a value")
	}
	if _, ok := sys["cmdline"]; ok {
		t.Error("a null command line became a value")
	}
	f := m["process pid 1012"]
	want := map[string]string{"ppid": "704", "name": "fontdrvhost.ex", "create_time": "2026-03-12T05:00:16.000123Z",
		"exit_time": "2026-03-12T05:10:00Z", "session": "1", "threads": "2", "wow64": "true", "cmdline": `"fontdrvhost.exe"`}
	for k, v := range want {
		if f.Fields[k] != v {
			t.Errorf("%s = %q, want %q", k, f.Fields[k], v)
		}
	}
	if f.Line != 2 {
		t.Errorf("line %d", f.Line)
	}
	lib := m["library pid 1012 base 0x7ff60efe0000"]
	if lib.Fields["size"] != "290816" || lib.Fields["path"] != `C:\Windows\System32\fontdrvhost.exe` {
		t.Errorf("library %v", lib)
	}
}

func TestVol3Refuses(t *testing.T) {
	for _, tc := range []struct{ name, ps, want string }{
		{"not json", "PID 4", "windows.pslist"},
		{"bad time", `[{"PID": 4, "CreateTime": "yesterday"}]`, `CreateTime "yesterday"`},
	} {
		_, err := Vol3([]byte(tc.ps), []byte("[]"), []byte("[]"), keys)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}

const mpfs = `{"processes": [
 {"pid": 4, "ppid": 0, "name": "System", "session": 0, "kernel_path": "System", "modules": []},
 {"pid": 1012, "ppid": 704, "name": "fontdrvhost.ex", "cmdline": "\"fontdrvhost.exe\"",
  "image_path": "C:\\Windows\\System32\\fontdrvhost.exe", "modules": [{"base": 140694790209536, "size": 290816, "path": "C:\\Windows\\System32\\fontdrvhost.exe"}]}
]}`

func TestMemProcFS(t *testing.T) {
	rs, err := MemProcFS([]byte(mpfs), keys)
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(rs)
	if s := m["process pid 4"].Fields["session"]; s != "0" {
		t.Errorf("System session %q", s)
	}
	f := m["process pid 1012"].Fields
	if _, ok := f["session"]; ok {
		t.Error("a session MemProcFS did not give became a value")
	}
	if f["image_path"] != `C:\Windows\System32\fontdrvhost.exe` || f["cmdline"] != `"fontdrvhost.exe"` {
		t.Errorf("fields %v", f)
	}
	if _, ok := m["library pid 1012 base 0x7ff60efe0000"]; !ok {
		t.Errorf("no library in %v", m)
	}
	if _, err := MemProcFS([]byte(`{"processes": [{"pid": 4, "colour": 1}]}`), keys); err == nil {
		t.Error("an unknown field was accepted")
	}
}

const cdb = "Microsoft (R) Windows Debugger\r\n" +
	"**** NT ACTIVE PROCESS DUMP ****\r\n" +
	"PROCESS ffffd28a1234f040\r\n" +
	"    SessionId: none  Cid: 0004    Peb: 00000000  ParentCid: 0000\r\n" +
	"    DirBase: 001ab000  ObjectTable: 00000000  HandleCount:   0.\r\n" +
	"    Image: System\r\n" +
	"\r\n" +
	"PROCESS ffffd28a12355040\r\n" +
	"    SessionId: 1  Cid: 03f4    Peb: b5a94e3000  ParentCid: 02c0\r\n" +
	"    DirBase: 00203000  ObjectTable: 00000000  HandleCount:   0.\r\n" +
	"    Image: fontdrvhost.exe\r\n" +
	"\r\n" +
	"quit:\r\n"

func TestCdb(t *testing.T) {
	rs, err := Cdb([]byte(cdb), keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("%d records", len(rs))
	}
	m := byKey(rs)
	f := m["process pid 1012"]
	want := map[string]string{"ppid": "704", "session": "1", "object": "0xffffd28a12355040", "dtb": "0x203000", "name": "fontdrvhost.exe"}
	for k, v := range want {
		if f.Fields[k] != v {
			t.Errorf("%s = %q, want %q", k, f.Fields[k], v)
		}
	}
	if f.Line != 8 {
		t.Errorf("line %d", f.Line)
	}
	if s := m["process pid 4"].Fields["session"]; s != project.NoSession {
		t.Errorf("System session %q", s)
	}
}

// The maps of threads, VADs and handles the helper adds from MemProcFS's
// process maps, as the helper writes them.
const mpfsMaps = `{"processes": [
 {"pid": 836, "ppid": 4, "name": "csrss.exe",
  "threads": [{"tid": 1724, "ethread": 18446680231269269568, "start": 140723606360064, "win32start": 140723606364160, "create": 134177292070000000},
              {"tid": 2296, "ethread": 18446680231269257280, "start": 140723606360064, "win32start": 0, "create": 134177292070000000}],
  "vads": [{"start": 2147352576, "end": 2147356671, "type": "", "protection": "p-r---", "text": ""},
           {"start": 140702636769280, "end": 140702638764031, "type": "Image", "protection": "---wxc", "text": ""}],
  "handles": [{"value": 4, "access": 2097151, "type": "Process", "object": 18446680231269093440, "text": "PID 840 - wininit.exe"},
              {"value": 8, "access": 1, "type": "", "object": 18446680231269093888, "text": ""}]}
]}`

func TestMemProcFSMaps(t *testing.T) {
	k := map[string][]string{project.Process: {"pid"}, project.Thread: {"pid", "tid"}, project.Region: {"pid", "start"}, project.Handle: {"pid", "value"}}
	rs, err := MemProcFS([]byte(mpfsMaps), k)
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(rs)
	for key, want := range map[string]map[string]string{
		"thread pid 836 tid 1724": {"object": "0xffffc5ef86068040", "start_address": "0x7ffcc4919000",
			"win32_start_address": "0x7ffcc491a000", "create_time": "2026-03-11T19:00:07Z"},
		"region pid 836 start 0x7ffe0000":     {"end": "0x7ffe0fff", "kind": "private"},
		"region pid 836 start 0x7ff7e2af0000": {"kind": "image"},
		"handle pid 836 value 0x4":            {"type": "Process", "access": "0x1fffff", "target_pid": "840", "object": "0xffffc5ef8603d040"},
	} {
		for f, v := range want {
			if got := m[key].Fields[f]; got != v {
				t.Errorf("%s %s = %q, want %q", key, f, got, v)
			}
		}
	}
	// What MemProcFS left blank is left out: a zero Win32 start, an empty
	// VAD text, an unresolved handle type.
	for key, f := range map[string]string{"thread pid 836 tid 2296": "win32_start_address",
		"region pid 836 start 0x7ff7e2af0000": "path", "handle pid 836 value 0x8": "type"} {
		if _, ok := m[key].Fields[f]; ok {
			t.Errorf("%s has %s", key, f)
		}
	}
}
