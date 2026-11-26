package observe

import (
	"strings"
	"testing"

	"github.com/aoiflux/fsagen/memory/project"
)

// The T1 plugin samples are written by hand in each plugin's JSON form;
// none is a recorded reader output.
var t1Plugins = map[string][]byte{
	"windows.threads": []byte(`[
 {"CreateTime": "2026-03-12T05:40:08+00:00", "ExitTime": null, "Offset": 217632536126928, "PID": 1004, "StartAddress": 140723610652672,
  "StartPath": null, "TID": 1008, "Win32StartAddress": 140699816103936, "Win32StartPath": null, "__children": []},
 {"CreateTime": "2026-03-12T05:40:00+00:00", "ExitTime": null, "Offset": 217632536129600, "PID": 4, "StartAddress": 272683819377296,
  "StartPath": null, "TID": 740, "Win32StartAddress": 0, "Win32StartPath": null, "__children": []}
]`),
	"windows.envars": []byte(`[
 {"Block": "0x18a66000080", "PID": 320, "Process": "smss.exe", "Value": "C:\\Windows", "Variable": "SystemRoot", "__children": []}
]`),
	"windows.vadinfo": []byte(`[
 {"CommitCharge": 0, "End VPN": 296876523519, "File": null, "File output": "Disabled", "Offset": 18446680231269037344, "PID": 320,
  "Parent": 0, "PrivateMemory": 1, "Process": "smss.exe", "Protection": "PAGE_READWRITE", "Start VPN": 296876515328, "Tag": "VadS", "__children": []},
 {"CommitCharge": 0, "End VPN": 140699816230911, "File": "\\Windows\\System32\\smss.exe", "File output": "Disabled", "Offset": 18446680231269037600,
  "PID": 320, "Parent": 18446680231269037344, "PrivateMemory": 0, "Process": "smss.exe", "Protection": "PAGE_EXECUTE_WRITECOPY",
  "Start VPN": 140699816099840, "Tag": "Vad ", "__children": []}
]`),
	"windows.handles": []byte(`[
 {"GrantedAccess": 2097151, "HandleValue": 4, "Name": "wininit.exe Pid 840", "Offset": 217632536252480, "PID": 836, "Process": "csrss.exe", "Type": "Process", "__children": []},
 {"GrantedAccess": 1, "HandleValue": 8, "Name": "\\Device\\x", "Offset": 217632536252800, "PID": 836, "Process": "csrss.exe", "Type": "File", "__children": []}
]`),
	"windows.ldrmodules": []byte(`[
 {"Base": 140699816099840, "InInit": false, "InLoad": true, "InMem": true, "MappedPath": "\\Windows\\System32\\smss.exe", "Pid": 320, "Process": "smss.exe", "__children": []}
]`),
	"windows.psscan": []byte(`[
 {"CreateTime": "2026-03-12T05:40:00+00:00", "ExitTime": null, "File output": "Disabled", "Handles": null, "ImageFileName": "System",
  "Offset(V)": 217632536123248, "PID": 4, "PPID": 0, "SessionId": null, "Threads": 24, "Wow64": false, "__children": []}
]`),
}

var t1Keys = map[string][]string{
	project.Thread: {"pid", "tid"}, project.Variable: {"pid", "name"}, project.Region: {"pid", "start"},
	project.Handle: {"pid", "value"}, project.Loader: {"pid", "base"}, project.Scanned: {"pid"},
}

func TestVol3T1(t *testing.T) {
	rs, err := Vol3T1(t1Plugins, t1Keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 9 {
		t.Fatalf("%d records: %v", len(rs), rs)
	}
	m := byKey(rs)
	for key, want := range map[string]map[string]string{
		"thread pid 1004 tid 1008": {"create_time": "2026-03-12T05:40:08Z", "object": "0xc5ef8601e5d0",
			"start_address": "0x7ffcc4d31000", "win32_start_address": "0x7ff73a8f1000"},
		"thread pid 4 tid 740":             {"start_address": "0xf8012630a290"},
		"variable pid 320 name SystemRoot": {"value": `C:\Windows`},
		"region pid 320 start 0x451f382000": {"end": "0x451f383fff", "protection": "PAGE_READWRITE", "tag": "VadS",
			"object": "0xffffc5ef8602f520"},
		"region pid 320 start 0x7ff73a8f0000": {"path": `\Windows\System32\smss.exe`, "tag": "Vad "},
		"handle pid 836 value 0x4":            {"type": "Process", "access": "0x1fffff", "target_pid": "840"},
		"handle pid 836 value 0x8":            {"type": "File"},
		"loader pid 320 base 0x7ff73a8f0000":  {"in_load": "true", "in_memory": "true", "in_init": "false", "mapped_path": `\Windows\System32\smss.exe`},
		"scanned pid 4":                       {"name": "System", "ppid": "0", "object": "0xc5ef8601d770", "create_time": "2026-03-12T05:40:00Z"},
	} {
		got, ok := m[key]
		if !ok {
			t.Errorf("no record %s", key)
			continue
		}
		for f, v := range want {
			if got.Fields[f] != v {
				t.Errorf("%s %s = %q, want %q", key, f, got.Fields[f], v)
			}
		}
	}
	// A value the plugin did not give is left out: a kernel thread's zero
	// Win32 start, a private range's file, a file handle's target.
	for key, f := range map[string]string{"thread pid 4 tid 740": "win32_start_address",
		"region pid 320 start 0x451f382000": "path", "handle pid 836 value 0x8": "target_pid", "scanned pid 4": "exit_time"} {
		if _, ok := m[key].Fields[f]; ok {
			t.Errorf("%s has %s", key, f)
		}
	}
	// A kind whose plugin is not given has no records.
	rs, err = Vol3T1(map[string][]byte{"windows.envars": t1Plugins["windows.envars"]}, t1Keys)
	if err != nil || len(rs) != 1 {
		t.Errorf("%d records, %v", len(rs), err)
	}
}

func TestVol3T1Refuses(t *testing.T) {
	for name, data := range map[string]string{
		"windows.threads": `{"not": "an array"}`,
		"windows.psscan":  `[{"PID": 4, "CreateTime": "yesterday"}]`,
	} {
		_, err := Vol3T1(map[string][]byte{name: []byte(data)}, t1Keys)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v, want an error naming the plugin", name, err)
		}
	}
}
