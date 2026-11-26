package observe

import (
	"fmt"
	"regexp"
	"time"

	"github.com/aoiflux/fsagen/memory/project"
)

// Vol3T1Plugins are the Volatility 3 plugins Vol3T1 reads, by the kind of
// entity each shows.
var Vol3T1Plugins = map[string]string{
	project.Thread:   "windows.threads",
	project.Variable: "windows.envars",
	project.Region:   "windows.vadinfo",
	project.Handle:   "windows.handles",
	project.Loader:   "windows.ldrmodules",
	project.Scanned:  "windows.psscan",
}

// handleTarget is how windows.handles names a process object.
var handleTarget = regexp.MustCompile(` Pid (\d+)$`)

// Vol3T1 reads the plugins that show what tier T1 adds, each rendered with
// -r json and given by name; a kind whose plugin is missing has no
// records. A row's line is its place in its plugin's output.
func Vol3T1(plugins map[string][]byte, keys map[string][]string) ([]project.Record, error) {
	var out []project.Record
	for _, kind := range project.Kinds() {
		name, ok := Vol3T1Plugins[kind]
		if !ok || plugins[name] == nil {
			continue
		}
		rs, err := rows(plugins[name], name)
		if err != nil {
			return nil, err
		}
		for i, r := range rs {
			f := map[string]string{}
			num := func(field, col string, form func(uint64) string) {
				if v, ok := number(r[col]); ok {
					f[field] = form(v)
				}
			}
			text := func(field, col string) {
				if v, ok := r[col].(string); ok {
					f[field] = v
				}
			}
			flag := func(field, col string) {
				if v, ok := r[col].(bool); ok {
					f[field] = project.Bool(v)
				}
			}
			when := func(field, col string) error {
				s, ok := r[col].(string)
				if !ok {
					return nil
				}
				t, err := time.Parse(time.RFC3339Nano, s)
				if err != nil {
					return fmt.Errorf("vol3 %s row %d: %s %q: %w", name, i+1, col, s, err)
				}
				f[field] = project.Time(t)
				return nil
			}
			var err error
			switch kind {
			case project.Thread:
				num("pid", "PID", project.Number)
				num("tid", "TID", project.Number)
				num("object", "Offset", project.Address)
				num("start_address", "StartAddress", project.Address)
				if v, ok := number(r["Win32StartAddress"]); ok && v != 0 {
					f["win32_start_address"] = project.Address(v)
				}
				err = when("create_time", "CreateTime")
			case project.Variable:
				num("pid", "PID", project.Number)
				text("name", "Variable")
				text("value", "Value")
			case project.Region:
				num("pid", "PID", project.Number)
				num("start", "Start VPN", project.Address)
				num("end", "End VPN", project.Address)
				num("object", "Offset", project.Address)
				text("protection", "Protection")
				text("tag", "Tag")
				text("path", "File")
			case project.Handle:
				num("pid", "PID", project.Number)
				num("value", "HandleValue", project.Address)
				num("access", "GrantedAccess", project.Address)
				num("object", "Offset", project.Address)
				text("type", "Type")
				if s, ok := r["Name"].(string); ok && f["type"] == "Process" {
					if m := handleTarget.FindStringSubmatch(s); m != nil {
						f["target_pid"] = m[1]
					}
				}
			case project.Loader:
				num("pid", "Pid", project.Number)
				num("base", "Base", project.Address)
				flag("in_load", "InLoad")
				flag("in_memory", "InMem")
				flag("in_init", "InInit")
				text("mapped_path", "MappedPath")
			case project.Scanned:
				num("pid", "PID", project.Number)
				num("ppid", "PPID", project.Number)
				num("object", "Offset(V)", project.Address)
				text("name", "ImageFileName")
				if err = when("create_time", "CreateTime"); err == nil {
					err = when("exit_time", "ExitTime")
				}
			}
			if err != nil {
				return nil, err
			}
			out = append(out, keyed(kind, keys, f, i+1))
		}
	}
	return out, nil
}
