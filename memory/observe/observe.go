// Package observe reads what each reader printed about a memory image and
// turns it into records the scorer compares with the reader's projection.
// Each parser keeps a reader's values as it gave them, in the records'
// canonical forms, and leaves out a value the reader did not give, so that
// a missing value is scored as missed, not as wrong. How a reader's view
// differs from the truth is the projection's business, never the parser's.
package observe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aoiflux/fsagen/memory/project"
)

// keyed finishes a record.
func keyed(kind string, keys map[string][]string, fields map[string]string, line int) project.Record {
	return project.Record{Kind: kind, Key: project.MakeKey(kind, keys[kind], fields), Fields: fields, Line: line}
}

// rows decodes a Volatility 3 JSON rendering: an array of rows whose numbers
// are kept exact, since a kernel address does not fit a float.
func rows(data []byte, plugin string) ([]map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out []map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("vol3 %s: %w", plugin, err)
	}
	return out, nil
}

func number(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(n.String(), 10, 64)
	return u, err == nil
}

// Vol3 reads windows.pslist, windows.cmdline and windows.dlllist, each
// rendered with -r json. A row's line is its place in its plugin's output.
func Vol3(pslist, cmdline, dlllist []byte, keys map[string][]string) ([]project.Record, error) {
	ps, err := rows(pslist, "windows.pslist")
	if err != nil {
		return nil, err
	}
	var out []project.Record
	byPID := map[string]int{}
	for i, r := range ps {
		f := map[string]string{}
		if v, ok := number(r["PID"]); ok {
			f["pid"] = project.Number(v)
		}
		if v, ok := number(r["PPID"]); ok {
			f["ppid"] = project.Number(v)
		}
		if v, ok := r["ImageFileName"].(string); ok {
			f["name"] = v
		}
		for field, col := range map[string]string{"create_time": "CreateTime", "exit_time": "ExitTime"} {
			if s, ok := r[col].(string); ok {
				t, err := time.Parse(time.RFC3339Nano, s)
				if err != nil {
					return nil, fmt.Errorf("vol3 windows.pslist row %d: %s %q: %w", i+1, col, s, err)
				}
				f[field] = project.Time(t)
			}
		}
		switch v := r["SessionId"]; v.(type) {
		case nil:
			f["session"] = project.NoSession
		case json.Number:
			n, _ := number(v)
			f["session"] = project.Number(n)
		}
		if v, ok := number(r["Threads"]); ok {
			f["threads"] = project.Number(v)
		}
		if v, ok := number(r["Offset(V)"]); ok {
			f["object"] = project.Address(v)
		}
		if v, ok := r["Wow64"].(bool); ok {
			f["wow64"] = project.Bool(v)
		}
		byPID[f["pid"]] = len(out)
		out = append(out, keyed(project.Process, keys, f, i+1))
	}
	cl, err := rows(cmdline, "windows.cmdline")
	if err != nil {
		return nil, err
	}
	for _, r := range cl {
		pid, _ := number(r["PID"])
		i, ok := byPID[project.Number(pid)]
		if args, isText := r["Args"].(string); ok && isText {
			out[i].Fields["cmdline"] = args
		}
	}
	dl, err := rows(dlllist, "windows.dlllist")
	if err != nil {
		return nil, err
	}
	for i, r := range dl {
		f := map[string]string{}
		if v, ok := number(r["PID"]); ok {
			f["pid"] = project.Number(v)
		}
		if v, ok := number(r["Base"]); ok {
			f["base"] = project.Address(v)
		}
		if v, ok := number(r["Size"]); ok {
			f["size"] = project.Number(v)
		}
		if v, ok := r["Path"].(string); ok {
			f["path"] = v
		}
		out = append(out, keyed(project.Library, keys, f, i+1))
	}
	return out, nil
}

// MemProcFS reads the JSON that testdata/memprocfs_dump.py (in the
// conformance module) prints from MemProcFS's Python API.
func MemProcFS(data []byte, keys map[string][]string) ([]project.Record, error) {
	var doc struct {
		Processes []struct {
			PID        uint64  `json:"pid"`
			PPID       uint64  `json:"ppid"`
			Name       string  `json:"name"`
			Session    *int64  `json:"session"`
			Cmdline    *string `json:"cmdline"`
			ImagePath  *string `json:"image_path"`
			KernelPath *string `json:"kernel_path"`
			Modules    []struct {
				Base uint64 `json:"base"`
				Size uint64 `json:"size"`
				Path string `json:"path"`
			} `json:"modules"`
			Threads []struct {
				TID        uint64 `json:"tid"`
				ETHREAD    uint64 `json:"ethread"`
				Start      uint64 `json:"start"`
				Win32Start uint64 `json:"win32start"`
				Create     uint64 `json:"create"`
			} `json:"threads"`
			VADs []struct {
				Start      uint64 `json:"start"`
				End        uint64 `json:"end"`
				Type       string `json:"type"`
				Protection string `json:"protection"`
				Text       string `json:"text"`
			} `json:"vads"`
			Handles []struct {
				Value  uint64 `json:"value"`
				Access uint64 `json:"access"`
				Type   string `json:"type"`
				Object uint64 `json:"object"`
				Text   string `json:"text"`
			} `json:"handles"`
		} `json:"processes"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("memprocfs: %w", err)
	}
	var out []project.Record
	for i, p := range doc.Processes {
		f := map[string]string{"pid": project.Number(p.PID), "ppid": project.Number(p.PPID), "name": p.Name}
		if p.Session != nil {
			f["session"] = project.Session(*p.Session)
		}
		for field, v := range map[string]*string{"cmdline": p.Cmdline, "image_path": p.ImagePath, "kernel_path": p.KernelPath} {
			if v != nil {
				f[field] = *v
			}
		}
		out = append(out, keyed(project.Process, keys, f, i+1))
		for _, m := range p.Modules {
			lf := map[string]string{"pid": f["pid"], "base": project.Address(m.Base), "size": project.Number(m.Size), "path": m.Path}
			out = append(out, keyed(project.Library, keys, lf, i+1))
		}
		for _, t := range p.Threads {
			tf := map[string]string{"pid": f["pid"], "tid": project.Number(t.TID), "object": project.Address(t.ETHREAD),
				"start_address": project.Address(t.Start), "create_time": project.Time(fromFiletime(t.Create))}
			if t.Win32Start != 0 {
				tf["win32_start_address"] = project.Address(t.Win32Start)
			}
			out = append(out, keyed(project.Thread, keys, tf, i+1))
		}
		for _, v := range p.VADs {
			// The map's type is "Image" for a mapped image and blank for
			// private memory.
			rf := map[string]string{"pid": f["pid"], "start": project.Address(v.Start), "end": project.Address(v.End)}
			switch v.Type {
			case "Image":
				rf["kind"] = "image"
			case "":
				rf["kind"] = "private"
			}
			if v.Text != "" {
				rf["path"] = v.Text
			}
			out = append(out, keyed(project.Region, keys, rf, i+1))
		}
		for _, h := range p.Handles {
			hf := map[string]string{"pid": f["pid"], "value": project.Address(h.Value), "access": project.Address(h.Access),
				"object": project.Address(h.Object)}
			if h.Type != "" {
				hf["type"] = h.Type
			}
			if m := memprocfsTarget.FindStringSubmatch(h.Text); m != nil && h.Type == "Process" {
				hf["target_pid"] = m[1]
			}
			out = append(out, keyed(project.Handle, keys, hf, i+1))
		}
	}
	return out, nil
}

// memprocfsTarget is how MemProcFS's handle text names a process.
var memprocfsTarget = regexp.MustCompile(`^PID (\d+) - `)

// fromFiletime is a FILETIME as a time.
func fromFiletime(ft uint64) time.Time {
	return time.Unix(0, 0).UTC().Add(time.Duration(ft-116444736000000000) * 100)
}

var (
	cdbProcess = regexp.MustCompile(`^PROCESS ([0-9a-f]{8,16})\s*$`)
	cdbIDs     = regexp.MustCompile(`^\s+SessionId: (\S+)\s+Cid: ([0-9a-f]+)\s+Peb: [0-9a-f]+\s+ParentCid: ([0-9a-f]+)\s*$`)
	cdbBase    = regexp.MustCompile(`^\s+DirBase: ([0-9a-f]+)\s`)
	cdbImage   = regexp.MustCompile(`^\s+Image: (.+?)\s*$`)
)

// Cdb reads the console output of cdb's "!process 0 0": one block per
// process, from its PROCESS line to its Image line. The record's line is
// its PROCESS line.
func Cdb(text []byte, keys map[string][]string) ([]project.Record, error) {
	hex := func(s string) uint64 {
		v, _ := strconv.ParseUint(s, 16, 64)
		return v
	}
	var out []project.Record
	var cur map[string]string
	line, start := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	flush := func() {
		if cur != nil {
			out = append(out, keyed(project.Process, keys, cur, start))
			cur = nil
		}
	}
	for sc.Scan() {
		line++
		s := strings.TrimRight(sc.Text(), "\r")
		if m := cdbProcess.FindStringSubmatch(s); m != nil {
			flush()
			cur, start = map[string]string{"object": project.Address(hex(m[1]))}, line
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case cdbIDs.MatchString(s):
			m := cdbIDs.FindStringSubmatch(s)
			if m[1] == "none" {
				cur["session"] = project.NoSession
			} else {
				cur["session"] = project.Number(hex(m[1]))
			}
			cur["pid"], cur["ppid"] = project.Number(hex(m[2])), project.Number(hex(m[3]))
		case cdbBase.MatchString(s):
			cur["dtb"] = project.Address(hex(cdbBase.FindStringSubmatch(s)[1]))
		case cdbImage.MatchString(s):
			cur["name"] = cdbImage.FindStringSubmatch(s)[1]
			flush()
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cdb: %w", err)
	}
	return out, nil
}
