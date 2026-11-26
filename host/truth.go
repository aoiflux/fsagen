package host

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// FileName is the model's name beside the output.
const FileName = "host.json"

// Witness says that a value an artefact records came from the model: which
// record of the file holds it, the artefact's own name for the value, and
// the entities and attribute of host.json it equals. A checker reads the
// artefact with its own parser and compares the value to the attribute.
//
// Entities are host, user:NAME, volume:C, logon:ID and process:ID. Most
// values come from one; a list (the run times a prefetch file keeps) comes
// from several, one item each, and the attribute "count" is how many.
type Witness struct {
	Record   string   `json:"record,omitempty"` // event 2, userassist C:\x.exe, record 0, volume C; empty for the file as a whole
	Field    string   `json:"field"`
	Entities []string `json:"entities"`
	Attr     string   `json:"attr"`
}

// Artefact is one file whose values came from the model, as the run wrote
// it: its path in the output and the SHA-256 of what was written, so a file
// a later operation changed or removed is not mistaken for it.
type Artefact struct {
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	Op        int       `json:"op"` // the ledger entry that wrote it
	Witnesses []Witness `json:"witnesses"`
}

// Truth is host.json: the model, each entity as an object of named
// attributes, and the artefacts that took values from it.
type Truth struct {
	Host      map[string]any   `json:"host"`
	Users     []map[string]any `json:"users"`
	Volumes   []map[string]any `json:"volumes,omitempty"`
	Logons    []map[string]any `json:"logons,omitempty"`
	Processes []map[string]any `json:"processes"`
	Artefacts []Artefact       `json:"artefacts,omitempty"`
}

// Truth is the model as host.json carries it, with the artefacts given.
func (h *Host) Truth(artefacts []Artefact) Truth {
	t := Truth{
		Host:      map[string]any{"os": h.OS, "name": h.Name, "fqdn": h.FQDN(), "boot": stamp(h.Boot)},
		Artefacts: artefacts,
	}
	set := func(m map[string]any, k string, v string) {
		if v != "" {
			m[k] = v
		}
	}
	if h.OS == Windows {
		t.Host["netbios"] = h.NetBIOS()
		t.Host["build"], t.Host["processors"] = h.Build, Processors
	}
	set(t.Host, "domain", h.Domain)
	set(t.Host, "dns_domain", h.DNSDomain)
	set(t.Host, "kernel", h.Kernel)
	set(t.Host, "machine_sid", h.MachineSID)
	set(t.Host, "domain_sid", h.DomainSID)
	for _, u := range h.Users {
		m := map[string]any{"name": u.Name, "builtin": u.Builtin}
		if h.OS == Windows {
			m["sid"], m["domain"] = u.SID, u.Domain
			m["security_name"], m["security_domain"] = u.SecurityName(h), u.SecurityDomain(h)
			if u.Builtin {
				m["luid"] = u.LUID
			}
		} else {
			m["uid"], m["home"], m["shell"] = u.UID, u.Home, u.Shell
		}
		t.Users = append(t.Users, m)
	}
	for _, v := range h.Volumes {
		t.Volumes = append(t.Volumes, map[string]any{
			"drive": string(v.Drive), "serial": v.SerialText(), "created": stamp(v.Created), "declared": v.Declared,
		})
	}
	for _, l := range h.Logons {
		m := map[string]any{"id": l.ID, "user": l.User.Name, "type": l.Type, "start": stamp(l.Start), "session": l.Session}
		if !l.End.IsZero() {
			m["end"] = stamp(l.End)
		}
		set(m, "source", l.Source)
		if h.OS == Windows {
			m["logon_type"], m["luid"] = l.LogonType, l.LUID
			m["sid"], m["domain"] = l.User.SID, l.User.Domain
		} else {
			m["uid"], m["line"] = l.User.UID, l.Line
		}
		for k, p := range map[string]*Process{"shell": l.Shell, "leader": l.Leader, "login": l.Login} {
			if p != nil {
				m[k], m[k+"_pid"], m[k+"_image"] = p.ID, p.PID, p.Image
			}
		}
		t.Logons = append(t.Logons, m)
	}
	for _, p := range h.Processes {
		m := map[string]any{
			"id": p.ID, "kind": p.Kind, "pid": p.PID, "image": p.Image, "user": p.User.Name,
			"start": stamp(p.Start),
		}
		if p.Parent != nil {
			m["parent"], m["ppid"], m["parent_image"] = p.Parent.ID, p.PPID, p.Parent.Image
		}
		if !p.Exit.IsZero() {
			m["exit"] = stamp(p.Exit)
		}
		if p.Logon != nil {
			m["logon"] = p.Logon.ID
		}
		if h.OS == Windows {
			m["command_line"], m["session"], m["luid"] = p.CommandLine, p.Session, p.LUID()
			m["sid"], m["security_name"], m["security_domain"] = p.User.SID, p.User.SecurityName(h), p.User.SecurityDomain(h)
			m["integrity"] = p.Integrity()
			m["user_space"] = p.UserSpace
			threads := make([]map[string]any, len(p.Threads))
			for i, t := range p.Threads {
				threads[i] = map[string]any{"tid": t.TID, "start": stamp(t.Start)}
			}
			m["threads"] = threads
			if p.UserSpace {
				modules := make([]map[string]any, len(p.Modules))
				for i, md := range p.Modules {
					modules[i] = map[string]any{"path": md.Path, "size": md.Size}
				}
				m["modules"], m["environment"], m["cwd"] = modules, p.Environment, p.Cwd
			}
		} else {
			m["argv"], m["cwd"], m["uid"] = p.Argv, p.Cwd, p.User.UID
			m["auid"], m["audit_session"] = p.AuditUID(), p.AuditSession()
		}
		t.Processes = append(t.Processes, m)
	}
	return t
}

// Bytes is host.json: indented, with a trailing newline, keys in order.
func (t Truth) Bytes() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(t); err != nil {
		panic(fmt.Sprintf("host: encoding the model: %v", err)) // every value is a plain string, number, bool or list
	}
	return buf.Bytes()
}

// Entity names, as witnesses give them.
func HostEntity() string              { return "host" }
func UserEntity(u *User) string       { return "user:" + u.Name }
func VolumeEntity(v *Volume) string   { return "volume:" + string(v.Drive) }
func LogonEntity(l *Logon) string     { return "logon:" + l.ID }
func ProcessEntity(p *Process) string { return "process:" + p.ID }

// SortArtefacts orders artefacts by the ledger entry that wrote them.
func SortArtefacts(a []Artefact) {
	sort.SliceStable(a, func(i, j int) bool { return a[i].Op < a[j].Op })
}

// Stamp is a time as host.json writes it: RFC 3339 in UTC with as many
// fraction digits as it needs.
func Stamp(t time.Time) string { return stamp(t) }
