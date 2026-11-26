package compile

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/libgen"
	"github.com/aoiflux/fsagen/prng"
	"github.com/aoiflux/fsagen/spec"
)

// loadHost builds the run's host from the input's host block, or from
// nothing when it has none. Times in the block are RFC 3339 or a duration
// from the start; a manifest with no start measures from its earliest
// operation instead, so its host still boots before anything happens.
func loadHost(file string, root *yaml.Node, hs *spec.HostSpec, start time.Time, ops []Op, opts Options, build uint32) (*host.Host, error) {
	ref := start
	if ref.IsZero() {
		for _, op := range ops {
			if !op.When.IsZero() && (ref.IsZero() || op.When.Before(ref)) {
				ref = op.When
			}
		}
	}
	at := timeOf(start)
	h, problems := host.Build(hs, ref, prng.Root(opts.Seed).Derive("host"), at, build)
	if len(problems) == 0 {
		return h, nil
	}
	var errs ErrorList
	block := mappingValue(root, "host")
	for _, p := range problems {
		e := &Error{Src: SourceRef{File: file, Line: root.Line, Col: root.Column}, Field: "host", Msg: p.Msg}
		if p.Field != "" {
			e.Field += "." + p.Field
		}
		if n := keyAt(block, p.Field); n != nil {
			e.Line, e.Col = n.Line, n.Column
		} else if block != nil {
			e.Line, e.Col = block.Line, block.Column
		}
		errs.add(e)
	}
	return nil, errs.err()
}

var reStep = regexp.MustCompile(`^([a-z_]+)(?:\[(\d+)\])?$`)

// keyAt finds the key node a path below a mapping names (logons[1].start),
// or the deepest one on the way that exists.
func keyAt(n *yaml.Node, path string) *yaml.Node {
	var found *yaml.Node
	for part := range strings.SplitSeq(path, ".") {
		m := reStep.FindStringSubmatch(part)
		if m == nil || n == nil {
			break
		}
		if k := mappingKeys(n)[m[1]]; k != nil {
			found = k
		}
		n = mappingValue(n, m[1])
		if m[2] != "" {
			i, _ := strconv.Atoi(m[2])
			items := seqItems(n)
			if i >= len(items) {
				break
			}
			n, found = items[i], items[i]
		}
	}
	return found
}

// bindHost fills each operation's artefact blocks from the host: what a
// reference to a process or logon decides, and what the host decides for
// every artefact of its operating system (the computer's name, the volume
// serials, the process that logs an event). It runs before the blocks are
// checked, so what it fills is checked as though the author had written it,
// and it records a witness for every value it fills.
func bindHost(ops []Op, h *host.Host, errs *ErrorList) {
	for i := range ops {
		op := &ops[i]
		r := op.report(errs)
		b := binder{h: h, op: op, r: r}
		if op.Evtx != nil {
			b.evtx()
		}
		if op.Prefetch != nil {
			b.prefetch()
		}
		if op.Lnk != nil {
			b.lnk()
		}
		if op.Registry != nil {
			b.userAssist()
		}
		if op.Utmp != nil {
			b.utmp()
		}
		if op.Auditd != nil {
			b.auditd()
		}
	}
}

// binder fills one operation's blocks.
type binder struct {
	h  *host.Host
	op *Op
	r  reporter
}

func (b binder) witness(record, field, attr string, entities ...string) {
	b.op.Witnesses = append(b.op.Witnesses, host.Witness{Record: record, Field: field, Entities: entities, Attr: attr})
}

// process resolves a process reference made from a block of an artefact
// that the host's operating system writes.
func (b binder) process(block, where, id string, os host.OS) *host.Process {
	if !b.sameOS(block, where+".process", os) {
		return nil
	}
	p := b.h.Process(id)
	if p == nil {
		b.r.at(block, "%s.process: %q is not a process of the host block", where, id)
		return nil
	}
	if b.op.When.IsZero() || !p.Start.After(b.op.When) {
		return p
	}
	b.r.at(block, "%s.process: %s starts at %s, after this file is written (%s)", where, id, host.Stamp(p.Start), host.Stamp(b.op.When))
	return nil
}

func (b binder) logon(block, where, id string, os host.OS) *host.Logon {
	if !b.sameOS(block, where+".logon", os) {
		return nil
	}
	l := b.h.Logon(id)
	if l == nil {
		b.r.at(block, "%s.logon: %q is not a logon of the host block", where, id)
		return nil
	}
	if b.op.When.IsZero() || !l.Start.After(b.op.When) {
		return l
	}
	b.r.at(block, "%s.logon: %s starts at %s, after this file is written (%s)", where, id, host.Stamp(l.Start), host.Stamp(b.op.When))
	return nil
}

func (b binder) sameOS(block, key string, os host.OS) bool {
	if b.h.OS == os {
		return true
	}
	b.r.at(block, "%s: a %s artefact names processes and logons of a %s host; this host is %s (host.os)", key, os, os, b.h.OS)
	return false
}

// decided reports the keys a reference decides that the block also gives,
// so a reference can never be contradicted from beside it.
func (b binder) decided(block, where, ref string, given map[string]bool) {
	for _, k := range slices.Sorted(maps.Keys(given)) {
		if given[k] {
			b.r.at(block, "%s.%s comes from %s; leave it out", where, k, ref)
		}
	}
}

// evtx fills an event log: the computer's name, the process that logs each
// event, and what a 4688 records about the process it names and a 4624 or
// 1102 about the logon.
func (b binder) evtx() {
	h, e := b.h, b.op.Evtx
	for i := range e.Events {
		ev := &e.Events[i]
		where := fmt.Sprintf("events[%d]", i)
		builtin, ok := EvtxBuiltin(*ev)
		switch {
		case ev.Process != "" && (!ok || ev.EventID != 4688):
			b.r.at("evtx", "%s.process names the process a 4688 records; event %d records none", where, ev.EventID)
		case ev.Logon != "" && (!ok || (ev.EventID != 4624 && ev.EventID != 1102)):
			b.r.at("evtx", "%s.logon names the logon a 4624 or 1102 records; event %d records none", where, ev.EventID)
		case ev.Process != "":
			switch p := b.process("evtx", where, ev.Process, host.Windows); {
			case p != nil && p.Parent == nil:
				b.r.at("evtx", "%s.process: %s has no creator for a 4688 to record", where, p.ID)
			case p != nil:
				b.newProcess(i, ev, p)
			}
		case ev.Logon != "":
			if l := b.logon("evtx", where, ev.Logon, host.Windows); l != nil {
				b.eventLogon(i, ev, l)
			}
		}
		if h.OS != host.Windows || ev.ProcessID != nil {
			continue
		}
		provider := ev.Provider
		if ok {
			provider = builtin.Event.Provider
		}
		if p := h.Logger(provider, ev.EventID); p != nil {
			pid := int(p.PID)
			ev.ProcessID = &pid
			b.witness(record("event", i), "Execution.ProcessID", "pid", host.ProcessEntity(p))
		}
	}
	if h.OS == host.Windows && e.Computer == "" {
		e.Computer = h.FQDN()
		b.witness("", "Computer", "fqdn", host.HostEntity())
	}
}

// eventFields sets an event's data values, after checking the block gives
// none of them.
func (b binder) eventFields(i int, ev *spec.EvtxEvent, ref string, values map[string]string, when time.Time) {
	where := fmt.Sprintf("events[%d]", i)
	given := map[string]bool{}
	for k := range values {
		_, set := ev.Data[k]
		given["data."+k] = set
	}
	given["time"] = !when.IsZero() && ev.Time != ""
	b.decided("evtx", where, ref, given)
	if ev.Data == nil {
		ev.Data = map[string]string{}
	}
	maps.Copy(ev.Data, values)
	if !when.IsZero() {
		ev.Time = host.Stamp(when)
	}
}

// newProcess fills a 4688 from the process it records: the new process
// and its creator, each with its account and logon. The target account is
// recorded only when the new process runs as another account than its
// creator, as Windows does.
func (b binder) newProcess(i int, ev *spec.EvtxEvent, p *host.Process) {
	h, c := b.h, p.Parent
	values := map[string]string{
		"SubjectUserSid": c.User.SID, "SubjectUserName": c.User.SecurityName(h),
		"SubjectDomainName": c.User.SecurityDomain(h), "SubjectLogonId": hexID(c.LUID()),
		"NewProcessId": hexID(uint64(p.PID)), "NewProcessName": p.Image, "ProcessId": hexID(uint64(c.PID)),
		"CommandLine": p.CommandLine, "ParentProcessName": c.Image, "MandatoryLabel": p.Integrity(),
	}
	rec, pe, ce := record("event", i), host.ProcessEntity(p), host.ProcessEntity(c)
	for _, w := range []struct{ field, attr, entity string }{
		{"SubjectUserSid", "sid", ce}, {"SubjectUserName", "security_name", ce}, {"SubjectDomainName", "security_domain", ce},
		{"SubjectLogonId", "luid", ce}, {"NewProcessId", "pid", pe}, {"NewProcessName", "image", pe},
		{"ProcessId", "ppid", pe}, {"CommandLine", "command_line", pe}, {"ParentProcessName", "parent_image", pe},
		{"MandatoryLabel", "integrity", pe}, {"TimeCreated", "start", pe},
	} {
		b.witness(rec, w.field, w.attr, w.entity)
	}
	if p.User != c.User || p.LUID() != c.LUID() {
		values["TargetUserSid"], values["TargetUserName"] = p.User.SID, p.User.SecurityName(h)
		values["TargetDomainName"], values["TargetLogonId"] = p.User.SecurityDomain(h), hexID(p.LUID())
		for _, w := range []struct{ field, attr string }{
			{"TargetUserSid", "sid"}, {"TargetUserName", "security_name"}, {"TargetDomainName", "security_domain"}, {"TargetLogonId", "luid"},
		} {
			b.witness(rec, w.field, w.attr, pe)
		}
	} else {
		for _, k := range []string{"TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId"} {
			if _, set := ev.Data[k]; set {
				b.r.at("evtx", "events[%d].data.%s: process %s runs as its creator's account, which a 4688 records as no target; leave it out", i, k, p.ID)
			}
		}
	}
	b.eventFields(i, ev, "process "+p.ID, values, p.Start)
}

// eventLogon fills a 4624 from the logon it is, or a 1102 from the logon
// that cleared the log.
func (b binder) eventLogon(i int, ev *spec.EvtxEvent, l *host.Logon) {
	h, u := b.h, l.User
	rec, le := record("event", i), host.LogonEntity(l)
	if ev.EventID == 1102 {
		values := map[string]string{"SubjectUserSid": u.SID, "SubjectUserName": u.Name, "SubjectDomainName": u.Domain, "SubjectLogonId": hexID(l.LUID)}
		for _, w := range []struct{ field, attr string }{{"SubjectUserSid", "sid"}, {"SubjectUserName", "user"}, {"SubjectDomainName", "domain"}, {"SubjectLogonId", "luid"}} {
			b.witness(rec, w.field, w.attr, le)
		}
		b.eventFields(i, ev, "logon "+l.ID, values, time.Time{})
		at := b.op.When
		if ev.Time != "" {
			at, _ = time.Parse(time.RFC3339, strings.TrimSpace(ev.Time))
		}
		if !at.IsZero() && !l.Live(at) {
			b.r.at("evtx", "events[%d]: logon %s is not in progress at %s, when the log is cleared", i, l.ID, host.Stamp(at))
		}
		return
	}
	system := h.User("SYSTEM")
	values := map[string]string{
		"SubjectUserSid": system.SID, "SubjectUserName": system.SecurityName(h), "SubjectDomainName": system.SecurityDomain(h),
		"SubjectLogonId": hexID(system.LUID), "TargetUserSid": u.SID, "TargetUserName": u.Name, "TargetDomainName": u.Domain,
		"TargetLogonId": hexID(l.LUID), "LogonType": strconv.Itoa(l.LogonType),
	}
	se := host.UserEntity(system)
	for _, w := range []struct{ field, attr, entity string }{
		{"SubjectUserSid", "sid", se}, {"SubjectUserName", "security_name", se}, {"SubjectDomainName", "security_domain", se},
		{"SubjectLogonId", "luid", se}, {"TargetUserSid", "sid", le}, {"TargetUserName", "user", le},
		{"TargetDomainName", "domain", le}, {"TargetLogonId", "luid", le}, {"LogonType", "logon_type", le}, {"TimeCreated", "start", le},
	} {
		b.witness(rec, w.field, w.attr, w.entity)
	}
	if l.Source != "" {
		values["IpAddress"] = l.Source
		b.witness(rec, "IpAddress", "source", le)
	}
	b.eventFields(i, ev, "logon "+l.ID, values, l.Start)
}

// prefetch fills a prefetch file: the program and its runs from the
// process it names, and the volumes its files are on from the host's.
func (b binder) prefetch() {
	h, p := b.h, b.op.Prefetch
	if p.Process != "" {
		b.decided("prefetch", "prefetch", "process "+p.Process, map[string]bool{
			"executable": p.Executable != "", "last_run_times": len(p.LastRunTimes) > 0, "run_count": p.RunCount != 0,
		})
		proc := b.process("prefetch", "prefetch", p.Process, host.Windows)
		if proc == nil {
			return
		}
		runs := h.Runs(proc.Image, b.when(proc), nil)
		p.Executable, p.RunCount = proc.Image, len(runs)
		b.witness("", "executable", "image", host.ProcessEntity(proc))
		b.witness("", "run_count", "count", entities(runs)...)
		last := runs[max(0, len(runs)-libgen.MaxPrefetchRuns):]
		p.LastRunTimes = nil
		for _, run := range last {
			p.LastRunTimes = append(p.LastRunTimes, host.Stamp(run.Start))
		}
		b.witness("", "last_run_times", "start", entities(last)...)
	}
	if h.OS != host.Windows || libgen.CheckWindowsPath(p.Executable) != nil {
		return
	}
	drives, err := libgen.PrefetchDrives(p.Executable, referencedFiles(p))
	if err != nil {
		return
	}
	for _, d := range drives {
		v := h.Volume(d)
		k := slices.IndexFunc(p.Volumes, func(pv spec.PrefetchVolume) bool {
			return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(pv.Drive), ":"), string(d))
		})
		if k < 0 {
			p.Volumes = append(p.Volumes, spec.PrefetchVolume{Drive: string(d)})
			k = len(p.Volumes) - 1
		}
		pv, rec := &p.Volumes[k], "volume "+string(d)
		if pv.Serial == "" {
			pv.Serial = v.SerialText()
			b.witness(rec, "serial", "serial", host.VolumeEntity(v))
		}
		if pv.Created == "" {
			pv.Created = host.Stamp(v.Created)
			b.witness(rec, "created", "created", host.VolumeEntity(v))
		}
	}
}

// when is the instant runs are counted up to: when the file is written, or,
// in a manifest that does not say, the named process's start.
func (b binder) when(p *host.Process) time.Time {
	if b.op.When.IsZero() {
		return p.Start
	}
	return b.op.When
}

// lnk fills a shortcut's record of the machine it was made on and of its
// target's volume.
func (b binder) lnk() {
	h, l := b.h, b.op.Lnk
	if h.OS != host.Windows {
		return
	}
	if l.MachineID == "" {
		l.MachineID = h.NetBIOS()
		b.witness("", "machine_id", "netbios", host.HostEntity())
	}
	if t := l.Target; l.VolumeSerial == "" && len(t) >= 2 && t[1] == ':' && isLetter(t[0]) {
		v := h.Volume(t[0])
		l.VolumeSerial = v.SerialText()
		b.witness("", "volume_serial", "serial", host.VolumeEntity(v))
	}
}

func isLetter(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }

// userAssist fills a hive's UserAssist entries that name a process: the
// program, and how often and when its account last started it from
// Explorer.
func (b binder) userAssist() {
	h := b.h
	for i := range b.op.Registry.UserAssist {
		ua := &b.op.Registry.UserAssist[i]
		if ua.Process == "" {
			continue
		}
		where := fmt.Sprintf("userassist[%d]", i)
		b.decided("registry", where, "process "+ua.Process, map[string]bool{"path": ua.Path != "", "run_count": ua.RunCount != 0, "last_run": ua.LastRun != ""})
		p := b.process("registry", where, ua.Process, host.Windows)
		if p == nil {
			continue
		}
		if !fromExplorer(p) {
			b.r.at("registry", "%s.process: UserAssist records programs Explorer started; %s's parent is %s", where, p.ID, p.Parent.ID)
			continue
		}
		runs := h.Runs(p.Image, b.when(p), func(q *host.Process) bool { return q.User == p.User && fromExplorer(q) })
		last := runs[len(runs)-1]
		ua.Path, ua.RunCount, ua.LastRun = p.Image, len(runs), host.Stamp(last.Start)
		rec := "userassist " + p.Image
		b.witness(rec, "run_count", "count", entities(runs)...)
		b.witness(rec, "last_run", "start", host.ProcessEntity(last))
	}
}

// fromExplorer reports whether a process was started by its logon's
// explorer.exe.
func fromExplorer(p *host.Process) bool {
	return p.Logon != nil && p.Parent != nil && p.Parent == p.Logon.Shell
}

// utmp fills login records from the logon they name, and a boot record
// from the host's boot.
func (b binder) utmp() {
	h := b.h
	for i := range b.op.Utmp.Records {
		r := &b.op.Utmp.Records[i]
		where, rec := fmt.Sprintf("records[%d]", i), record("record", i)
		if r.Logon == "" {
			if r.Type == "boot" && h.OS == host.Linux {
				if r.Time == "" {
					r.Time = host.Stamp(h.Boot)
					b.witness(rec, "time", "boot", host.HostEntity())
				}
				if r.Host == "" {
					r.Host = h.Kernel
					b.witness(rec, "host", "kernel", host.HostEntity())
				}
			}
			continue
		}
		if r.Type != "login" && r.Type != "logout" {
			b.r.at("utmp", "%s.logon names the logon a login or logout records; a %s records none", where, r.Type)
			continue
		}
		b.decided("utmp", where, "logon "+r.Logon, map[string]bool{
			"user": r.User != "", "line": r.Line != "", "host": r.Host != "", "pid": r.PID != 0, "session": r.Session != 0, "time": r.Time != "",
		})
		l := b.logon("utmp", where, r.Logon, host.Linux)
		if l == nil {
			continue
		}
		le := host.LogonEntity(l)
		r.Line, r.PID, r.Session = l.Line, int(l.Leader.PID), int(l.Leader.PID)
		b.witness(rec, "line", "line", le)
		b.witness(rec, "pid", "leader_pid", le)
		b.witness(rec, "session", "leader_pid", le)
		if r.Type == "logout" {
			if l.End.IsZero() || (!b.op.When.IsZero() && l.End.After(b.op.When)) {
				b.r.at("utmp", "%s: logon %s has not ended when this file is written", where, l.ID)
				continue
			}
			r.Time = host.Stamp(l.End)
			b.witness(rec, "time", "end", le)
			continue
		}
		r.User, r.Host, r.Time = l.User.Name, l.Source, host.Stamp(l.Start)
		b.witness(rec, "user", "user", le)
		b.witness(rec, "time", "start", le)
		if l.Source != "" {
			b.witness(rec, "host", "source", le)
		}
	}
}

// auditd fills an audit log: an execve from the process it names, a login's
// events from the logon, and every account's user id from the host.
func (b binder) auditd() {
	h := b.h
	for i := range b.op.Auditd.Events {
		e := &b.op.Auditd.Events[i]
		where, rec := fmt.Sprintf("events[%d]", i), record("event", i)
		switch {
		case e.Process != "" && e.Type != "execve":
			b.r.at("auditd", "%s.process names the program an execve runs; a %s runs none", where, e.Type)
		case e.Logon != "" && e.Type == "execve":
			b.r.at("auditd", "%s.logon names the logon an auth, login or session_start records; an execve names its process", where)
		case e.Process != "":
			b.decided("auditd", where, "process "+e.Process, map[string]bool{
				"user": e.User != "", "uid": e.UID != nil, "auid": e.AUID != nil, "session": e.Session != 0, "pid": e.PID != 0,
				"ppid": e.PPID != 0, "exe": e.Exe != "", "argv": len(e.Argv) > 0, "cwd": e.Cwd != "", "tty": e.TTY != "", "time": e.Time != "",
			})
			if p := b.process("auditd", where, e.Process, host.Linux); p != nil {
				b.execve(rec, e, p)
			}
		case e.Logon != "":
			b.decided("auditd", where, "logon "+e.Logon, map[string]bool{
				"user": e.User != "", "uid": e.UID != nil, "auid": e.AUID != nil, "session": e.Session != 0, "pid": e.PID != 0,
				"host": e.Host != "", "exe": e.Exe != "", "terminal": e.Terminal != "", "time": e.Time != "" && e.Type == "login",
			})
			if l := b.logon("auditd", where, e.Logon, host.Linux); l != nil {
				b.loginEvent(rec, e, l)
			}
		case h.OS == host.Linux && e.UID == nil:
			if u := h.User(e.User); u != nil {
				uid := int(u.UID)
				e.UID = &uid
				b.witness(rec, "uid", "uid", host.UserEntity(u))
			}
		}
	}
}

func (b binder) execve(rec string, e *spec.AuditdEvent, p *host.Process) {
	uid, auid := int(p.User.UID), int(p.AuditUID())
	e.User, e.UID, e.AUID, e.Session = p.User.Name, &uid, &auid, int(p.AuditSession())
	e.PID, e.PPID, e.Exe, e.Argv, e.Cwd = int(p.PID), int(p.PPID), p.Image, slices.Clone(p.Argv), p.Cwd
	e.Time = host.Stamp(p.Start)
	e.TTY = "(none)"
	if p.Logon != nil {
		e.TTY = strings.ReplaceAll(p.Logon.Line, "/", "")
	}
	pe := host.ProcessEntity(p)
	for _, w := range []struct{ field, attr string }{
		{"pid", "pid"}, {"ppid", "ppid"}, {"uid", "uid"}, {"auid", "auid"}, {"ses", "audit_session"},
		{"exe", "image"}, {"argv", "argv"}, {"cwd", "cwd"}, {"time", "start"},
	} {
		b.witness(rec, w.field, w.attr, pe)
	}
}

// loginEvent fills an auth, login or session_start from the logon: the
// account, the process that signed it in, the session it opened and where
// it came from. Only the login itself happens at the logon's start; the
// authentication before it and the session's opening after it keep their
// own times.
func (b binder) loginEvent(rec string, e *spec.AuditdEvent, l *host.Logon) {
	uid := int(l.User.UID)
	e.User, e.UID, e.AUID, e.Session, e.PID = l.User.Name, &uid, &uid, l.Session, int(l.Login.PID)
	e.Host, e.Exe = l.Source, l.Login.Image
	le := host.LogonEntity(l)
	b.witness(rec, "pid", "login_pid", le)
	b.witness(rec, "exe", "login_image", le)
	if l.Source != "" {
		b.witness(rec, "hostname", "source", le)
	}
	switch e.Type {
	case "auth":
		b.witness(rec, "acct", "user", le)
		e.Terminal = cmp.Or(map[string]string{"ssh": "ssh"}[l.Type], l.Line)
	case "login":
		e.Time, e.Terminal = host.Stamp(l.Start), "/dev/"+l.Line
		b.witness(rec, "id", "uid", le)
		b.witness(rec, "auid", "uid", le)
		b.witness(rec, "ses", "session", le)
		b.witness(rec, "time", "start", le)
	case "session_start":
		e.Terminal = cmp.Or(map[string]string{"ssh": "ssh"}[l.Type], l.Line)
		b.witness(rec, "acct", "user", le)
		b.witness(rec, "auid", "uid", le)
		b.witness(rec, "ses", "session", le)
	}
}

func record(kind string, i int) string { return kind + " " + strconv.Itoa(i) }

func hexID(v uint64) string { return "0x" + strconv.FormatUint(v, 16) }

func entities(ps []*host.Process) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = host.ProcessEntity(p)
	}
	return out
}

// timeOf reads a time as the host and memory blocks write them: RFC 3339,
// or a duration from the start, negative before it.
func timeOf(start time.Time) host.TimeOf {
	return func(v string) (time.Time, error) {
		v = strings.TrimSpace(v)
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t.UTC(), nil
		}
		neg := strings.HasPrefix(v, "-")
		d, err := parseDuration(strings.TrimPrefix(v, "-"))
		if err != nil {
			return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor a duration from the start (25m, -2h)", v)
		}
		if start.IsZero() {
			return time.Time{}, fmt.Errorf("%q is a duration from the start, and there is no start", v)
		}
		if neg {
			d = -d
		}
		return start.Add(d), nil
	}
}
