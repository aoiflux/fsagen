package host

import (
	"fmt"
	"strings"
	"time"
)

// Check lists every invariant the model breaks; a model Build returns breaks
// none. They are what a real machine cannot do: a process tree with a
// cycle, a child started before its parent or after it exited, two running
// processes or logons holding one id, an account's process in another
// account's logon, anything happening before boot. Build checks its own
// result with it, and the tests break each invariant on purpose to show
// that Check notices.
func (h *Host) Check() []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	before := func(t time.Time) bool { return !t.IsZero() && t.Before(h.Boot) }

	names, sids, uids := map[string]bool{}, map[string]bool{}, map[uint32]bool{}
	for _, u := range h.Users {
		key := strings.ToLower(u.Name)
		if names[key] {
			bad("account %s is listed twice", u.Name)
		}
		names[key] = true
		if h.OS == Windows {
			if sids[u.SID] {
				bad("two accounts have the SID %s", u.SID)
			}
			sids[u.SID] = true
		} else {
			if uids[u.UID] {
				bad("two accounts have the uid %d", u.UID)
			}
			uids[u.UID] = true
		}
	}
	drives := map[byte]bool{}
	for _, v := range h.Volumes {
		if drives[v.Drive] {
			bad("drive %c: has two volumes", v.Drive)
		}
		drives[v.Drive] = true
	}

	for i, l := range h.Logons {
		switch {
		case l.User == nil || l.User.Builtin:
			bad("logon %s has no account of its own", l.ID)
		case before(l.Start):
			bad("logon %s starts before boot", l.ID)
		case !l.End.IsZero() && l.End.Before(l.Start):
			bad("logon %s ends before it starts", l.ID)
		}
		for _, o := range h.Logons[i+1:] {
			if !overlapLogons(l, o) {
				if h.OS == Windows && l.LUID == o.LUID {
					bad("logons %s and %s share the LUID %#x", l.ID, o.ID, l.LUID)
				}
				continue
			}
			switch {
			case h.OS == Windows && l.LUID == o.LUID:
				bad("logons %s and %s share the LUID %#x", l.ID, o.ID, l.LUID)
			case h.OS == Windows && desktop(l.LogonType) && desktop(o.LogonType) && l.Session == o.Session:
				bad("logons %s and %s share desktop session %d", l.ID, o.ID, l.Session)
			case h.OS == Linux && l.Session == o.Session:
				bad("logons %s and %s share audit session %d", l.ID, o.ID, l.Session)
			case h.OS == Linux && l.Line == o.Line:
				bad("logons %s and %s share the terminal %s", l.ID, o.ID, l.Line)
			}
		}
	}

	for i, p := range h.Processes {
		if before(p.Start) {
			bad("process %s starts before boot", p.ID)
		}
		if !p.Exit.IsZero() && p.Exit.Before(p.Start) {
			bad("process %s exits before it starts", p.ID)
		}
		if h.OS == Windows && (p.PID == 0 || p.PID%4 != 0) {
			bad("process %s has the id %d, not a multiple of four", p.ID, p.PID)
		}
		if h.OS == Windows && p.PID%reservedIDs == 0 && p.PID != 0 {
			bad("process %s has the id %d, a multiple of %d", p.ID, p.PID, reservedIDs)
		}
		if p.User == nil {
			bad("process %s runs as no account", p.ID)
			continue
		}
		if p.Logon != nil && p.Logon.User != p.User {
			bad("process %s runs as %s in %s's logon %s", p.ID, p.User.Name, p.Logon.User.Name, p.Logon.ID)
		}
		if p.Logon == nil && !p.User.Builtin {
			bad("process %s runs as %s without a logon", p.ID, p.User.Name)
		}
		if l := p.Logon; l != nil && l.Shell != nil && !l.End.IsZero() && (p.Exit.IsZero() || p.Exit.After(l.End)) {
			bad("process %s outlives logon %s, which ends its processes", p.ID, l.ID)
		}
		if q := p.Parent; q != nil {
			switch {
			case p.PPID != q.PID:
				bad("process %s records the parent id %d, but its parent %s is %d", p.ID, p.PPID, q.ID, q.PID)
			case p.Start.Before(q.Start):
				bad("process %s starts before its parent %s", p.ID, q.ID)
			case !q.Exit.IsZero() && !p.Start.Before(q.Exit):
				bad("process %s starts after its parent %s exited", p.ID, q.ID)
			}
		}
		for q, n := p.Parent, 0; q != nil; q, n = q.Parent, n+1 {
			if q == p || n > len(h.Processes) {
				bad("process %s is its own ancestor", p.ID)
				break
			}
		}
		for _, o := range h.Processes[i+1:] {
			if o.PID == p.PID && overlap(o, p) {
				bad("processes %s and %s both hold the id %d at once", p.ID, o.ID, p.PID)
			}
		}
		if h.OS == Windows {
			out = append(out, h.checkImages(p)...)
		}
	}
	if h.OS == Windows {
		out = append(out, h.checkThreadIDs()...)
	}
	return out
}

// checkImages is what a Windows process must hold: at least one thread,
// each started while the process ran; with a user address space, the
// program then ntdll.dll first among its images, no image twice, each a
// whole number of pages, an environment of NAME=value strings and a
// current directory; without one, none of these.
func (h *Host) checkImages(p *Process) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if len(p.Threads) == 0 {
		bad("process %s has no thread", p.ID)
	}
	for _, t := range p.Threads {
		switch {
		case t.TID == 0 || t.TID%4 != 0:
			bad("process %s has a thread with the id %d, not a multiple of four", p.ID, t.TID)
		case t.TID%reservedIDs == 0:
			bad("process %s has a thread with the id %d, a multiple of %d", p.ID, t.TID, reservedIDs)
		case t.Start.Before(p.Start):
			bad("process %s has thread %d starting before it", p.ID, t.TID)
		case !p.Exit.IsZero() && !t.Start.Before(p.Exit):
			bad("process %s has thread %d starting after it exited", p.ID, t.TID)
		}
	}
	if !p.UserSpace {
		if len(p.Modules) > 0 || len(p.Environment) > 0 {
			bad("process %s has no user space but has images or an environment", p.ID)
		}
		return out
	}
	switch {
	case len(p.Modules) < 2:
		bad("process %s maps fewer than two images", p.ID)
	case !strings.EqualFold(p.Modules[0].Path, p.Image):
		bad("process %s's first image is %s, not its program", p.ID, p.Modules[0].Path)
	case !strings.EqualFold(fileName(p.Modules[1].Path), ntdll):
		bad("process %s's second image is %s, not ntdll.dll", p.ID, p.Modules[1].Path)
	}
	seen := map[string]bool{}
	for _, m := range p.Modules {
		if seen[strings.ToLower(m.Path)] {
			bad("process %s maps %s twice", p.ID, m.Path)
		}
		seen[strings.ToLower(m.Path)] = true
		if m.Size == 0 || m.Size%0x1000 != 0 {
			bad("process %s maps %s at %#x bytes, not whole pages", p.ID, m.Path, m.Size)
		}
	}
	for _, e := range p.Environment {
		if i := strings.IndexByte(e, '='); i <= 0 {
			bad("process %s has the environment string %q, not NAME=value", p.ID, e)
		}
	}
	if p.Cwd == "" {
		bad("process %s has no current directory", p.ID)
	}
	return out
}

// checkThreadIDs: threads and processes draw their ids from one table, so
// no id is held by two of them at once.
func (h *Host) checkThreadIDs() []string {
	type holder struct {
		what        string
		start, exit time.Time
	}
	held := map[uint32][]holder{}
	var out []string
	add := func(id uint32, what string, start, exit time.Time) {
		for _, o := range held[id] {
			if (o.exit.IsZero() || start.Before(o.exit)) && (exit.IsZero() || o.start.Before(exit)) {
				out = append(out, fmt.Sprintf("%s and %s both hold the id %d at once", o.what, what, id))
			}
		}
		held[id] = append(held[id], holder{what, start, exit})
	}
	for _, p := range h.Processes {
		add(p.PID, "process "+p.ID, p.Start, p.Exit)
	}
	for _, p := range h.Processes {
		for i, t := range p.Threads {
			add(t.TID, fmt.Sprintf("thread %d of %s", i, p.ID), t.Start, p.Exit)
		}
	}
	return out
}

func overlapLogons(a, b *Logon) bool {
	return (b.End.IsZero() || a.Start.Before(b.End)) && (a.End.IsZero() || b.Start.Before(a.End))
}
