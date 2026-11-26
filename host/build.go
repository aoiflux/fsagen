package host

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aoiflux/fsagen/libgen"
	"github.com/aoiflux/fsagen/prng"
	"github.com/aoiflux/fsagen/spec"
)

// Problem is something wrong with the host block: the key it concerns, as a
// path below the block (processes[2].parent), and what is wrong with it.
type Problem struct{ Field, Msg string }

// TimeOf reads a time as the host block writes it: RFC 3339, or a duration
// from the scenario's start.
type TimeOf func(string) (time.Time, error)

// DefaultKernel is the Linux kernel release a host runs when the block names
// none.
const DefaultKernel = "6.8.0-31-generic"

var (
	reID       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	reHostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reDNS      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// Build makes the model a host block describes, start being the scenario's
// start, key the host's random key and build the Windows build the host
// runs (zero for DefaultBuild; a Linux host ignores it). A nil block is a
// host with nothing declared. Every problem is reported; the host is only
// usable without any.
func Build(in *spec.HostSpec, start time.Time, key prng.Key, at TimeOf, build uint32) (*Host, []Problem) {
	if in == nil {
		in = &spec.HostSpec{}
	}
	b := &builder{
		h: &Host{key: key, users: map[string]*User{}, logons: map[string]*Logon{},
			procs: map[string]*Process{}, volumes: map[byte]*Volume{}},
		at: at, start: start, build: cmp.Or(build, DefaultBuild),
	}
	steps := []func(*spec.HostSpec){b.identity, b.accounts, b.volumes, b.logonSessions, b.processes, b.times, b.ids, b.processData}
	for _, step := range steps {
		step(in)
		if len(b.problems) > 0 {
			return nil, b.problems
		}
	}
	for _, v := range b.h.Check() {
		b.problems = append(b.problems, Problem{"", "the model breaks an invariant: " + v})
	}
	if len(b.problems) > 0 {
		return nil, b.problems
	}
	return b.h, nil
}

type builder struct {
	h        *Host
	at       TimeOf
	start    time.Time
	build    uint32
	problems []Problem
	// declared are the host block's processes, with the ids they name.
	declared []declaredProcess
}

type declaredProcess struct {
	p                   *Process
	field               string // processes[i]
	parent, logon, user string
	// What the block gives in place of the defaults: modules nil for the
	// default DLLs, threads zero for the default count.
	modules     []string
	environment map[string]string
	threads     int
}

func (b *builder) fail(field, format string, args ...any) {
	p := Problem{field, fmt.Sprintf(format, args...)}
	if !slices.Contains(b.problems, p) {
		b.problems = append(b.problems, p)
	}
}

// time reads one time of the block; a blank optional one is zero.
func (b *builder) time(field, v string, required bool) time.Time {
	if strings.TrimSpace(v) == "" {
		if required {
			b.fail(field, "is required: an RFC 3339 time, or a duration from the start (25m, -2h)")
		}
		return time.Time{}
	}
	t, err := b.at(v)
	if err != nil {
		b.fail(field, "%v", err)
	}
	return t
}

// identity settles the operating system, the computer's names and when it
// booted.
func (b *builder) identity(in *spec.HostSpec) {
	h := b.h
	switch in.OS {
	case "", string(Windows):
		h.OS = Windows
		h.Build = b.build
	case string(Linux):
		h.OS = Linux
	default:
		b.fail("os", "%q (want windows or linux)", in.OS)
		return
	}
	h.Name = in.Name
	if h.Name == "" {
		s := h.key.Derive("name").Stream()
		if h.OS == Windows {
			h.Name = "DESKTOP-" + s.Text(7)
		} else {
			h.Name = "linux-" + strings.ToLower(s.Text(7))
		}
	} else if !reHostName.MatchString(h.Name) {
		b.fail("name", "%q is not a host name: letters, digits and inner hyphens, at most 63", h.Name)
	}
	if h.OS == Linux {
		for _, f := range []struct{ key, val string }{{"domain", in.Domain}, {"dns_domain", in.DNSDomain}} {
			if f.val != "" {
				b.fail(f.key, "is for a Windows host")
			}
		}
		h.Kernel = cmp.Or(in.Kernel, DefaultKernel)
		if strings.ContainsFunc(h.Kernel, func(r rune) bool { return r <= ' ' }) {
			b.fail("kernel", "%q is not a kernel release (no spaces or control characters)", in.Kernel)
		}
	} else {
		if in.Kernel != "" {
			b.fail("kernel", "is for a Linux host")
		}
		h.Domain, h.DNSDomain = in.Domain, in.DNSDomain
		if h.Domain != "" && (len(h.Domain) > 15 || !reHostName.MatchString(h.Domain)) {
			b.fail("domain", "%q is not a NetBIOS domain name: letters, digits and inner hyphens, at most 15", h.Domain)
		}
		if h.DNSDomain != "" && !reDNS.MatchString(h.DNSDomain) {
			b.fail("dns_domain", "%q is not a DNS name", h.DNSDomain)
		}
		h.MachineSID = drawSID(h.key.Derive("machine-sid"))
		if h.Domain != "" {
			h.DomainSID = drawSID(h.key.Derive("domain-sid", strings.ToLower(h.Domain)))
		}
	}
	if in.Boot != "" {
		h.Boot = b.time("boot", in.Boot, false)
		if h.Boot.After(b.start) {
			b.fail("boot", "%s is after the scenario starts (%s)", stamp(h.Boot), stamp(b.start))
		}
	} else {
		s := h.key.Derive("boot").Stream()
		h.Boot = b.start.Add(-time.Hour - time.Duration(s.IntN(7*3600))*time.Second)
	}
}

// drawSID is a domain's identifier, S-1-5-21 and three 32-bit numbers, as
// Windows draws one at setup.
func drawSID(k prng.Key) string {
	s := k.Stream()
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", uint32(s.Uint64()), uint32(s.Uint64()), uint32(s.Uint64()))
}

// accounts adds the built-in accounts and the block's own.
func (b *builder) accounts(hs *spec.HostSpec) {
	h := b.h
	builtins := windowsAccounts
	if h.OS == Linux {
		builtins = linuxAccounts
	}
	for _, u := range builtins {
		u := u
		b.addUser(&u)
	}
	if h.OS == Windows {
		// Sessions 0 and 1 exist from boot: session 0's font driver host,
		// session 1's and its window manager.
		b.virtualAccount("UMFD", 0)
		b.virtualAccount("UMFD", 1)
		b.virtualAccount("DWM", 1)
	}
	sids, uids := map[string]string{}, map[uint32]string{}
	for _, u := range h.Users {
		sids[u.SID], uids[u.UID] = u.Name, u.Name
	}
	locals, domains := 0, 0
	nextUID := uint32(1000)
	for i, in := range hs.Users {
		field := fmt.Sprintf("users[%d]", i)
		u := &User{Name: in.Name}
		switch {
		case strings.TrimSpace(in.Name) == "" || strings.ContainsFunc(in.Name, func(r rune) bool { return r < ' ' }):
			b.fail(field+".name", "is required: the account's name, with no control characters")
			continue
		case h.User(in.Name) != nil && h.User(in.Name).Builtin:
			b.fail(field+".name", "%q is a built-in account, which every host has", in.Name)
			continue
		case h.User(in.Name) != nil:
			b.fail(field+".name", "%q is listed twice", in.Name)
			continue
		}
		if h.OS == Windows {
			for _, f := range []struct {
				key string
				set bool
			}{{"uid", in.UID != nil}, {"home", in.Home != ""}, {"shell", in.Shell != ""}} {
				if f.set {
					b.fail(field+"."+f.key, "is for a Linux account")
				}
			}
			u.Domain = cmp.Or(in.Domain, h.Domain, h.NetBIOS())
			switch {
			case in.SID != "":
				if _, err := libgen.EncodeSID(in.SID); err != nil {
					b.fail(field+".sid", "%v", err)
				}
				u.SID = in.SID
			case strings.EqualFold(u.Domain, h.NetBIOS()):
				u.SID = fmt.Sprintf("%s-%d", h.MachineSID, 1001+locals)
				locals++
			case strings.EqualFold(u.Domain, h.Domain):
				u.SID = fmt.Sprintf("%s-%d", h.DomainSID, 1104+domains)
				domains++
			default:
				u.SID = fmt.Sprintf("%s-%d", drawSID(h.key.Derive("domain-sid", strings.ToLower(u.Domain))), 1104+i)
			}
			if prev, dup := sids[u.SID]; dup {
				b.fail(field+".sid", "%s is %s's too", u.SID, prev)
			}
			sids[u.SID] = u.Name
		} else {
			for _, f := range []struct{ key, val string }{{"sid", in.SID}, {"domain", in.Domain}} {
				if f.val != "" {
					b.fail(field+"."+f.key, "is for a Windows account")
				}
			}
			if in.UID != nil {
				if *in.UID < 1 || int64(*in.UID) >= Unset {
					b.fail(field+".uid", "%d is not a user id an account can have (1 to 4294967294)", *in.UID)
					continue
				}
				u.UID = uint32(*in.UID)
			} else {
				for uids[nextUID] != "" || slices.ContainsFunc(hs.Users[i+1:], func(o spec.HostUser) bool { return o.UID != nil && uint32(*o.UID) == nextUID }) {
					nextUID++
				}
				u.UID = nextUID
				nextUID++
			}
			if prev, dup := uids[u.UID]; dup {
				b.fail(field+".uid", "%d is %s's too", u.UID, prev)
			}
			uids[u.UID] = u.Name
			u.Home = cmp.Or(in.Home, "/home/"+in.Name)
			u.Shell = cmp.Or(in.Shell, "/bin/bash")
			for _, f := range []struct{ key, val string }{{"home", u.Home}, {"shell", u.Shell}} {
				if !strings.HasPrefix(f.val, "/") {
					b.fail(field+"."+f.key, "%q is not an absolute path", f.val)
				}
			}
		}
		b.addUser(u)
	}
}

// virtualAccount adds a desktop session's virtual account, UMFD-n or DWM-n,
// once, and returns it.
func (b *builder) virtualAccount(prefix string, session int) *User {
	h := b.h
	name := fmt.Sprintf("%s-%d", prefix, session)
	if u := h.User(name); u != nil {
		return u
	}
	i := slices.IndexFunc(virtualAccounts, func(v struct{ prefix, domain, sid string }) bool { return v.prefix == prefix })
	v := virtualAccounts[i]
	u := &User{Name: name, Domain: v.domain, SID: fmt.Sprintf("%s-%d", v.sid, session), Builtin: true}
	s := h.key.Derive("luid", name).Stream()
	for u.LUID == 0 || slices.ContainsFunc(h.Users, func(o *User) bool { return o.LUID == u.LUID }) {
		u.LUID = uint64(0x8000 + s.IntN(0x10000))
	}
	b.addUser(u)
	return u
}

func (b *builder) addUser(u *User) {
	b.h.Users = append(b.h.Users, u)
	b.h.users[strings.ToLower(u.Name)] = u
}

// volumes adds the volumes the block lists.
func (b *builder) volumes(in *spec.HostSpec) {
	h := b.h
	if h.OS == Linux && len(in.Volumes) > 0 {
		b.fail("volumes", "are Windows drives; a Linux host has none")
		return
	}
	for i, in := range in.Volumes {
		field := fmt.Sprintf("volumes[%d]", i)
		d := strings.TrimSuffix(strings.TrimSpace(in.Drive), ":")
		if len(d) != 1 || upper(d[0]) < 'A' || upper(d[0]) > 'Z' {
			b.fail(field+".drive", "%q is not a drive letter", in.Drive)
			continue
		}
		drive := upper(d[0])
		if h.volumes[drive] != nil {
			b.fail(field+".drive", "%c: is listed twice", drive)
			continue
		}
		v := h.drawVolume(drive)
		v.Declared = true
		if in.Serial != "" {
			serial, err := libgen.ParseVolumeSerial(in.Serial)
			if err != nil {
				b.fail(field+".serial", "%v", err)
			}
			v.Serial = serial
		}
		if in.Created != "" {
			v.Created = b.time(field+".created", in.Created, false)
		}
		h.volumes[drive] = v
		h.Volumes = append(h.Volumes, v)
	}
	sortVolumes(h.Volumes)
}

// drawVolume is a volume with a serial and a formatting time from the host's
// key, drawn per letter: formatted up to three years before boot.
func (h *Host) drawVolume(drive byte) *Volume {
	s := h.key.Derive("volume", string(drive)).Stream()
	return &Volume{
		Drive:   drive,
		Serial:  uint32(s.Uint64()),
		Created: h.Boot.Add(-time.Duration(86400+s.IntN(3*365*86400)) * time.Second),
	}
}

func sortVolumes(v []*Volume) {
	slices.SortFunc(v, func(a, b *Volume) int { return cmp.Compare(a.Drive, b.Drive) })
}

// logonSessions adds the block's logons and gives each its ids: a Windows
// logon its LUID and desktop session, a Linux one its audit session and
// terminal.
func (b *builder) logonSessions(in *spec.HostSpec) {
	h := b.h
	for i, in := range in.Logons {
		field := fmt.Sprintf("logons[%d]", i)
		l := &Logon{ID: in.ID, Source: in.Source, Type: in.Type}
		switch {
		case !reID.MatchString(in.ID):
			b.fail(field+".id", "%q is not an id: a letter, then letters, digits, - and _", in.ID)
			continue
		case h.logons[in.ID] != nil:
			b.fail(field+".id", "%q is listed twice", in.ID)
			continue
		}
		l.User = h.User(in.User)
		switch {
		case strings.TrimSpace(in.User) == "":
			b.fail(field+".user", "is required: a listed account")
		case l.User == nil:
			b.fail(field+".user", "%q is not a listed account", in.User)
		case l.User.Builtin:
			b.fail(field+".user", "%s is a built-in account; its processes run without a logon of the model", l.User.Name)
		}
		if h.OS == Windows {
			l.Type = cmp.Or(l.Type, "interactive")
			n, ok := windowsLogonTypes[l.Type]
			if !ok {
				b.fail(field+".type", "%q (want one of: %s)", in.Type, strings.Join(WindowsLogonTypeNames, ", "))
			}
			l.LogonType = n
		} else {
			l.Type = cmp.Or(l.Type, "ssh")
			if !slices.Contains(LinuxLogonTypeNames, l.Type) {
				b.fail(field+".type", "%q (want one of: %s)", in.Type, strings.Join(LinuxLogonTypeNames, ", "))
			}
		}
		if strings.ContainsFunc(in.Source, func(r rune) bool { return r <= ' ' }) {
			b.fail(field+".source", "%q is not an address or a name", in.Source)
		}
		l.Start = b.time(field+".start", in.Start, true)
		l.End = b.time(field+".end", in.End, false)
		switch ready := h.Boot.Add(bootTime(h.OS)); {
		case !l.Start.IsZero() && l.Start.Before(ready):
			b.fail(field+".start", "%s is before the machine has started what a logon needs (%s, %s after boot)", stamp(l.Start), stamp(ready), bootTime(h.OS))
		case !l.End.IsZero() && l.End.Before(l.Start):
			b.fail(field+".end", "%s is before the logon starts (%s)", stamp(l.End), stamp(l.Start))
		}
		h.logons[l.ID] = l
		h.Logons = append(h.Logons, l)
	}
	if len(b.problems) > 0 {
		return
	}
	slices.SortStableFunc(h.Logons, func(a, b *Logon) int { return a.Start.Compare(b.Start) })
	if h.OS == Windows {
		b.windowsSessions()
	} else {
		b.linuxSessions(in)
	}
}

// windowsSessions numbers the logons: each a LUID, increasing in start
// order as Windows allocates them, and each desktop logon the lowest
// desktop session no other live desktop logon holds.
func (b *builder) windowsSessions() {
	s := b.h.key.Derive("luid").Stream()
	luid := uint64(0x20000 + s.IntN(0x60000))
	for i, l := range b.h.Logons {
		l.LUID = luid
		luid += uint64(0x1000 + s.IntN(0x100000))
		l.Session = 0
		if !desktop(l.LogonType) {
			continue
		}
		taken := map[int]bool{}
		for _, o := range b.h.Logons[:i] {
			if desktop(o.LogonType) && o.Live(l.Start) {
				taken[o.Session] = true
			}
		}
		for l.Session = 1; taken[l.Session]; l.Session++ {
		}
	}
}

// linuxSessions numbers the logons' audit sessions, increasing in start
// order as the kernel does, and gives each the terminal it logs on at: the
// lowest pts no other live ssh logon holds, or tty1.
func (b *builder) linuxSessions(in *spec.HostSpec) {
	s := b.h.key.Derive("audit-session").Stream()
	ses := 1 + s.IntN(4)
	for i, l := range b.h.Logons {
		l.Session = ses
		ses += 1 + s.IntN(2)
		taken := map[string]bool{}
		for _, o := range b.h.Logons[:i] {
			if o.Live(l.Start) {
				taken[o.Line] = true
			}
		}
		if l.Type == "console" {
			l.Line = "tty1"
			if taken[l.Line] {
				b.fail(fmt.Sprintf("logons[%d].start", b.logonIndex(in, l)), "another console logon is still on tty1 at %s", stamp(l.Start))
			}
			continue
		}
		for n := 0; ; n++ {
			if l.Line = "pts/" + strconv.Itoa(n); !taken[l.Line] {
				break
			}
		}
	}
}

func (b *builder) logonIndex(in *spec.HostSpec, l *Logon) int {
	return slices.IndexFunc(in.Logons, func(o spec.HostLogon) bool { return o.ID == l.ID })
}

// processes adds the boot scaffold, each logon's session processes and the
// block's own, and settles each one's parent, account and logon.
func (b *builder) processes(in *spec.HostSpec) {
	h := b.h
	scaffold := windowsBoot
	if h.OS == Linux {
		scaffold = linuxBoot
	}
	for _, sp := range scaffold {
		if sp.minBuild > h.Build {
			continue
		}
		p := &Process{ID: sp.id, Kind: RoleBoot, PID: sp.pid, Image: sp.image, CommandLine: sp.cmd,
			Argv: sp.argv, User: h.User(sp.user), Session: sp.session, Start: h.Boot.Add(sp.after),
			UserSpace: h.OS == Windows && !sp.kernel}
		if sp.exit != 0 {
			p.Exit = h.Boot.Add(sp.exit)
		}
		if h.OS == Linux {
			p.Cwd = "/"
		}
		b.add(p, sp.parent)
	}
	for _, l := range h.Logons {
		b.sessionProcesses(l)
	}
	for i, in := range in.Processes {
		b.declare(i, in)
	}
	if len(b.problems) > 0 {
		return
	}
	for _, d := range b.declared {
		b.settle(d, map[*Process]bool{})
	}
}

func (b *builder) add(p *Process, parent string) {
	p.order = len(b.h.Processes)
	b.h.Processes = append(b.h.Processes, p)
	b.h.procs[p.ID] = p
	if parent != "" {
		p.Parent = b.h.procs[parent]
	}
}

// sessionProcesses starts what a logon starts.
func (b *builder) sessionProcesses(l *Logon) {
	h := b.h
	session := func(id, parent, image, cmd string, argv []string, user *User, start, exit time.Time) *Process {
		p := &Process{ID: l.ID + "." + id, Kind: RoleSession, Image: image, CommandLine: cmd, Argv: argv,
			User: user, Logon: l, Session: l.Session, Start: start, Exit: exit, UserSpace: h.OS == Windows}
		if user.Builtin {
			p.Logon = nil
		}
		if h.OS == Linux {
			p.Session, p.Cwd = -1, "/"
			if !user.Builtin {
				p.Cwd = user.Home
			}
		}
		b.add(p, parent)
		return p
	}
	system, root := h.User("SYSTEM"), h.User("root")
	switch {
	case h.OS == Windows && desktop(l.LogonType):
		winlogon := RoleWinlogon
		if l.Session > 1 {
			smss := session("smss", RoleSmss, sys32+"smss.exe", smssNT, nil, system, l.Start, l.Start.Add(smssLife))
			session("csrss", smss.ID, sys32+"csrss.exe", csrssArgs, nil, system, l.Start, l.End)
			winlogon = session("winlogon", smss.ID, sys32+"winlogon.exe", "winlogon.exe", nil, system, l.Start, l.End).ID
			session(RoleFontdrvhost, winlogon, sys32+"fontdrvhost.exe", fontdrvhostArgs, nil, b.virtualAccount("UMFD", l.Session), l.Start, l.End)
			session(RoleDwm, winlogon, sys32+"dwm.exe", dwmArgs, nil, b.virtualAccount("DWM", l.Session), l.Start, l.End)
		}
		exit := l.Start.Add(userinitLife)
		if !l.End.IsZero() && l.End.Before(exit) {
			exit = l.End
		}
		userinit := session("userinit", winlogon, userinitImage, userinitImage, nil, l.User, l.Start, exit)
		l.Shell = session("explorer", userinit.ID, explorerImage, `C:\Windows\Explorer.EXE`, nil, l.User, l.Start, l.End)
	case h.OS == Linux && l.Type == "ssh":
		l.Login = session("sshd", RoleSshd, "/usr/sbin/sshd", "", []string{"/usr/sbin/sshd", "-D", "-R"}, root, l.Start, l.End)
		user := session("sshd-session", l.Login.ID, "/usr/sbin/sshd", "", l.Login.Argv, l.User, l.Start, l.End)
		l.Shell = session("shell", user.ID, l.User.Shell, "", []string{"-" + baseName(l.User.Shell)}, l.User, l.Start, l.End)
		l.Leader = l.Shell
	case h.OS == Linux:
		l.Login = session("login", RoleSystemd, "/usr/bin/login", "", []string{"/bin/login", "-p", "--"}, root, l.Start, l.End)
		l.Shell = session("shell", l.Login.ID, l.User.Shell, "", []string{"-" + baseName(l.User.Shell)}, l.User, l.Start, l.End)
		l.Leader = l.Login
	}
}

// declare adds one of the block's processes, its own keys checked; its
// parent, account and logon are settled once every process exists.
func (b *builder) declare(i int, in spec.HostProcess) {
	h := b.h
	field := fmt.Sprintf("processes[%d]", i)
	switch {
	case !reID.MatchString(in.ID):
		b.fail(field+".id", "%q is not an id: a letter, then letters, digits, - and _", in.ID)
		return
	case h.procs[in.ID] != nil && h.procs[in.ID].Kind == RoleScenario:
		b.fail(field+".id", "%q is listed twice", in.ID)
		return
	case h.procs[in.ID] != nil:
		b.fail(field+".id", "%q is a system process's name; choose another", in.ID)
		return
	}
	p := &Process{ID: in.ID, Kind: RoleScenario, Image: in.Image, CommandLine: in.CommandLine,
		Argv: slices.Clone(in.Argv), Cwd: in.Cwd, Session: -1, UserSpace: h.OS == Windows}
	d := declaredProcess{p: p, field: field, parent: in.Parent, logon: in.Logon, user: in.User, threads: in.Threads}
	if h.OS == Windows {
		switch err := libgen.CheckWindowsPath(in.Image); {
		case strings.TrimSpace(in.Image) == "":
			b.fail(field+".image", `is required: the program's path, C:\dir\program.exe`)
		case err != nil:
			b.fail(field+".image", "%v", err)
		}
		if len(in.Argv) > 0 {
			b.fail(field+".argv", "is for a Linux process; a Windows one has command_line")
		}
		if in.Cwd != "" {
			if err := libgen.CheckWindowsPath(in.Cwd); err != nil {
				b.fail(field+".cwd", "%v", err)
			} else if !strings.HasSuffix(p.Cwd, `\`) {
				p.Cwd += `\`
			}
		}
		b.declareImages(field, in, &d)
		if p.CommandLine == "" {
			p.CommandLine = `"` + in.Image + `"`
		}
		if in.PID != 0 && (in.PID <= 4 || in.PID%4 != 0 || int64(in.PID) > 0xFFFFFFFF) {
			b.fail(field+".pid", "%d is not a Windows process id: a multiple of four above 4", in.PID)
		} else if in.PID%reservedIDs == 0 && in.PID != 0 {
			b.fail(field+".pid", "%d is not a Windows process id: no id is a multiple of %d, the slot each page of the id table keeps for itself", in.PID, reservedIDs)
		}
	} else {
		if !strings.HasPrefix(in.Image, "/") {
			b.fail(field+".image", "%q is not an absolute path", in.Image)
		}
		if in.CommandLine != "" {
			b.fail(field+".command_line", "is for a Windows process; a Linux one has argv")
		}
		if len(p.Argv) == 0 {
			p.Argv = []string{in.Image}
		}
		if in.Cwd != "" && !strings.HasPrefix(in.Cwd, "/") {
			b.fail(field+".cwd", "%q is not an absolute path", in.Cwd)
		}
		for _, f := range []struct {
			key string
			set bool
		}{{"modules", in.Modules != nil}, {"environment", in.Environment != nil}, {"threads", in.Threads != 0}} {
			if f.set {
				b.fail(field+"."+f.key, "is for a Windows process")
			}
		}
		if in.PID != 0 && (in.PID <= 1 || in.PID > 4194304) {
			b.fail(field+".pid", "%d is not a Linux process id (2 to 4194304)", in.PID)
		}
	}
	p.PID = uint32(in.PID)
	p.Start = b.time(field+".start", in.Start, true)
	p.Exit = b.time(field+".exit", in.Exit, false)
	if !p.Exit.IsZero() && p.Exit.Before(p.Start) {
		b.fail(field+".exit", "%s is before the process starts (%s)", stamp(p.Exit), stamp(p.Start))
	}
	b.add(p, "")
	b.declared = append(b.declared, d)
}

// declareImages checks what a Windows process's block gives in place of
// the defaults: its thread count, its DLLs and its environment.
func (b *builder) declareImages(field string, in spec.HostProcess, d *declaredProcess) {
	if in.Threads < 0 || in.Threads > MaxThreads {
		b.fail(field+".threads", "%d is not a thread count (1 to %d)", in.Threads, MaxThreads)
	}
	if in.Modules != nil {
		d.modules = []string{}
		seen := map[string]bool{strings.ToLower(fileName(in.Image)): true}
		for i, m := range in.Modules {
			key := fmt.Sprintf("%s.modules[%d]", field, i)
			path := m
			if !strings.Contains(m, `\`) {
				path = system32Dir + m
			}
			switch err := libgen.CheckWindowsPath(path); {
			case strings.TrimSpace(m) == "":
				b.fail(key, `is empty: a DLL's name (in System32) or path`)
			case err != nil:
				b.fail(key, "%v", err)
			case strings.EqualFold(fileName(m), ntdll):
				b.fail(key, "ntdll.dll is in every process; leave it out")
			case strings.EqualFold(path, in.Image):
				b.fail(key, "is the program itself, which is always first")
			case seen[strings.ToLower(path)]:
				b.fail(key, "%s is listed twice", m)
			}
			seen[strings.ToLower(path)] = true
			d.modules = append(d.modules, m)
		}
	}
	if in.Environment != nil {
		d.environment = map[string]string{}
		names := make([]string, 0, len(in.Environment))
		for k := range in.Environment {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			v := in.Environment[k]
			switch {
			case k == "" || strings.ContainsAny(k, "=") || strings.ContainsFunc(k, func(r rune) bool { return r < ' ' }):
				b.fail(field+".environment", "%q is not a variable name", k)
			case strings.ContainsRune(v, 0):
				b.fail(field+".environment."+k, "holds a NUL character")
			}
			for o := range d.environment {
				if strings.EqualFold(o, k) {
					b.fail(field+".environment", "%s and %s are one variable (names ignore case)", o, k)
				}
			}
			d.environment[k] = v
		}
	}
}

// settle resolves a declared process's parent, logon and account, its
// parent's first, since it may inherit them.
func (b *builder) settle(d declaredProcess, visiting map[*Process]bool) {
	p, h := d.p, b.h
	if p.User != nil || visiting[p] {
		if visiting[p] && p.User == nil {
			b.fail(d.field+".parent", "%q is its own ancestor", p.ID)
		}
		return
	}
	visiting[p] = true
	if d.logon != "" {
		if p.Logon = h.Logon(d.logon); p.Logon == nil {
			b.fail(d.field+".logon", "%q is not a listed logon", d.logon)
			return
		}
	}
	switch {
	case d.parent != "":
		if p.Parent = h.Process(d.parent); p.Parent == nil {
			b.fail(d.field+".parent", "%q is not a listed process or a system process (%s)", d.parent, strings.Join(b.roles(), ", "))
			return
		}
		if pd := b.declaredOf(p.Parent); pd != nil {
			b.settle(*pd, visiting)
			if p.Parent.User == nil {
				return
			}
		}
	case p.Logon != nil && p.Logon.Shell != nil:
		p.Parent = p.Logon.Shell
	case p.Logon != nil && p.Logon.Type == "service":
		p.Parent = h.Process(RoleServices)
	case p.Logon != nil:
		b.fail(d.field+".parent", "is required: logon %q (%s) has no shell to start the process", p.Logon.ID, p.Logon.Type)
		return
	case h.OS == Windows:
		p.Parent = h.Process(RoleServices)
	default:
		p.Parent = h.Process(RoleSystemd)
	}
	b.account(d)
}

// account settles who a declared process runs as: its logon's account; else
// a built-in one it names; else its parent's account and logon.
func (b *builder) account(d declaredProcess) {
	p, h := d.p, b.h
	named := h.User(d.user)
	if d.user != "" && named == nil {
		b.fail(d.field+".user", "%q is not a listed account or a built-in one", d.user)
		return
	}
	switch {
	case p.Logon != nil:
		if named != nil && named != p.Logon.User {
			b.fail(d.field+".user", "%s, but logon %q is %s's", named.Name, p.Logon.ID, p.Logon.User.Name)
		}
		p.User = p.Logon.User
	case named != nil && named.Builtin:
		p.User = named
	case named != nil && named != p.Parent.User:
		b.fail(d.field+".logon", "is required: a process running as %s runs in one of %s's logons", named.Name, named.Name)
	default:
		p.User, p.Logon = p.Parent.User, p.Parent.Logon
	}
	if p.Logon != nil && p.Logon.Shell != nil && p.Exit.IsZero() {
		p.Exit = p.Logon.End
	}
	if h.OS == Windows {
		p.Session = 0
		if p.Logon != nil {
			p.Session = p.Logon.Session
		}
	} else if p.Cwd == "" {
		p.Cwd = "/"
		if p.User != nil && !p.User.Builtin {
			p.Cwd = p.User.Home
		}
	}
}

func (b *builder) declaredOf(p *Process) *declaredProcess {
	for i := range b.declared {
		if b.declared[i].p == p {
			return &b.declared[i]
		}
	}
	return nil
}

// roles are the system processes' ids, which a process may name as its
// parent.
func (b *builder) roles() []string {
	var out []string
	for _, p := range b.h.Processes {
		if p.Kind == RoleBoot && !strings.Contains(p.ID, ".") {
			out = append(out, p.ID)
		}
	}
	return out
}

// times checks that every process ran while the machine was up, its parent
// was running when it started, and, in a logon with a shell, that it ended
// by the logoff; then puts the processes in start order, a parent before
// the children that start with it.
func (b *builder) times(in *spec.HostSpec) {
	h := b.h
	for _, d := range b.declared {
		p := d.p
		switch {
		case p.Start.Before(h.Boot):
			b.fail(d.field+".start", "%s is before the machine booted (%s)", stamp(p.Start), stamp(h.Boot))
		case p.Start.Before(p.Parent.Start):
			b.fail(d.field+".start", "%s is before its parent %s started (%s)", stamp(p.Start), p.Parent.ID, stamp(p.Parent.Start))
		case !p.Parent.Exit.IsZero() && !p.Start.Before(p.Parent.Exit):
			b.fail(d.field+".start", "%s is after its parent %s exited (%s)", stamp(p.Start), p.Parent.ID, stamp(p.Parent.Exit))
		}
		if l := p.Logon; l != nil && l.Shell != nil && !l.End.IsZero() {
			switch {
			case p.Exit.After(l.End):
				b.fail(d.field+".exit", "%s is after logon %q ends (%s), which ends its processes", stamp(p.Exit), l.ID, stamp(l.End))
			case !p.Start.Before(l.End):
				b.fail(d.field+".start", "%s is after logon %q ends (%s)", stamp(p.Start), l.ID, stamp(l.End))
			}
		}
	}
	for _, p := range h.Processes {
		for q := p.Parent; q != nil; q = q.Parent {
			p.depth++
			if p.depth > len(h.Processes) {
				break
			}
		}
	}
	slices.SortStableFunc(h.Processes, func(a, b *Process) int {
		return cmp.Or(a.Start.Compare(b.Start), cmp.Compare(a.depth, b.depth), cmp.Compare(a.order, b.order))
	})
}

// ids gives every process its process id: the one the block gives, else on
// Windows a multiple of four drawn per process from the host's key and
// redrawn while another running process holds it, and on Linux the next
// free one after the last, as the kernel hands them out.
func (b *builder) ids(in *spec.HostSpec) {
	h := b.h
	byStart := h.Processes
	field := func(p *Process) string {
		if d := b.declaredOf(p); d != nil {
			return d.field + ".pid"
		}
		return ""
	}
	linux := h.key.Derive("pid", "linux").Stream()
	next := uint32(300 + linux.IntN(600))
	for i, p := range byStart {
		inUse := map[uint32]*Process{}
		for _, o := range byStart[:i] {
			if o.Live(p.Start) {
				inUse[o.PID] = o
			}
		}
		// The ids the block gives later processes that overlap this one are
		// kept free for them.
		for _, o := range byStart[i+1:] {
			if o.PID != 0 && o.Kind == RoleScenario && overlap(o, p) {
				inUse[o.PID] = o
			}
		}
		switch {
		case p.PID != 0:
			if o := inUse[p.PID]; o != nil && o != p && slices.Contains(byStart[:i], o) {
				b.fail(field(p), "%d is %s's, which is still running at %s", p.PID, o.ID, stamp(p.Start))
			}
		case h.OS == Windows:
			lo, hi := 250, 5000
			if sp := bootSpec(p.ID); sp != nil {
				lo, hi = sp.lo, sp.hi
			}
			s := h.key.Derive("pid", p.ID).Stream()
			for tries := 0; p.PID == 0 || inUse[p.PID] != nil || p.PID%reservedIDs == 0; tries++ {
				if tries < 1000 {
					p.PID = uint32(4 * (lo + s.IntN(hi-lo)))
				} else {
					p.PID += 4
				}
			}
		default:
			for next += uint32(1 + linux.IntN(24)); inUse[next] != nil; next++ {
			}
			p.PID = next
		}
	}
	for _, p := range byStart {
		if p.Parent != nil {
			p.PPID = p.Parent.PID
		}
	}
}

// bootTime is how long after boot the scaffold has finished starting.
func bootTime(os OS) time.Duration {
	scaffold := windowsBoot
	if os == Linux {
		scaffold = linuxBoot
	}
	var d time.Duration
	for _, sp := range scaffold {
		d = max(d, sp.after)
	}
	return d
}

func bootSpec(id string) *bootProcess {
	for i := range windowsBoot {
		if windowsBoot[i].id == id {
			return &windowsBoot[i]
		}
	}
	return nil
}

// overlap reports whether two processes run at the same time.
func overlap(a, b *Process) bool {
	return (b.Exit.IsZero() || a.Start.Before(b.Exit)) && (a.Exit.IsZero() || b.Start.Before(a.Exit))
}

func baseName(p string) string { return p[strings.LastIndex(p, "/")+1:] }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
