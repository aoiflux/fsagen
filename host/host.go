// Package host is the model of the machine a scenario happens on: its name,
// accounts and volumes, the logon sessions on it and the processes that ran.
//
// compile builds one Host per run from the playbook's host block (or from
// nothing: every run has a host) and fills each artefact that refers to it
// from the model, so the artefacts of one run agree with each other. The
// model is also written beside the output as host.json, with a witness for
// every value an artefact took from it, so a checker can read the artefacts
// back with its own parsers and compare them to the model.
//
// Every value the block leaves out is drawn from the host's own random key,
// never from an operation's, so it is the same in every artefact.
package host

import (
	"fmt"
	"strings"
	"time"

	"github.com/aoiflux/fsagen/prng"
)

// OS is the operating system a host runs.
type OS string

const (
	Windows OS = "windows"
	Linux   OS = "linux"
)

// Host is the model of one machine.
type Host struct {
	OS         OS
	Name       string // as given; NetBIOS and FQDN derive from it
	Domain     string // Windows NetBIOS domain; empty for a workgroup
	DNSDomain  string
	Kernel     string // Linux kernel release
	MachineSID string // Windows: the local accounts' domain
	DomainSID  string // Windows: the domain accounts' domain, when there is a domain
	// Build is the Windows build the host runs (26100 by default); zero on
	// Linux. The boot scaffold depends on it.
	Build uint32
	Boot  time.Time

	Users     []*User
	Volumes   []*Volume  // by drive letter; see Volume
	Logons    []*Logon   // in start order
	Processes []*Process // in start order

	key     prng.Key
	users   map[string]*User // by lower-cased name
	logons  map[string]*Logon
	procs   map[string]*Process
	volumes map[byte]*Volume
}

// NetBIOS is the computer's NetBIOS name: its name in upper case, at most 15
// characters, as a shortcut's tracker block and the computer account carry it.
func (h *Host) NetBIOS() string {
	n := strings.ToUpper(h.Name)
	if len(n) > 15 {
		n = n[:15]
	}
	return n
}

// FQDN is the computer's full name, which an event log records: its name and
// its DNS suffix, or its name alone without one.
func (h *Host) FQDN() string {
	if h.DNSDomain == "" {
		return h.Name
	}
	return h.Name + "." + h.DNSDomain
}

// Workgroup is what Windows records as the domain of the computer account
// (SYSTEM in a Security event): the domain, or WORKGROUP.
func (h *Host) Workgroup() string {
	if h.Domain == "" {
		return "WORKGROUP"
	}
	return h.Domain
}

// User returns an account by name, case-insensitively.
func (h *Host) User(name string) *User { return h.users[strings.ToLower(name)] }

// Logon returns a logon session by id.
func (h *Host) Logon(id string) *Logon { return h.logons[id] }

// Process returns a process by id: a declared one, a system process by its
// role (lsass, services, systemd, ...) or a logon's (console.explorer).
func (h *Host) Process(id string) *Process { return h.procs[id] }

// Volume returns the volume of a drive letter. A drive the host block does
// not list gets a serial and a formatting time from the host's key, drawn
// per letter, and joins the model, so every artefact naming it agrees.
func (h *Host) Volume(drive byte) *Volume {
	drive = upper(drive)
	if v := h.volumes[drive]; v != nil {
		return v
	}
	v := h.drawVolume(drive)
	h.volumes[drive] = v
	h.Volumes = append(h.Volumes, v)
	sortVolumes(h.Volumes)
	return v
}

// Runs lists the processes of an image (compared case-insensitively on
// Windows) that started at or before t and that keep returns true for, in
// start order.
func (h *Host) Runs(image string, t time.Time, keep func(*Process) bool) []*Process {
	var out []*Process
	for _, p := range h.Processes {
		if p.Start.After(t) || !h.SameImage(p.Image, image) {
			continue
		}
		if keep == nil || keep(p) {
			out = append(out, p)
		}
	}
	return out
}

// SameImage reports whether two image paths name the same program: Windows
// paths compare case-insensitively.
func (h *Host) SameImage(a, b string) bool {
	if h.OS == Windows {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Logger is the process that logs an event: on Windows the kernel (System)
// audits a process creation, lsass every other security audit, the EventLog
// service's svchost its own events and services.exe the Service Control
// Manager's. It is nil for any other provider. Verified against the
// Execution element of Windows' own events: Microsoft's sample 4688 and
// 4624, and the System log of a Windows 11 machine.
func (h *Host) Logger(provider string, eventID int) *Process {
	if h.OS != Windows {
		return nil
	}
	switch provider {
	case "Microsoft-Windows-Security-Auditing":
		if eventID == 4688 {
			return h.procs[RoleSystem]
		}
		return h.procs[RoleLsass]
	case "Microsoft-Windows-Eventlog":
		return h.procs[RoleEventlog]
	case "Service Control Manager":
		return h.procs[RoleServices]
	}
	return nil
}

// Key is the host's random key, for values an artefact needs that the model
// does not hold but that must be the same wherever they appear.
func (h *Host) Key() prng.Key { return h.key }

// User is an account.
type User struct {
	Name   string
	SID    string // Windows
	Domain string // Windows: the account's domain, NT AUTHORITY for a built-in one
	UID    uint32 // Linux
	Home   string // Linux
	Shell  string // Linux
	// Builtin marks SYSTEM, LOCAL SERVICE, NETWORK SERVICE and root, which
	// every host has and whose processes run without a logon of the model.
	Builtin bool
	// LUID is, for a built-in Windows account, the logon session its
	// processes run in (0x3e7 for SYSTEM).
	LUID uint64
}

// SecurityName and SecurityDomain are how a Security event names the account:
// SYSTEM as the computer account (NAME$ in the computer's domain), every
// other account by its own name and domain.
func (u *User) SecurityName(h *Host) string {
	if u.SID == SIDSystem {
		return h.NetBIOS() + "$"
	}
	return u.Name
}

func (u *User) SecurityDomain(h *Host) string {
	if u.SID == SIDSystem {
		return h.Workgroup()
	}
	return u.Domain
}

// Volume is a Windows volume.
type Volume struct {
	Drive    byte
	Serial   uint32
	Created  time.Time
	Declared bool // listed in the host block, rather than drawn for a drive an artefact named
}

// SerialText is the serial as Windows prints it, 1A2B-3C4D.
func (v *Volume) SerialText() string {
	return fmt.Sprintf("%04X-%04X", v.Serial>>16, v.Serial&0xFFFF)
}

// Logon is a logon session.
type Logon struct {
	ID   string
	User *User
	Type string // as the host block names it: interactive, network, ssh, ...
	// LogonType is the number a Windows 4624 records; zero on Linux.
	LogonType int
	// LUID is a Windows logon session's id, which events record as a
	// LogonId.
	LUID uint64
	// Session is the Windows desktop session a desktop logon runs in (1, 2,
	// ...; -1 for one without a desktop), or the Linux audit session id.
	Session int
	Line    string // Linux: the terminal, pts/0 or tty1
	Source  string
	Start   time.Time
	End     time.Time // zero: still logged on
	// Shell is the program the user works in: explorer.exe, or the login
	// shell. A logon without a desktop or a terminal has none.
	Shell *Process
	// Leader is, on Linux, the process a login record names: the login
	// shell under sshd, login(1) on a console. Login is the process that
	// signed the user in, which audit events name: the privileged sshd, or
	// login(1).
	Leader, Login *Process
}

// Live reports whether the logon is in progress at t.
func (l *Logon) Live(t time.Time) bool {
	return !t.Before(l.Start) && (l.End.IsZero() || t.Before(l.End))
}

// Process roles.
const (
	RoleSystem   = "system" // the kernel's process, PID 4
	RoleRegistry = "registry"
	RoleSmss     = "smss"
	RoleCsrss    = "csrss"
	RoleWininit  = "wininit"
	RoleWinlogon = "winlogon"
	RoleServices = "services"
	RoleLsass    = "lsass"
	RoleEventlog = "eventlog" // the svchost.exe hosting the EventLog service
	// The svchost.exe instances hosting the DCOM launcher and the RPC
	// endpoint mapper, and each desktop session's font driver host and
	// window manager (fontdrvhost is session 0's; fontdrvhost.1, dwm.1
	// and so on a desktop session's).
	RoleDcomLaunch  = "dcomlaunch"
	RoleRpcss       = "rpcss"
	RoleFontdrvhost = "fontdrvhost"
	RoleDwm         = "dwm"
	RoleSystemd     = "systemd"
	RoleSshd        = "sshd" // the listener

	// RoleScenario marks a process the host block declared; RoleSession one
	// a logon started (explorer.exe, a login shell); RoleBoot one the
	// machine started at boot.
	RoleScenario = "scenario"
	RoleSession  = "session"
	RoleBoot     = "boot"
)

// Process is a process.
type Process struct {
	ID string
	// Kind is RoleBoot, RoleSession or RoleScenario.
	Kind string
	PID  uint32
	// Parent is the process that started this one; PPID is its process id,
	// which the process keeps after the parent exits.
	Parent      *Process
	PPID        uint32
	Image       string
	CommandLine string   // Windows
	Argv        []string // Linux
	// Cwd is the directory the process runs in.
	Cwd   string
	User  *User
	Logon *Logon // nil for a built-in account's process
	// Session is the Windows session the process runs in, -1 for none
	// (System, Registry, smss.exe).
	Session int
	Start   time.Time
	Exit    time.Time // zero: still running

	// UserSpace says a Windows process has a user address space: a PEB,
	// loaded images and an environment. System and Registry have none.
	UserSpace bool
	// Threads are a Windows process's threads, its first one first;
	// Modules the images its loader mapped, in load order (the program,
	// ntdll.dll, then its DLLs); Environment its environment block's
	// NAME=value strings in the block's order. See image.go.
	Threads     []*Thread
	Modules     []*Module
	Environment []string

	order int // declaration order, for ties in start order
	depth int // distance from a root, for ties in start order
}

// Live reports whether the process is running at t.
func (p *Process) Live(t time.Time) bool {
	return !t.Before(p.Start) && (p.Exit.IsZero() || t.Before(p.Exit))
}

// LUID is the Windows logon session the process runs in: its logon's, or
// its built-in account's.
func (p *Process) LUID() uint64 {
	if p.Logon != nil {
		return p.Logon.LUID
	}
	return p.User.LUID
}

// AuditUID and AuditSession are the login user id and session Linux's audit
// records for the process: its logon's, or unset (4294967295) for one that
// no login started.
func (p *Process) AuditUID() uint32 {
	if p.Logon != nil {
		return p.Logon.User.UID
	}
	return Unset
}

func (p *Process) AuditSession() uint32 {
	if p.Logon != nil {
		return uint32(p.Logon.Session)
	}
	return Unset
}

// Unset is the value Linux's audit records for a login user id or session a
// process does not have.
const Unset = 4294967295

// Well-known Windows security identifiers.
const (
	SIDSystem         = "S-1-5-18"
	SIDLocalService   = "S-1-5-19"
	SIDNetworkService = "S-1-5-20"
)

// Integrity is the mandatory label a 4688 records for a process: system for
// a built-in account's, medium for a user's.
func (p *Process) Integrity() string {
	if p.User.Builtin {
		return "S-1-16-16384"
	}
	return "S-1-16-8192"
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 'a' + 'A'
	}
	return b
}
