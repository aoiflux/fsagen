package spec

// HostSpec describes the machine a scenario happens on: its name and
// accounts, its volumes, who logged on and which programs ran. fsagen builds
// one model of it per run and fills every artefact that refers to it from
// that model, so an event log, a prefetch file, a shortcut, a hive and a
// login record of the same run agree on names, ids and times.
//
// Every key is optional. Without a host block a run still has a host: a
// Windows machine whose name, volume serials and boot time come from the
// seed, with the system processes Windows starts at boot.
//
// Times are RFC 3339, or a duration from the scenario's start ("25m",
// "-2h"), as step offsets are.
type HostSpec struct {
	OS string `yaml:"os" json:"os"` // windows (default) or linux
	// Name is the computer's name: DESKTOP- and seven characters from the
	// seed by default on Windows, linux- and seven on Linux.
	Name string `yaml:"name" json:"name"`
	// Domain is the Windows domain the computer belongs to, by its NetBIOS
	// name (CORP); none means a workgroup. DNSDomain is its DNS suffix
	// (corp.example), which makes the computer's full name, the one an event
	// log records.
	Domain    string `yaml:"domain" json:"domain"`
	DNSDomain string `yaml:"dns_domain" json:"dns_domain"`
	// Kernel is the Linux kernel release a boot record names; default
	// 6.8.0-31-generic.
	Kernel string `yaml:"kernel" json:"kernel"`
	// Boot is when the machine started, at or before the scenario's start;
	// default one to eight hours before it, from the seed.
	Boot      string        `yaml:"boot" json:"boot"`
	Users     []HostUser    `yaml:"users" json:"users"`
	Volumes   []HostVolume  `yaml:"volumes" json:"volumes"`
	Logons    []HostLogon   `yaml:"logons" json:"logons"`
	Processes []HostProcess `yaml:"processes" json:"processes"`
}

// HostUser is an account. The built-in ones (SYSTEM, LOCAL SERVICE and
// NETWORK SERVICE on Windows, root on Linux) always exist and are not listed.
type HostUser struct {
	Name string `yaml:"name" json:"name"` // required
	// SID is a Windows account's security identifier; by default the
	// machine's (or, on a domain, the domain's) identifier from the seed and
	// a relative id from 1001 (local) or 1104 (domain) in the order listed.
	SID string `yaml:"sid" json:"sid"`
	// Domain is a Windows account's domain: the host's domain by default,
	// else the computer's name, which makes a local account.
	Domain string `yaml:"domain" json:"domain"`
	// UID is a Linux account's user id: 1000 onwards in the order listed by
	// default.
	UID *int `yaml:"uid" json:"uid"`
	// Home and Shell are a Linux account's home directory (/home/NAME) and
	// login shell (/bin/bash).
	Home  string `yaml:"home" json:"home"`
	Shell string `yaml:"shell" json:"shell"`
}

// HostVolume is a Windows volume, by its drive letter. A drive an artefact
// names that is not listed gets a serial and a formatting time from the
// seed, the same in every artefact of the run.
type HostVolume struct {
	Drive   string `yaml:"drive" json:"drive"`     // the letter: C
	Serial  string `yaml:"serial" json:"serial"`   // 1A2B-3C4D or 1A2B3C4D
	Created string `yaml:"created" json:"created"` // when it was formatted; default before boot, from the seed
}

// HostLogon is a logon session: an account signing in, from when to when.
type HostLogon struct {
	ID   string `yaml:"id" json:"id"`     // required; what artefacts name it by
	User string `yaml:"user" json:"user"` // a listed account; required
	// Type is how the account signed in. On Windows: interactive (the
	// default), remote_interactive, cached_interactive, network, batch or
	// service. On Linux: ssh (the default) or console.
	Type  string `yaml:"type" json:"type"`
	Start string `yaml:"start" json:"start"` // required
	End   string `yaml:"end" json:"end"`     // default: still logged on
	// Source is where a remote logon came from, an address or a name.
	Source string `yaml:"source" json:"source"`
}

// HostProcess is a program that ran. Its process id, its parent's, its
// account and its logon come from the model unless given.
type HostProcess struct {
	ID    string `yaml:"id" json:"id"`       // required; what artefacts name it by
	Image string `yaml:"image" json:"image"` // the program's path; required
	// CommandLine is a Windows process's command line: the quoted image by
	// default. Argv are a Linux process's arguments, the program first: the
	// image alone by default. Cwd is where the process ran: on Windows the
	// program's folder by default, on Linux its user's home.
	CommandLine string   `yaml:"command_line" json:"command_line"`
	Argv        []string `yaml:"argv" json:"argv"`
	Cwd         string   `yaml:"cwd" json:"cwd"`
	// Modules are the DLLs a Windows process loads, in load order, each a
	// name in System32 (USER32.dll) or a full path. The program itself and
	// ntdll.dll come first in every process and are not listed. By default
	// a program loads what Windows' own copy of it does, and any other
	// program KERNEL32.DLL and KERNELBASE.dll.
	Modules []string `yaml:"modules" json:"modules"`
	// Environment sets variables of a Windows process's environment over
	// the ones Windows gives a process of its account.
	Environment map[string]string `yaml:"environment" json:"environment"`
	// Threads is how many threads a Windows process runs: by default as
	// many as Windows' own copy of the program does, else four.
	Threads int `yaml:"threads" json:"threads"`
	// Parent is the id of the process that started this one, or of a system
	// process (services, lsass, systemd, sshd, ...). By default it is the
	// shell of the process's logon (explorer.exe, the login shell) or, with
	// no logon, services.exe or systemd.
	Parent string `yaml:"parent" json:"parent"`
	// Logon is the session the process runs in; by default its parent's.
	Logon string `yaml:"logon" json:"logon"`
	// User is the account it runs as: its logon's, else its parent's, else
	// SYSTEM or root. Without a logon only a built-in account may be named.
	User  string `yaml:"user" json:"user"`
	PID   int    `yaml:"pid" json:"pid"`     // default from the seed
	Start string `yaml:"start" json:"start"` // required
	Exit  string `yaml:"exit" json:"exit"`   // default: still running, or its logon's end
}
