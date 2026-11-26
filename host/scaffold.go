package host

import "time"

// bootProcess is a process the machine starts at boot, as one Windows 10 or
// 11 and one Ubuntu machine list them: the scaffold every host has whether
// or not the scenario names it. Times are after boot; a PID range is in
// units of four on Windows, whose process ids are multiples of four.
type bootProcess struct {
	id, parent  string
	image, cmd  string
	argv        []string
	user        string // a built-in account
	session     int
	after, exit time.Duration // exit zero: still running
	pid         uint32        // fixed
	lo, hi      int
	// minBuild is the first Windows build that starts the process; zero
	// for every build.
	minBuild uint32
	// kernel marks a process with no user address space: no PEB, no
	// loaded images, no environment.
	kernel bool
}

const (
	sys32  = `C:\Windows\System32\`
	smssNT = `\SystemRoot\System32\smss.exe`
	// csrssArgs is csrss.exe's command line, the same in every session.
	csrssArgs = `%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16`
)

// windowsBoot is what Windows starts before anyone logs on: the kernel's
// System process and (since build 17134) Registry, the session manager,
// and for session 0 (the services' session) and session 1 (the console's)
// a copy of smss.exe that starts the session's csrss.exe and wininit.exe or
// winlogon.exe and exits. wininit.exe starts services.exe, lsass.exe and
// session 0's font driver host; winlogon.exe session 1's font driver host
// and the desktop window manager. services.exe starts the svchost.exe
// instances that host the DCOM launcher, the RPC endpoint mapper and the
// EventLog service. The font driver hosts and the window manager run as
// the virtual accounts of their session (UMFD-n, DWM-n).
var windowsBoot = []bootProcess{
	{id: RoleSystem, image: "System", user: "SYSTEM", session: -1, pid: 4, kernel: true},
	{id: RoleRegistry, parent: RoleSystem, image: "Registry", user: "SYSTEM", session: -1, after: time.Second, lo: 20, hi: 60, minBuild: 17134, kernel: true},
	{id: RoleSmss, parent: RoleSystem, image: sys32 + "smss.exe", cmd: smssNT, user: "SYSTEM", session: -1, after: 3 * time.Second, lo: 80, hi: 140},
	{id: "smss.0", parent: RoleSmss, image: sys32 + "smss.exe", cmd: smssNT, user: "SYSTEM", session: 0, after: 6 * time.Second, exit: 9 * time.Second, lo: 120, hi: 200},
	{id: RoleCsrss, parent: "smss.0", image: sys32 + "csrss.exe", cmd: csrssArgs, user: "SYSTEM", session: 0, after: 7 * time.Second, lo: 130, hi: 220},
	{id: RoleWininit, parent: "smss.0", image: sys32 + "wininit.exe", cmd: "wininit.exe", user: "SYSTEM", session: 0, after: 7 * time.Second, lo: 130, hi: 220},
	{id: "smss.1", parent: RoleSmss, image: sys32 + "smss.exe", cmd: smssNT, user: "SYSTEM", session: 1, after: 7 * time.Second, exit: 10 * time.Second, lo: 120, hi: 200},
	{id: "csrss.1", parent: "smss.1", image: sys32 + "csrss.exe", cmd: csrssArgs, user: "SYSTEM", session: 1, after: 8 * time.Second, lo: 130, hi: 220},
	{id: RoleWinlogon, parent: "smss.1", image: sys32 + "winlogon.exe", cmd: "winlogon.exe", user: "SYSTEM", session: 1, after: 8 * time.Second, lo: 130, hi: 220},
	{id: RoleServices, parent: RoleWininit, image: sys32 + "services.exe", cmd: `C:\Windows\system32\services.exe`, user: "SYSTEM", session: 0, after: 8 * time.Second, lo: 180, hi: 300},
	{id: RoleLsass, parent: RoleWininit, image: sys32 + "lsass.exe", cmd: `C:\Windows\system32\lsass.exe`, user: "SYSTEM", session: 0, after: 8 * time.Second, lo: 180, hi: 300},
	{id: RoleFontdrvhost, parent: RoleWininit, image: sys32 + "fontdrvhost.exe", cmd: fontdrvhostArgs, user: "UMFD-0", session: 0, after: 8 * time.Second, lo: 180, hi: 320},
	{id: RoleFontdrvhost + ".1", parent: RoleWinlogon, image: sys32 + "fontdrvhost.exe", cmd: fontdrvhostArgs, user: "UMFD-1", session: 1, after: 9 * time.Second, lo: 180, hi: 320},
	{id: RoleDcomLaunch, parent: RoleServices, image: sys32 + "svchost.exe", cmd: `C:\Windows\system32\svchost.exe -k DcomLaunch -p`, user: "SYSTEM", session: 0, after: 9 * time.Second, lo: 200, hi: 400},
	{id: RoleDwm + ".1", parent: RoleWinlogon, image: sys32 + "dwm.exe", cmd: dwmArgs, user: "DWM-1", session: 1, after: 9 * time.Second, lo: 250, hi: 600},
	{id: RoleRpcss, parent: RoleServices, image: sys32 + "svchost.exe", cmd: `C:\Windows\system32\svchost.exe -k RPCSS -p`, user: "NETWORK SERVICE", session: 0, after: 10 * time.Second, lo: 200, hi: 450},
	{id: RoleEventlog, parent: RoleServices, image: sys32 + "svchost.exe", cmd: `C:\Windows\system32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog`, user: "LOCAL SERVICE", session: 0, after: 11 * time.Second, lo: 250, hi: 1000},
}

const (
	fontdrvhostArgs = `"fontdrvhost.exe"`
	dwmArgs         = `"dwm.exe"`
)

// linuxBoot is what systemd starts that a login needs: the OpenSSH
// listener.
var linuxBoot = []bootProcess{
	{id: RoleSystemd, image: "/usr/lib/systemd/systemd", argv: []string{"/sbin/init"}, user: "root", session: -1, pid: 1},
	{id: RoleSshd, parent: RoleSystemd, image: "/usr/sbin/sshd", argv: []string{"/usr/sbin/sshd", "-D"}, user: "root", session: -1, after: 4 * time.Second},
}

// Windows' built-in accounts and the logon sessions their processes run in.
var windowsAccounts = []User{
	{Name: "SYSTEM", SID: SIDSystem, Domain: "NT AUTHORITY", Builtin: true, LUID: 0x3e7},
	{Name: "LOCAL SERVICE", SID: SIDLocalService, Domain: "NT AUTHORITY", Builtin: true, LUID: 0x3e5},
	{Name: "NETWORK SERVICE", SID: SIDNetworkService, Domain: "NT AUTHORITY", Builtin: true, LUID: 0x3e4},
}

// The virtual accounts each desktop session's font driver host and window
// manager run as: UMFD-n in the domain "Font Driver Host" (S-1-5-96-0-n)
// and DWM-n in "Window Manager" (S-1-5-90-0-n). Session 0 has a font
// driver host but no window manager. Windows creates each one's logon
// session when it starts the process, so its LUID is a boot-time one,
// below every interactive logon's.
var virtualAccounts = []struct{ prefix, domain, sid string }{
	{"UMFD", "Font Driver Host", "S-1-5-96-0"},
	{"DWM", "Window Manager", "S-1-5-90-0"},
}

var linuxAccounts = []User{
	{Name: "root", UID: 0, Home: "/root", Shell: "/bin/bash", Builtin: true},
}

// The logon types a Windows 4624 records, by the name the host block uses.
// Desktop ones get a session with explorer.exe.
var windowsLogonTypes = map[string]int{
	"interactive":        2,
	"network":            3,
	"batch":              4,
	"service":            5,
	"remote_interactive": 10,
	"cached_interactive": 11,
}

// WindowsLogonTypeNames and LinuxLogonTypeNames are the logon types the host
// block takes, in documentation order.
var (
	WindowsLogonTypeNames = []string{"interactive", "remote_interactive", "cached_interactive", "network", "batch", "service"}
	LinuxLogonTypeNames   = []string{"ssh", "console"}
)

func desktop(logonType int) bool { return logonType == 2 || logonType == 10 || logonType == 11 }

// Session processes, as each logon starts them. On Windows winlogon.exe
// starts userinit.exe, which starts explorer.exe and exits; a logon in a new
// session first gets that session's smss.exe, csrss.exe and winlogon.exe.
// Under sshd the privileged monitor forks the user's sshd, which starts the
// login shell; on a console login(1) does.
const (
	userinitImage = sys32 + "userinit.exe"
	explorerImage = `C:\Windows\explorer.exe`
	userinitLife  = 10 * time.Second
	smssLife      = 2 * time.Second
)
