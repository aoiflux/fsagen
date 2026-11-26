package host

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aoiflux/fsagen/prng"
	"github.com/aoiflux/fsagen/spec"
)

var testStart = time.Date(2026, 3, 11, 9, 0, 0, 0, time.UTC)

// at reads a host block time as compile does: RFC 3339, or a duration from
// the start.
func at(v string) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		return testStart.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor a duration", v)
	}
	return t, nil
}

func build(t *testing.T, in *spec.HostSpec, seed int64) *Host {
	t.Helper()
	h, problems := Build(in, testStart, prng.Root(seed).Derive("host"), at, 0)
	if len(problems) > 0 {
		t.Fatalf("Build: %v", problems)
	}
	return h
}

func windowsBlock() *spec.HostSpec {
	return &spec.HostSpec{
		Name: "WS-0417", Domain: "CORP", DNSDomain: "corp.example",
		Users: []spec.HostUser{{Name: "clerk"}, {Name: "operator"}, {Name: "helper", Domain: "WS-0417"}},
		Logons: []spec.HostLogon{
			{ID: "console", User: "clerk", Start: "2m"},
			{ID: "rdp", User: "operator", Type: "remote_interactive", Source: "192.0.2.10", Start: "10m", End: "50m"},
			{ID: "share", User: "operator", Type: "network", Start: "12m", End: "13m"},
		},
		Processes: []spec.HostProcess{
			{ID: "viewer", Image: `C:\Users\clerk\Downloads\InvoiceViewer.exe`, Logon: "console", Start: "10m", Exit: "25m"},
			{ID: "shell", Image: `C:\Windows\System32\cmd.exe`, CommandLine: "cmd.exe /c whoami", Parent: "viewer", Start: "11m", Exit: "11m5s"},
			{ID: "tool", Image: `C:\Windows\System32\net.exe`, Logon: "rdp", Start: "20m", Exit: "21m"},
			{ID: "task", Image: `C:\Windows\System32\schtasks.exe`, User: "SYSTEM", Start: "30m"},
		},
	}
}

func linuxBlock() *spec.HostSpec {
	return &spec.HostSpec{
		OS: "linux", Name: "web-01", Boot: "-3h",
		Users: []spec.HostUser{{Name: "operator"}, {Name: "admin", UID: new(1001)}, {Name: "backup"}},
		Logons: []spec.HostLogon{
			{ID: "ssh-a", User: "operator", Source: "203.0.113.45", Start: "5m", End: "40m"},
			{ID: "ssh-b", User: "admin", Source: "203.0.113.46", Start: "10m", End: "20m"},
			{ID: "tty", User: "backup", Type: "console", Start: "15m"},
		},
		Processes: []spec.HostProcess{
			{ID: "recon", Image: "/usr/bin/id", Logon: "ssh-a", Start: "6m", Exit: "6m1s"},
			{ID: "fetch", Image: "/usr/bin/curl", Argv: []string{"curl", "-sO", "http://203.0.113.45/x"}, Logon: "ssh-a", Start: "8m", Exit: "8m3s"},
			{ID: "child", Image: "/usr/bin/sleep", Parent: "fetch", Start: "8m1s", Exit: "8m2s"},
			{ID: "cron", Image: "/usr/sbin/cron", Start: "1m"},
		},
	}
}

func TestBuildDefaultHost(t *testing.T) {
	h := build(t, nil, 1)
	if h.OS != Windows || !strings.HasPrefix(h.Name, "DESKTOP-") || len(h.Name) != len("DESKTOP-")+7 {
		t.Errorf("default host: %s %q", h.OS, h.Name)
	}
	if h.FQDN() != h.Name || h.Workgroup() != "WORKGROUP" {
		t.Errorf("FQDN %q, workgroup %q", h.FQDN(), h.Workgroup())
	}
	if len(h.Processes) != len(windowsBoot) || len(h.Logons) != 0 {
		t.Errorf("default host has %d processes and %d logons, want the %d of the boot scaffold and none", len(h.Processes), len(h.Logons), len(windowsBoot))
	}
	if !h.Boot.Before(testStart.Add(-time.Hour+time.Second)) || h.Boot.Before(testStart.Add(-8*time.Hour)) {
		t.Errorf("boot %s is not one to eight hours before the start", h.Boot)
	}
	for _, c := range []struct {
		provider string
		id       int
		want     string
	}{
		{"Microsoft-Windows-Security-Auditing", 4688, RoleSystem},
		{"Microsoft-Windows-Security-Auditing", 4624, RoleLsass},
		{"Microsoft-Windows-Eventlog", 1102, RoleEventlog},
		{"Service Control Manager", 7045, RoleServices},
	} {
		if p := h.Logger(c.provider, c.id); p == nil || p.ID != c.want {
			t.Errorf("Logger(%s, %d) = %v, want %s", c.provider, c.id, p, c.want)
		}
	}
	if p := h.Logger("Some-Other-Provider", 1); p != nil {
		t.Errorf("Logger for an unknown provider = %s, want none", p.ID)
	}
	if h.Process(RoleSystem).PID != 4 {
		t.Errorf("System has the id %d", h.Process(RoleSystem).PID)
	}
	// A drive no block lists is drawn once and joins the model.
	c := h.Volume('c')
	if c != h.Volume('C') || len(h.Volumes) != 1 || c.Declared {
		t.Errorf("Volume(c) drawn twice or declared: %+v, %d volumes", c, len(h.Volumes))
	}
	if !c.Created.Before(h.Boot) {
		t.Errorf("C: formatted %s, after boot %s", c.Created, h.Boot)
	}
}

func TestBuildWindows(t *testing.T) {
	h := build(t, windowsBlock(), 1)
	if h.NetBIOS() != "WS-0417" || h.FQDN() != "WS-0417.corp.example" || h.Workgroup() != "CORP" {
		t.Errorf("names: %q %q %q", h.NetBIOS(), h.FQDN(), h.Workgroup())
	}
	clerk, helper := h.User("CLERK"), h.User("helper")
	if clerk.SID != h.DomainSID+"-1104" || clerk.Domain != "CORP" || h.User("operator").SID != h.DomainSID+"-1105" {
		t.Errorf("domain accounts: clerk %s (%s), operator %s", clerk.SID, clerk.Domain, h.User("operator").SID)
	}
	if helper.SID != h.MachineSID+"-1001" {
		t.Errorf("local account helper has %s, want %s-1001", helper.SID, h.MachineSID)
	}
	if sys := h.User("SYSTEM"); sys.SecurityName(h) != "WS-0417$" || sys.SecurityDomain(h) != "CORP" {
		t.Errorf("SYSTEM in a Security event: %s\\%s", sys.SecurityDomain(h), sys.SecurityName(h))
	}

	console, rdp, share := h.Logon("console"), h.Logon("rdp"), h.Logon("share")
	if console.LogonType != 2 || rdp.LogonType != 10 || share.LogonType != 3 {
		t.Errorf("logon types %d %d %d", console.LogonType, rdp.LogonType, share.LogonType)
	}
	if !(console.LUID < rdp.LUID && rdp.LUID < share.LUID) {
		t.Errorf("LUIDs not increasing in start order: %#x %#x %#x", console.LUID, rdp.LUID, share.LUID)
	}
	if console.Session != 1 || rdp.Session != 2 || share.Session != 0 || share.Shell != nil {
		t.Errorf("sessions %d %d %d, share shell %v", console.Session, rdp.Session, share.Session, share.Shell)
	}

	// A desktop logon's chain: winlogon, userinit, explorer; a second
	// session gets its own smss, csrss and winlogon.
	chain := func(id string) []string {
		var out []string
		for p := h.Process(id); p != nil; p = p.Parent {
			out = append(out, p.ID)
		}
		return out
	}
	if got, want := chain("shell"), []string{"shell", "viewer", "console.explorer", "console.userinit", RoleWinlogon, RoleSmss + ".1", RoleSmss, RoleSystem}; !slices.Equal(got, want) {
		t.Errorf("shell's ancestors %v, want %v", got, want)
	}
	if got, want := chain("tool"), []string{"tool", "rdp.explorer", "rdp.userinit", "rdp.winlogon", "rdp.smss", RoleSmss, RoleSystem}; !slices.Equal(got, want) {
		t.Errorf("tool's ancestors %v, want %v", got, want)
	}
	if h.Process("rdp.explorer").Exit != rdp.End || h.Process("tool").Session != 2 {
		t.Errorf("rdp explorer exits %s (logon ends %s); tool in session %d", h.Process("rdp.explorer").Exit, rdp.End, h.Process("tool").Session)
	}

	shell, viewer, task := h.Process("shell"), h.Process("viewer"), h.Process("task")
	if shell.PPID != viewer.PID || shell.User != clerk || shell.Logon != console || shell.LUID() != console.LUID {
		t.Errorf("shell inherits badly: ppid %d (viewer %d), user %s, logon %v", shell.PPID, viewer.PID, shell.User.Name, shell.Logon)
	}
	if shell.CommandLine != "cmd.exe /c whoami" || viewer.CommandLine != `"C:\Users\clerk\Downloads\InvoiceViewer.exe"` {
		t.Errorf("command lines %q %q", shell.CommandLine, viewer.CommandLine)
	}
	if task.Parent.ID != RoleServices || task.User.Name != "SYSTEM" || task.Logon != nil || task.Session != 0 || task.LUID() != 0x3e7 || task.Integrity() != "S-1-16-16384" {
		t.Errorf("task: parent %s, user %s, logon %v, session %d, luid %#x, %s", task.Parent.ID, task.User.Name, task.Logon, task.Session, task.LUID(), task.Integrity())
	}
	if viewer.Integrity() != "S-1-16-8192" {
		t.Errorf("viewer integrity %s", viewer.Integrity())
	}
	if runs := h.Runs(`c:\users\CLERK\downloads\invoiceviewer.EXE`, testStart.Add(time.Hour), nil); len(runs) != 1 || runs[0] != viewer {
		t.Errorf("Runs found %v", runs)
	}
	for i := 1; i < len(h.Processes); i++ {
		if h.Processes[i].Start.Before(h.Processes[i-1].Start) {
			t.Fatalf("processes out of start order at %s", h.Processes[i].ID)
		}
	}
}

func TestBuildLinux(t *testing.T) {
	h := build(t, linuxBlock(), 1)
	if h.Kernel != DefaultKernel || !h.Boot.Equal(testStart.Add(-3*time.Hour)) || h.FQDN() != "web-01" {
		t.Errorf("identity: %s %s %s", h.Kernel, h.Boot, h.FQDN())
	}
	if h.User("operator").UID != 1000 || h.User("admin").UID != 1001 || h.User("backup").UID != 1002 || h.User("root").UID != 0 {
		t.Errorf("uids %d %d %d", h.User("operator").UID, h.User("admin").UID, h.User("backup").UID)
	}
	a, b, tty := h.Logon("ssh-a"), h.Logon("ssh-b"), h.Logon("tty")
	if a.Line != "pts/0" || b.Line != "pts/1" || tty.Line != "tty1" {
		t.Errorf("lines %s %s %s", a.Line, b.Line, tty.Line)
	}
	if !(a.Session < b.Session && b.Session < tty.Session) {
		t.Errorf("audit sessions not increasing: %d %d %d", a.Session, b.Session, tty.Session)
	}
	if a.Leader != a.Shell || a.Login.ID != "ssh-a.sshd" || a.Login.User.Name != "root" || a.Login.Parent.ID != RoleSshd {
		t.Errorf("ssh logon processes: leader %v shell %v login %v", a.Leader, a.Shell, a.Login)
	}
	if tty.Leader != tty.Login || tty.Login.Image != "/usr/bin/login" || tty.Login.Parent.ID != RoleSystemd {
		t.Errorf("console logon processes: leader %v login %v", tty.Leader, tty.Login)
	}
	recon, fetch, child, cron := h.Process("recon"), h.Process("fetch"), h.Process("child"), h.Process("cron")
	if recon.Parent != a.Shell || recon.Cwd != "/home/operator" || !slices.Equal(recon.Argv, []string{"/usr/bin/id"}) {
		t.Errorf("recon: parent %v cwd %s argv %v", recon.Parent, recon.Cwd, recon.Argv)
	}
	if recon.AuditUID() != 1000 || recon.AuditSession() != uint32(a.Session) {
		t.Errorf("recon audit ids %d %d", recon.AuditUID(), recon.AuditSession())
	}
	if child.Logon != a || child.PPID != fetch.PID || child.User.Name != "operator" {
		t.Errorf("child inherits badly: logon %v ppid %d user %s", child.Logon, child.PPID, child.User.Name)
	}
	if cron.Parent.ID != RoleSystemd || cron.User.Name != "root" || cron.AuditUID() != Unset || cron.AuditSession() != Unset || cron.Cwd != "/" {
		t.Errorf("cron: parent %s user %s auid %d ses %d cwd %s", cron.Parent.ID, cron.User.Name, cron.AuditUID(), cron.AuditSession(), cron.Cwd)
	}
	// Linux hands out process ids in increasing order.
	for i := 1; i < len(h.Processes); i++ {
		if p, q := h.Processes[i-1], h.Processes[i]; q.PID <= p.PID {
			t.Errorf("%s has %d after %s's %d", q.ID, q.PID, p.ID, p.PID)
		}
	}
	if h.Logger("Microsoft-Windows-Security-Auditing", 4688) != nil {
		t.Error("a Linux host has a Windows event logger")
	}
}

func TestBuildDeterministic(t *testing.T) {
	for _, block := range []func() *spec.HostSpec{windowsBlock, linuxBlock, func() *spec.HostSpec { return nil }} {
		one := build(t, block(), 7).Truth(nil).Bytes()
		two := build(t, block(), 7).Truth(nil).Bytes()
		other := build(t, block(), 8).Truth(nil).Bytes()
		if !bytes.Equal(one, two) {
			t.Error("the same seed built two different models")
		}
		if bytes.Equal(one, other) {
			t.Error("two seeds built the same model")
		}
	}
}

func TestBuildGivenIDs(t *testing.T) {
	in := windowsBlock()
	in.Processes[0].PID = 4444
	in.Volumes = []spec.HostVolume{{Drive: "c:", Serial: "1A2B-3C4D", Created: "-400h"}}
	h := build(t, in, 1)
	if h.Process("viewer").PID != 4444 || h.Process("shell").PPID != 4444 {
		t.Errorf("given pid: %d, child's ppid %d", h.Process("viewer").PID, h.Process("shell").PPID)
	}
	c := h.Volume('C')
	if !c.Declared || c.SerialText() != "1A2B-3C4D" || !c.Created.Equal(testStart.Add(-400*time.Hour)) {
		t.Errorf("declared volume %+v", c)
	}
}

// TestBuildProblems gives Build one mistake at a time and checks it names
// the key and says what is wrong.
func TestBuildProblems(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*spec.HostSpec)
		field  string
		substr string
	}{
		{"unknown os", func(s *spec.HostSpec) { s.OS = "plan9" }, "os", "want windows or linux"},
		{"bad name", func(s *spec.HostSpec) { s.Name = "ws_01" }, "name", "not a host name"},
		{"long domain", func(s *spec.HostSpec) { s.Domain = "ABCDEFGHIJKLMNOP" }, "domain", "NetBIOS domain"},
		{"bad dns", func(s *spec.HostSpec) { s.DNSDomain = "corp..example" }, "dns_domain", "not a DNS name"},
		{"windows kernel", func(s *spec.HostSpec) { s.Kernel = "6.8" }, "kernel", "Linux host"},
		{"boot after start", func(s *spec.HostSpec) { s.Boot = "1h" }, "boot", "after the scenario starts"},
		{"bad boot", func(s *spec.HostSpec) { s.Boot = "yesterday" }, "boot", "neither"},
		{"user without name", func(s *spec.HostSpec) { s.Users[1].Name = " " }, "users[1].name", "is required"},
		{"built-in user", func(s *spec.HostSpec) { s.Users[0].Name = "system" }, "users[0].name", "built-in"},
		{"user twice", func(s *spec.HostSpec) { s.Users[1].Name = "Clerk" }, "users[1].name", "listed twice"},
		{"windows uid", func(s *spec.HostSpec) { s.Users[0].UID = new(1000) }, "users[0].uid", "Linux account"},
		{"bad sid", func(s *spec.HostSpec) { s.Users[0].SID = "S-x" }, "users[0].sid", ""},
		{"sid twice", func(s *spec.HostSpec) { s.Users[0].SID, s.Users[1].SID = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001" }, "users[1].sid", "clerk's too"},
		{"bad drive", func(s *spec.HostSpec) { s.Volumes = []spec.HostVolume{{Drive: "CD"}} }, "volumes[0].drive", "not a drive letter"},
		{"drive twice", func(s *spec.HostSpec) { s.Volumes = []spec.HostVolume{{Drive: "C"}, {Drive: "c:"}} }, "volumes[1].drive", "listed twice"},
		{"bad serial", func(s *spec.HostSpec) { s.Volumes = []spec.HostVolume{{Drive: "C", Serial: "xyz"}} }, "volumes[0].serial", ""},
		{"bad logon id", func(s *spec.HostSpec) { s.Logons[0].ID = "1st" }, "logons[0].id", "not an id"},
		{"logon twice", func(s *spec.HostSpec) { s.Logons[1].ID = "console" }, "logons[1].id", "listed twice"},
		{"logon without user", func(s *spec.HostSpec) { s.Logons[0].User = "" }, "logons[0].user", "is required"},
		{"logon unknown user", func(s *spec.HostSpec) { s.Logons[0].User = "nobody" }, "logons[0].user", "not a listed account"},
		{"logon built-in user", func(s *spec.HostSpec) { s.Logons[0].User = "SYSTEM" }, "logons[0].user", "built-in"},
		{"logon type", func(s *spec.HostSpec) { s.Logons[0].Type = "ssh" }, "logons[0].type", "want one of"},
		{"logon without start", func(s *spec.HostSpec) { s.Logons[0].Start = "" }, "logons[0].start", "is required"},
		{"logon at boot", func(s *spec.HostSpec) { s.Boot, s.Logons[0].Start = "-1h", "-1h" }, "logons[0].start", "after boot"},
		{"logon ends first", func(s *spec.HostSpec) { s.Logons[1].End = "5m" }, "logons[1].end", "before the logon starts"},
		{"logon source", func(s *spec.HostSpec) { s.Logons[1].Source = "a b" }, "logons[1].source", "not an address"},
		{"process id", func(s *spec.HostSpec) { s.Processes[0].ID = "" }, "processes[0].id", "not an id"},
		{"process twice", func(s *spec.HostSpec) { s.Processes[1].ID = "viewer" }, "processes[1].id", "listed twice"},
		{"process named as a role", func(s *spec.HostSpec) { s.Processes[0].ID = RoleLsass }, "processes[0].id", "system process"},
		{"process without image", func(s *spec.HostSpec) { s.Processes[0].Image = "" }, "processes[0].image", "is required"},
		{"process argv on windows", func(s *spec.HostSpec) { s.Processes[0].Argv = []string{"x"} }, "processes[0].argv", "Linux process"},
		{"windows pid", func(s *spec.HostSpec) { s.Processes[0].PID = 1001 }, "processes[0].pid", "multiple of four"},
		{"reserved pid", func(s *spec.HostSpec) { s.Processes[0].PID = 2048 }, "processes[0].pid", "multiple of 1024"},
		{"process without start", func(s *spec.HostSpec) { s.Processes[0].Start = "" }, "processes[0].start", "is required"},
		{"process exits first", func(s *spec.HostSpec) { s.Processes[0].Exit = "9m" }, "processes[0].exit", "before the process starts"},
		{"unknown parent", func(s *spec.HostSpec) { s.Processes[1].Parent = "ghost" }, "processes[1].parent", "not a listed process"},
		{"unknown logon", func(s *spec.HostSpec) { s.Processes[0].Logon = "ghost" }, "processes[0].logon", "not a listed logon"},
		{"cycle", func(s *spec.HostSpec) { s.Processes[0].Logon, s.Processes[0].Parent = "", "shell" }, "processes[0].parent", "own ancestor"},
		{"logon without shell", func(s *spec.HostSpec) { s.Processes[0].Logon = "share" }, "processes[0].parent", "no shell"},
		{"unknown user", func(s *spec.HostSpec) { s.Processes[3].User = "ghost" }, "processes[3].user", "not a listed account"},
		{"user against logon", func(s *spec.HostSpec) { s.Processes[0].User = "operator" }, "processes[0].user", "clerk's"},
		{"user without logon", func(s *spec.HostSpec) { s.Processes[3].User = "clerk" }, "processes[3].logon", "is required"},
		{"before boot", func(s *spec.HostSpec) { s.Processes[3].Start = "-10h" }, "processes[3].start", "before the machine booted"},
		{"before parent", func(s *spec.HostSpec) { s.Processes[1].Start = "9m" }, "processes[1].start", "before its parent viewer started"},
		{"after parent", func(s *spec.HostSpec) { s.Processes[1].Start, s.Processes[1].Exit = "26m", "27m" }, "processes[1].start", "after its parent viewer exited"},
		{"outlives logon", func(s *spec.HostSpec) { s.Processes[2].Exit = "55m" }, "processes[2].exit", "after logon \"rdp\" ends"},
		{"after logon", func(s *spec.HostSpec) { s.Processes[2].Start, s.Processes[2].Exit = "50m", "51m" }, "processes[2].start", "after its parent rdp.explorer exited"},
		{"pid clash", func(s *spec.HostSpec) { s.Processes[0].PID, s.Processes[1].PID = 4444, 4444 }, "processes[1].pid", "viewer's"},
		{"bad cwd", func(s *spec.HostSpec) { s.Processes[0].Cwd = "Users" }, "processes[0].cwd", ""},
		{"too many threads", func(s *spec.HostSpec) { s.Processes[0].Threads = MaxThreads + 1 }, "processes[0].threads", "not a thread count"},
		{"negative threads", func(s *spec.HostSpec) { s.Processes[0].Threads = -1 }, "processes[0].threads", "not a thread count"},
		{"ntdll listed", func(s *spec.HostSpec) { s.Processes[0].Modules = []string{"NTDLL.DLL"} }, "processes[0].modules[0]", "every process"},
		{"module twice", func(s *spec.HostSpec) {
			s.Processes[0].Modules = []string{"USER32.dll", `C:\Windows\System32\user32.dll`}
		}, "processes[0].modules[1]", "listed twice"},
		{"module is the program", func(s *spec.HostSpec) { s.Processes[0].Modules = []string{s.Processes[0].Image} }, "processes[0].modules[0]", "program itself"},
		{"empty module", func(s *spec.HostSpec) { s.Processes[0].Modules = []string{" "} }, "processes[0].modules[0]", ""},
		{"bad module path", func(s *spec.HostSpec) { s.Processes[0].Modules = []string{`C:\a|b.dll`} }, "processes[0].modules[0]", ""},
		{"variable with =", func(s *spec.HostSpec) { s.Processes[0].Environment = map[string]string{"A=B": "c"} }, "processes[0].environment", "not a variable name"},
		{"variable twice", func(s *spec.HostSpec) { s.Processes[0].Environment = map[string]string{"Path": "a", "PATH": "b"} }, "processes[0].environment", "one variable"},
		{"variable with NUL", func(s *spec.HostSpec) { s.Processes[0].Environment = map[string]string{"A": "b\x00c"} }, "processes[0].environment.A", "NUL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := windowsBlock()
			c.edit(in)
			assertProblem(t, in, c.field, c.substr)
		})
	}

	linux := []struct {
		name   string
		edit   func(*spec.HostSpec)
		field  string
		substr string
	}{
		{"linux domain", func(s *spec.HostSpec) { s.Domain = "CORP" }, "domain", "Windows host"},
		{"bad kernel", func(s *spec.HostSpec) { s.Kernel = "6.8 generic" }, "kernel", "not a kernel release"},
		{"linux sid", func(s *spec.HostSpec) { s.Users[0].SID = "S-1-5-18" }, "users[0].sid", "Windows account"},
		{"uid zero", func(s *spec.HostSpec) { s.Users[0].UID = new(0) }, "users[0].uid", "not a user id"},
		{"uid twice", func(s *spec.HostSpec) { s.Users[2].UID = new(1001) }, "users[2].uid", "admin's too"},
		{"relative home", func(s *spec.HostSpec) { s.Users[0].Home = "home/op" }, "users[0].home", "not an absolute path"},
		{"linux volumes", func(s *spec.HostSpec) { s.Volumes = []spec.HostVolume{{Drive: "C"}} }, "volumes", "Linux host has none"},
		{"linux logon type", func(s *spec.HostSpec) { s.Logons[0].Type = "interactive" }, "logons[0].type", "want one of"},
		{"two consoles", func(s *spec.HostSpec) { s.Logons[1].Type = "console"; s.Logons[2].Start = "12m" }, "logons[2].start", "tty1"},
		{"relative image", func(s *spec.HostSpec) { s.Processes[0].Image = "usr/bin/id" }, "processes[0].image", "not an absolute path"},
		{"command line on linux", func(s *spec.HostSpec) { s.Processes[0].CommandLine = "id" }, "processes[0].command_line", "Windows process"},
		{"relative cwd", func(s *spec.HostSpec) { s.Processes[0].Cwd = "tmp" }, "processes[0].cwd", "not an absolute path"},
		{"linux pid", func(s *spec.HostSpec) { s.Processes[0].PID = 1 }, "processes[0].pid", "not a Linux process id"},
		{"linux modules", func(s *spec.HostSpec) { s.Processes[0].Modules = []string{"libc.so.6"} }, "processes[0].modules", "Windows process"},
		{"linux environment", func(s *spec.HostSpec) { s.Processes[0].Environment = map[string]string{"A": "b"} }, "processes[0].environment", "Windows process"},
		{"linux threads", func(s *spec.HostSpec) { s.Processes[0].Threads = 2 }, "processes[0].threads", "Windows process"},
	}
	for _, c := range linux {
		t.Run(c.name, func(t *testing.T) {
			in := linuxBlock()
			c.edit(in)
			assertProblem(t, in, c.field, c.substr)
		})
	}
}

func assertProblem(t *testing.T, in *spec.HostSpec, field, substr string) {
	t.Helper()
	h, problems := Build(in, testStart, prng.Root(1).Derive("host"), at, 0)
	if h != nil {
		t.Fatal("Build returned a host with problems")
	}
	for _, p := range problems {
		if p.Field == field && strings.Contains(p.Msg, substr) {
			return
		}
	}
	t.Errorf("no problem at %s saying %q; got %v", field, substr, problems)
}

// TestCheckNoticesEachInvariant breaks one invariant of a sound model at a
// time and checks that Check reports it: proof that each check works.
func TestCheckNoticesEachInvariant(t *testing.T) {
	type mutation struct {
		name   string
		linux  bool
		edit   func(*Host)
		substr string
	}
	before := func(h *Host) time.Time { return h.Boot.Add(-time.Minute) }
	cases := []mutation{
		{"account twice", false, func(h *Host) { u := *h.User("clerk"); u.SID += "9"; h.Users = append(h.Users, &u) }, "account clerk is listed twice"},
		{"sid twice", false, func(h *Host) { h.User("operator").SID = h.User("clerk").SID }, "two accounts have the SID"},
		{"uid twice", true, func(h *Host) { h.User("admin").UID = 1000 }, "two accounts have the uid 1000"},
		{"drive twice", false, func(h *Host) { v := *h.Volume('C'); h.Volumes = append(h.Volumes, &v) }, "drive C: has two volumes"},
		{"logon without account", false, func(h *Host) { h.Logon("share").User = h.User("SYSTEM") }, "logon share has no account of its own"},
		{"logon before boot", false, func(h *Host) { h.Logon("share").Start = before(h) }, "logon share starts before boot"},
		{"logon ends first", false, func(h *Host) { l := h.Logon("share"); l.End = l.Start.Add(-time.Second) }, "logon share ends before it starts"},
		{"luid shared", false, func(h *Host) { h.Logon("share").LUID = h.Logon("rdp").LUID }, "share the LUID"},
		{"luid reused", false, func(h *Host) {
			h.Logon("share").LUID = h.Logon("console").LUID
			h.Logon("share").Start = h.Boot.Add(time.Minute)
		}, "share the LUID"},
		{"desktop shared", false, func(h *Host) { h.Logon("rdp").Session = 1 }, "share desktop session 1"},
		{"audit session shared", true, func(h *Host) { h.Logon("ssh-b").Session = h.Logon("ssh-a").Session }, "share audit session"},
		{"terminal shared", true, func(h *Host) { h.Logon("ssh-b").Line = "pts/0" }, "share the terminal pts/0"},
		{"process before boot", false, func(h *Host) { h.Process("task").Start = before(h) }, "process task starts before boot"},
		{"process exits first", false, func(h *Host) { p := h.Process("task"); p.Exit = p.Start.Add(-time.Second) }, "process task exits before it starts"},
		{"pid not by four", false, func(h *Host) { h.Process("task").PID = 1001 }, "not a multiple of four"},
		{"pid zero", false, func(h *Host) { h.Process("task").PID = 0 }, "not a multiple of four"},
		{"no account", false, func(h *Host) { h.Process("task").User = nil }, "process task runs as no account"},
		{"account against logon", false, func(h *Host) { h.Process("viewer").User = h.User("operator") }, "process viewer runs as operator in clerk's logon console"},
		{"no logon", false, func(h *Host) { h.Process("viewer").Logon = nil }, "process viewer runs as clerk without a logon"},
		{"outlives logon", false, func(h *Host) { p := h.Process("tool"); p.Exit = h.Logon("rdp").End.Add(time.Second) }, "process tool outlives logon rdp"},
		{"runs on after logoff", true, func(h *Host) { h.Process("recon").Exit = time.Time{} }, "process recon outlives logon ssh-a"},
		{"ppid", false, func(h *Host) { h.Process("shell").PPID += 4 }, "process shell records the parent id"},
		{"before parent", false, func(h *Host) { p := h.Process("shell"); p.Start = p.Parent.Start.Add(-time.Second) }, "process shell starts before its parent viewer"},
		{"after parent", false, func(h *Host) {
			p := h.Process("shell")
			p.Start, p.Exit = p.Parent.Exit, p.Parent.Exit.Add(time.Second)
		}, "process shell starts after its parent viewer exited"},
		{"cycle", false, func(h *Host) {
			v, s := h.Process("viewer"), h.Process("shell")
			v.Parent, v.PPID = s, s.PID
		}, "is its own ancestor"},
		{"pid clash", false, func(h *Host) { h.Process("tool").PID = h.Process("viewer").PID }, "both hold the id"},
		{"linux pid clash", true, func(h *Host) { h.Process("fetch").PID = h.Logon("ssh-a").Shell.PID }, "both hold the id"},
		{"no thread", false, func(h *Host) { h.Process("task").Threads = nil }, "process task has no thread"},
		{"tid not by four", false, func(h *Host) { h.Process("task").Threads[0].TID = 1001 }, "not a multiple of four"},
		{"reserved tid", false, func(h *Host) { h.Process("task").Threads[0].TID = 3072 }, "a multiple of 1024"},
		{"reserved pid", false, func(h *Host) { h.Process("task").PID = 4096 }, "a multiple of 1024"},
		{"thread before process", false, func(h *Host) { p := h.Process("task"); p.Threads[1].Start = p.Start.Add(-time.Second) }, "starting before it"},
		{"thread after exit", false, func(h *Host) { p := h.Process("tool"); p.Threads[1].Start = p.Exit }, "starting after it exited"},
		{"tid is a running pid", false, func(h *Host) { h.Process("task").Threads[1].TID = h.Process(RoleLsass).PID }, "both hold the id"},
		{"tid twice", false, func(h *Host) {
			h.Process("task").Threads[1].TID = h.Process(RoleServices).Threads[0].TID
		}, "both hold the id"},
		{"kernel process with images", false, func(h *Host) { h.Process(RoleSystem).Modules = h.Process("task").Modules }, "no user space but has images"},
		{"program not first", false, func(h *Host) { m := h.Process("task").Modules; m[0], m[2] = m[2], m[0] }, "not its program"},
		{"ntdll not second", false, func(h *Host) { m := h.Process("task").Modules; m[1], m[2] = m[2], m[1] }, "not ntdll.dll"},
		{"too few images", false, func(h *Host) { p := h.Process("task"); p.Modules = p.Modules[:1] }, "fewer than two images"},
		{"image twice", false, func(h *Host) { p := h.Process("task"); p.Modules = append(p.Modules, p.Modules[2]) }, `KERNEL32.DLL twice`},
		{"image size", false, func(h *Host) { h.Process("task").Modules[2].Size = 0x1234 }, "not whole pages"},
		{"environment string", false, func(h *Host) { p := h.Process("task"); p.Environment = append(p.Environment, "=C:") }, "not NAME=value"},
		{"no cwd", false, func(h *Host) { h.Process("task").Cwd = "" }, "no current directory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			block := windowsBlock
			if c.linux {
				block = linuxBlock
			}
			h := build(t, block(), 1)
			if h.Volume('C') == nil {
				t.Fatal("no C:")
			}
			if v := h.Check(); len(v) > 0 {
				t.Fatalf("sound model breaks invariants: %v", v)
			}
			c.edit(h)
			got := h.Check()
			for _, v := range got {
				if strings.Contains(v, c.substr) {
					return
				}
			}
			t.Errorf("Check missed %q; got %v", c.substr, got)
		})
	}
}

// The scaffold depends on the build: Registry starts from build 17134 on,
// so a 14393 host has none. Every Windows host has more than ten processes
// running once it has booted (MemProcFS refuses a kernel with fewer).
func TestBuildScaffoldByBuild(t *testing.T) {
	for _, c := range []struct {
		build, want uint32
		registry    bool
	}{{0, DefaultBuild, true}, {26100, 26100, true}, {17134, 17134, true}, {14393, 14393, false}} {
		h, problems := Build(nil, testStart, prng.Root(1).Derive("host"), at, c.build)
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		if h.Build != c.want {
			t.Errorf("build %d: host build %d", c.build, h.Build)
		}
		if got := h.Process(RoleRegistry) != nil; got != c.registry {
			t.Errorf("build %d: Registry %v, want %v", c.build, got, c.registry)
		}
		live := 0
		for _, p := range h.Processes {
			if p.Live(h.Boot.Add(time.Minute)) {
				live++
			}
		}
		if live <= 10 {
			t.Errorf("build %d: %d processes running after boot, want more than ten", c.build, live)
		}
	}
	h, problems := Build(linuxBlock(), testStart, prng.Root(1).Derive("host"), at, 14393)
	if len(problems) > 0 || h.Build != 0 || len(h.Process(RoleSshd).Threads) != 0 {
		t.Errorf("a Linux host takes a Windows build or threads: %v", problems)
	}
}

// Each Windows process holds threads, and one with user space its images,
// environment and current directory: the defaults by program, or what the
// block gives. Each desktop session has its own virtual accounts.
func TestBuildProcessData(t *testing.T) {
	in := windowsBlock()
	in.Processes[3].Modules = []string{"USER32.dll", `C:\Program Files\Agent\hook.dll`}
	in.Processes[3].Environment = map[string]string{"path": `C:\Tools`, "AGENT_MODE": "quiet"}
	in.Processes[3].Threads = 2
	in.Processes[3].Cwd = `C:\Tools`
	h := build(t, in, 1)

	sys, lsass, task, viewer := h.Process(RoleSystem), h.Process(RoleLsass), h.Process("task"), h.Process("viewer")
	if sys.UserSpace || len(sys.Modules) > 0 || len(sys.Threads) != defaultThreads["system"] {
		t.Errorf("System: user space %v, %d images, %d threads", sys.UserSpace, len(sys.Modules), len(sys.Threads))
	}
	paths := func(p *Process) []string {
		var out []string
		for _, m := range p.Modules {
			out = append(out, m.Path)
		}
		return out
	}
	if got, want := paths(task), []string{`C:\Windows\System32\schtasks.exe`, `C:\Windows\System32\ntdll.dll`, `C:\Windows\System32\USER32.dll`, `C:\Program Files\Agent\hook.dll`}; !slices.Equal(got, want) {
		t.Errorf("task images %q, want %q", got, want)
	}
	if len(task.Threads) != 2 || task.Cwd != `C:\Tools\` {
		t.Errorf("task: %d threads, cwd %q", len(task.Threads), task.Cwd)
	}
	if !slices.Contains(task.Environment, `path=C:\Tools`) || !slices.Contains(task.Environment, "AGENT_MODE=quiet") ||
		slices.ContainsFunc(task.Environment, func(e string) bool { return strings.HasPrefix(e, "Path=") }) {
		t.Errorf("task environment %q", task.Environment)
	}
	if !slices.Contains(task.Environment, "USERNAME=WS-0417$") || !slices.Contains(task.Environment, "USERDOMAIN=CORP") {
		t.Errorf("a SYSTEM process's environment names the computer account: %q", task.Environment)
	}
	if len(lsass.Modules) != 2+len(defaultDLLs["lsass.exe"]) || len(lsass.Threads) != defaultThreads["lsass.exe"] || lsass.Cwd != systemCwd {
		t.Errorf("lsass: %d images, %d threads, cwd %q", len(lsass.Modules), len(lsass.Threads), lsass.Cwd)
	}
	if viewer.Cwd != `C:\Users\clerk\Downloads\` || !slices.Contains(viewer.Environment, `USERPROFILE=C:\Users\clerk`) ||
		!slices.Contains(viewer.Environment, "SESSIONNAME=Console") || len(viewer.Threads) != otherThreads {
		t.Errorf("viewer: cwd %q, %d threads, environment %q", viewer.Cwd, len(viewer.Threads), viewer.Environment)
	}
	if tool := h.Process("tool"); !slices.Contains(tool.Environment, "SESSIONNAME=RDP-Tcp#2") {
		t.Errorf("tool in the RDP session: %q", tool.Environment)
	}
	// Environment blocks are sorted by name, ignoring case.
	if !slices.IsSortedFunc(task.Environment, func(a, b string) int {
		return strings.Compare(strings.ToUpper(a[:strings.IndexByte(a, '=')]), strings.ToUpper(b[:strings.IndexByte(b, '=')]))
	}) {
		t.Errorf("environment not sorted: %q", task.Environment)
	}
	// One DLL has one size in every process.
	if lsass.Modules[1].Size != task.Modules[1].Size {
		t.Error("ntdll.dll has two sizes")
	}
	// Session 2 (the RDP logon) gets its own font driver host and window
	// manager, as UMFD-2 and DWM-2.
	for _, c := range []struct{ id, user, sid string }{
		{"rdp." + RoleFontdrvhost, "UMFD-2", "S-1-5-96-0-2"},
		{"rdp." + RoleDwm, "DWM-2", "S-1-5-90-0-2"},
		{RoleDwm + ".1", "DWM-1", "S-1-5-90-0-1"},
		{RoleFontdrvhost, "UMFD-0", "S-1-5-96-0-0"},
	} {
		p := h.Process(c.id)
		if p == nil || p.User.Name != c.user || p.User.SID != c.sid || !p.User.Builtin || p.Logon != nil || p.User.LUID == 0 {
			t.Errorf("%s: %+v", c.id, p)
		}
	}
}

func TestTruth(t *testing.T) {
	h := build(t, windowsBlock(), 1)
	h.Volume('C')
	art := []Artefact{{Path: "b", Op: 2}, {Path: "a", Op: 1}}
	SortArtefacts(art)
	tr := h.Truth(art)
	if tr.Artefacts[0].Path != "a" || tr.Host["netbios"] != "WS-0417" || tr.Host["fqdn"] != "WS-0417.corp.example" {
		t.Errorf("truth host %v, artefacts %v", tr.Host, tr.Artefacts)
	}
	if len(tr.Processes) != len(h.Processes) || len(tr.Logons) != 3 || len(tr.Volumes) != 1 {
		t.Errorf("truth has %d processes, %d logons, %d volumes", len(tr.Processes), len(tr.Logons), len(tr.Volumes))
	}
	var shell map[string]any
	for _, p := range tr.Processes {
		if p["id"] == "shell" {
			shell = p
		}
	}
	if shell["parent"] != "viewer" || shell["ppid"] != h.Process("viewer").PID || shell["luid"] != h.Logon("console").LUID || shell["logon"] != "console" {
		t.Errorf("shell in host.json: %v", shell)
	}
	b := tr.Bytes()
	if !bytes.HasSuffix(b, []byte("}\n")) || bytes.Contains(b, []byte(`\u003c`)) {
		t.Errorf("host.json is not plain indented JSON with a newline")
	}
	if Stamp(time.Date(2026, 1, 2, 3, 4, 5, 500_000_000, time.FixedZone("x", 3600))) != "2026-01-02T02:04:05.5Z" {
		t.Error("Stamp is not UTC RFC 3339 with a trimmed fraction")
	}
}
