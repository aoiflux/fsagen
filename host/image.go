package host

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aoiflux/fsagen/spec"
)

// What a Windows process holds besides its identity: its threads, the
// images its loader mapped, its environment and its current directory.
// Each has a default by the program's file name, from public knowledge of
// what these programs load and how many threads they run; the host block
// may give a declared process its own.

// Thread is one of a process's threads.
type Thread struct {
	TID   uint32
	Start time.Time
}

// Module is an image a process's loader mapped: the program itself first,
// then ntdll.dll, then the DLLs it loads, in load order.
type Module struct {
	Path string
	// Size is the image's size in memory (SizeOfImage), drawn per path from
	// the host's key, so one DLL has one size in every process.
	Size uint64
}

// DefaultBuild is the Windows build a host runs when nothing names one:
// 26100, Windows 11 24H2.
const DefaultBuild = 26100

// Processors is the number of logical processors a Windows host has.
const Processors = 2

// MaxThreads is the most threads the host block may give a process.
const MaxThreads = 256

// reservedIDs: Windows draws process and thread ids from one handle table
// whose pages of 256 entries each keep their first entry for themselves,
// so no id is a multiple of 1024.
const reservedIDs = 1024

// defaultThreads is how many threads a program runs, by file name; any
// other program runs four.
var defaultThreads = map[string]int{
	"system":          24,
	"registry":        4,
	"smss.exe":        2,
	"csrss.exe":       11,
	"wininit.exe":     3,
	"winlogon.exe":    5,
	"services.exe":    7,
	"lsass.exe":       9,
	"svchost.exe":     8,
	"fontdrvhost.exe": 5,
	"dwm.exe":         14,
	"userinit.exe":    1,
	"explorer.exe":    40,
}

const otherThreads = 4

// win32Base is what every Windows subsystem program loads after ntdll.dll.
var win32Base = []string{"KERNEL32.DLL", "KERNELBASE.dll"}

// defaultDLLs are the DLLs a program loads after ntdll.dll, by file name;
// any other program loads win32Base. Names are as the loader records them,
// all in System32. smss.exe is a native program and loads ntdll.dll alone;
// csrss.exe loads the server DLLs its command line names.
var defaultDLLs = map[string][]string{
	"smss.exe":        {},
	"csrss.exe":       {"CSRSRV.dll", "basesrv.DLL", "winsrv.DLL", "sxssrv.DLL", "sxs.dll", "KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "RPCRT4.dll"},
	"wininit.exe":     {"KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "sechost.dll", "RPCRT4.dll", "USER32.dll", "win32u.dll", "GDI32.dll"},
	"winlogon.exe":    {"KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "sechost.dll", "RPCRT4.dll", "USER32.dll", "win32u.dll", "GDI32.dll"},
	"services.exe":    {"KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "sechost.dll", "RPCRT4.dll", "ucrtbase.dll"},
	"lsass.exe":       {"KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "sechost.dll", "RPCRT4.dll", "lsasrv.dll", "SAMSRV.dll", "msv1_0.DLL", "kerberos.DLL"},
	"svchost.exe":     {"KERNEL32.DLL", "KERNELBASE.dll", "sechost.dll", "RPCRT4.dll", "msvcrt.dll", "ucrtbase.dll", "combase.dll"},
	"fontdrvhost.exe": {"KERNEL32.DLL", "KERNELBASE.dll", "msvcrt.dll", "ucrtbase.dll", "RPCRT4.dll", "win32u.dll"},
	"dwm.exe":         {"KERNEL32.DLL", "KERNELBASE.dll", "USER32.dll", "win32u.dll", "GDI32.dll", "combase.dll", "dwmcore.dll", "dxgi.dll", "d3d11.dll"},
	"userinit.exe":    {"KERNEL32.DLL", "KERNELBASE.dll", "USER32.dll", "win32u.dll", "GDI32.dll"},
	"explorer.exe":    {"KERNEL32.DLL", "KERNELBASE.dll", "USER32.dll", "win32u.dll", "GDI32.dll", "combase.dll", "ole32.dll", "SHCORE.dll", "SHELL32.dll", "windows.storage.dll"},
}

const (
	ntdll       = "ntdll.dll"
	system32Dir = `C:\Windows\System32\`
	// systemCwd is where Windows starts its own programs and explorer.exe.
	systemCwd = `C:\Windows\system32\`
)

// processData gives every Windows process its threads, images, environment
// and current directory: a declared process what the block gives, else the
// defaults for its program.
func (b *builder) processData(in *spec.HostSpec) {
	h := b.h
	if h.OS != Windows {
		return
	}
	for _, p := range h.Processes {
		d := b.declaredOf(p)
		n := cmp.Or(threadCount(d), defaultThreads[strings.ToLower(fileName(p.Image))], otherThreads)
		p.Threads = make([]*Thread, n)
		if !p.UserSpace {
			continue
		}
		dlls, ok := defaultDLLs[strings.ToLower(fileName(p.Image))]
		if !ok {
			dlls = win32Base
		}
		if d != nil && d.modules != nil {
			dlls = d.modules
		}
		p.Modules = []*Module{{Path: p.Image}, {Path: system32Dir + ntdll}}
		for _, m := range dlls {
			if !strings.Contains(m, `\`) {
				m = system32Dir + m
			}
			p.Modules = append(p.Modules, &Module{Path: m})
		}
		for _, m := range p.Modules {
			m.Size = h.moduleSize(m.Path)
		}
		p.Environment = h.environment(p, d)
		if p.Cwd == "" {
			p.Cwd = systemCwd
			if p.Kind == RoleScenario {
				p.Cwd = p.Image[:strings.LastIndex(p.Image, `\`)+1]
			}
		}
	}
	b.threads()
}

func threadCount(d *declaredProcess) int {
	if d == nil {
		return 0
	}
	return d.threads
}

// moduleSize is an image's size in memory, drawn from the host's key by its
// path, case-insensitively: 64 KiB to 2 MiB in whole pages.
func (h *Host) moduleSize(path string) uint64 {
	s := h.key.Derive("module-size", strings.ToLower(path)).Stream()
	return uint64(0x10+s.IntN(0x1f0)) << 12
}

// threads gives every thread its id and start. A process's first thread
// starts with it, the rest within its first second. Thread ids come from
// the table process ids come from, so each is a multiple of four that no
// other thread or process holds while the thread runs; a thread runs until
// its process exits.
func (b *builder) threads() {
	h := b.h
	type holder struct {
		id          uint32
		start, exit time.Time
	}
	var held []holder
	for _, p := range h.Processes {
		held = append(held, holder{p.PID, p.Start, p.Exit})
	}
	overlaps := func(a holder, start, exit time.Time) bool {
		return (a.exit.IsZero() || start.Before(a.exit)) && (exit.IsZero() || a.start.Before(exit))
	}
	for _, p := range h.Processes {
		s := h.key.Derive("threads", p.ID).Stream()
		at := p.Start
		for i := range p.Threads {
			if i > 0 {
				at = at.Add(time.Duration(1+s.IntN(1000/len(p.Threads))) * time.Millisecond)
			}
			t := &Thread{Start: at}
			for tries := 0; t.TID == 0 || t.TID%reservedIDs == 0 || slices.ContainsFunc(held, func(o holder) bool { return o.id == t.TID && overlaps(o, t.Start, p.Exit) }); tries++ {
				if tries < 1000 {
					t.TID = uint32(4 * (25 + s.IntN(4000)))
				} else {
					t.TID += 4
				}
			}
			held = append(held, holder{t.TID, t.Start, p.Exit})
			p.Threads[i] = t
		}
	}
}

// environment is a process's environment block: the variables Windows
// gives a process of its account, with the block's own on top, sorted by
// name as Windows keeps them.
func (h *Host) environment(p *Process, d *declaredProcess) []string {
	vars := map[string]string{}
	if strings.EqualFold(fileName(p.Image), "smss.exe") {
		vars["Path"] = `C:\Windows\System32`
		vars["SystemDrive"] = "C:"
		vars["SystemRoot"] = `C:\Windows`
		vars["windir"] = `C:\Windows`
	} else {
		for k, v := range h.machineEnvironment() {
			vars[k] = v
		}
		u := p.User
		profile := `C:\Windows\system32\config\systemprofile`
		domain, name := u.Domain, u.Name
		switch {
		case u.SID == SIDSystem:
			domain, name = h.Workgroup(), h.NetBIOS()+"$"
		case u.SID == SIDLocalService:
			profile = `C:\Windows\ServiceProfiles\LocalService`
		case u.SID == SIDNetworkService:
			profile = `C:\Windows\ServiceProfiles\NetworkService`
		case u.Builtin:
		default:
			profile = `C:\Users\` + u.Name
		}
		vars["USERDOMAIN"], vars["USERNAME"], vars["USERPROFILE"] = domain, name, profile
		temp := `C:\Windows\TEMP`
		if u.SID == SIDLocalService || u.SID == SIDNetworkService || !u.Builtin {
			temp = profile + `\AppData\Local\Temp`
		}
		vars["TEMP"], vars["TMP"] = temp, temp
		if !u.Builtin {
			vars["APPDATA"] = profile + `\AppData\Roaming`
			vars["LOCALAPPDATA"] = profile + `\AppData\Local`
			vars["HOMEDRIVE"] = "C:"
			vars["HOMEPATH"] = `\Users\` + u.Name
			vars["LOGONSERVER"] = `\\` + h.NetBIOS()
			vars["USERDOMAIN_ROAMINGPROFILE"] = domain
			if p.Logon != nil && p.Logon.LogonType == 10 {
				vars["SESSIONNAME"] = fmt.Sprintf("RDP-Tcp#%d", p.Logon.Session)
			} else if p.Session == 1 {
				vars["SESSIONNAME"] = "Console"
			}
		}
	}
	if d != nil {
		for k, v := range d.environment {
			for old := range vars {
				if strings.EqualFold(old, k) {
					delete(vars, old)
				}
			}
			vars[k] = v
		}
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.ToUpper(a), strings.ToUpper(b)), cmp.Compare(a, b))
	})
	out := make([]string, len(names))
	for i, k := range names {
		out[i] = k + "=" + vars[k]
	}
	return out
}

// machineEnvironment is what every process of the machine has, whoever it
// runs as.
func (h *Host) machineEnvironment() map[string]string {
	return map[string]string{
		"ALLUSERSPROFILE":         `C:\ProgramData`,
		"CommonProgramFiles":      `C:\Program Files\Common Files`,
		"CommonProgramFiles(x86)": `C:\Program Files (x86)\Common Files`,
		"CommonProgramW6432":      `C:\Program Files\Common Files`,
		"COMPUTERNAME":            h.NetBIOS(),
		"ComSpec":                 `C:\Windows\system32\cmd.exe`,
		"DriverData":              `C:\Windows\System32\Drivers\DriverData`,
		"NUMBER_OF_PROCESSORS":    fmt.Sprint(Processors),
		"OS":                      "Windows_NT",
		"Path":                    `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\`,
		"PATHEXT":                 ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
		"PROCESSOR_ARCHITECTURE":  "AMD64",
		"ProgramData":             `C:\ProgramData`,
		"ProgramFiles":            `C:\Program Files`,
		"ProgramFiles(x86)":       `C:\Program Files (x86)`,
		"ProgramW6432":            `C:\Program Files`,
		"PUBLIC":                  `C:\Users\Public`,
		"SystemDrive":             "C:",
		"SystemRoot":              `C:\Windows`,
		"windir":                  `C:\Windows`,
	}
}

// fileName is a Windows path's last element.
func fileName(p string) string { return p[strings.LastIndexAny(p, `\/`)+1:] }
