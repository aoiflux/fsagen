package compile

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A memory block settles its build, RAM, capture time and containers, and
// the host runs the build it names: a 14393 host has no Registry process.
func TestMemoryBlock(t *testing.T) {
	logStep := step("sys", "40m", `{ action: create, path: x.txt, content: x }`)
	p := mustLoad(t, ModePlaybook, winHost+logStep)
	if p.Memory != nil {
		t.Errorf("no memory block, but a memory image: %+v", p.Memory)
	}
	if p.Host.Build != 26100 {
		t.Errorf("default host build %d", p.Host.Build)
	}

	p = mustLoad(t, ModePlaybook, strings.Replace(winHost, "host:\n", "memory: {}\nhost:\n", 1)+logStep)
	m := p.Memory
	start := time.Date(2026, 3, 11, 9, 0, 0, 0, time.UTC)
	if m == nil || m.Build != 26100 || m.RAM != 64<<20 || !m.Capture.Equal(start.Add(40*time.Minute)) ||
		!slices.Equal(m.Containers, []string{"raw", "crashdump"}) {
		t.Errorf("default memory image %+v", m)
	}

	p = mustLoad(t, ModePlaybook, strings.Replace(winHost, "host:\n",
		"memory: { build: 14393, ram_mib: 96, capture: 35m, containers: [crashdump] }\nhost:\n", 1)+logStep)
	m = p.Memory
	if m.Build != 14393 || m.RAM != 96<<20 || !m.Capture.Equal(start.Add(35*time.Minute)) || !slices.Equal(m.Containers, []string{"crashdump"}) {
		t.Errorf("memory image %+v", m)
	}
	if p.Host.Build != 14393 || p.Host.Process("registry") != nil {
		t.Errorf("a 14393 host: build %d, Registry %v", p.Host.Build, p.Host.Process("registry"))
	}
}

func TestMemoryBlockProblems(t *testing.T) {
	logStep := step("sys", "40m", `{ action: create, path: x.txt, content: x }`)
	with := func(block string) string {
		return strings.Replace(winHost, "host:\n", "memory: "+block+"\nhost:\n", 1) + logStep
	}
	for _, c := range []struct{ name, body, want string }{
		{"build", with("{ build: 19045 }"), "memory.build: 19045 is not a build an image can claim"},
		{"ram", with("{ ram_mib: 32 }"), "memory.ram_mib: 32 is not a RAM size"},
		{"odd ram", with("{ ram_mib: 65 }"), "memory.ram_mib: 65 is not a RAM size"},
		{"capture", with("{ capture: yesterday }"), "memory.capture"},
		{"capture before boot", with("{ capture: -20h }"), "is not after the host booted"},
		{"container", with("{ containers: [vmem] }"), `memory.containers: "vmem" is not a container`},
		{"container twice", with("{ containers: [raw, raw] }"), `"raw" is listed twice`},
		{"no container", with("{ containers: [] }"), "names none"},
		{"linux", strings.Replace(linHost, "host:\n", "memory: {}\nhost:\n", 1) + step("sys", "10m", `{ action: create, path: x.txt, content: x }`),
			"is for a Windows host"},
	} {
		t.Run(c.name, func(t *testing.T) { mustFail(t, ModePlaybook, c.body, c.want) })
	}
}
