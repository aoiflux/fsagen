package compile

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/truth"
	"github.com/aoiflux/fsagen/memory/winmem"
	"github.com/aoiflux/fsagen/spec"
)

// Memory is the memory image an input asks for, settled: the build it
// claims, the machine's RAM, when it is taken and the containers it is
// written as.
type Memory struct {
	Build      uint32
	RAM        uint64
	Capture    time.Time
	Containers []string
}

// MemoryContainers are the container kinds a memory block may name, in the
// order a run writes them.
var MemoryContainers = []string{truth.Raw, truth.CrashDump}

const defaultRAMMiB = winmem.DefaultRAM >> 20

// memoryBuild is the Windows build the memory block names, which the host
// runs: zero (the host's default) without a block or a build.
func memoryBuild(file string, root *yaml.Node, ms *spec.MemorySpec) (uint32, error) {
	if ms == nil || ms.Build == 0 {
		return 0, nil
	}
	if ms.Build < 0 || !slices.Contains(winmem.Builds(), uint32(ms.Build)) {
		return 0, memoryError(file, root, "build", "%d is not a build an image can claim (want one of %v)", ms.Build, winmem.Builds())
	}
	return uint32(ms.Build), nil
}

// loadMemory settles the memory block against the host: a Windows host, a
// RAM size in bounds, a capture time after boot (the scenario's end by
// default: its last operation), and known containers.
func loadMemory(file string, root *yaml.Node, ms *spec.MemorySpec, h *host.Host, start time.Time, ops []Op) (*Memory, error) {
	if ms == nil {
		return nil, nil
	}
	if h.OS != host.Windows {
		return nil, memoryError(file, root, "", "is for a Windows host; this host runs %s", h.OS)
	}
	m := &Memory{Build: h.Build, RAM: defaultRAMMiB << 20}
	if ms.RAMMiB != 0 {
		if ms.RAMMiB < winmem.MinRAM>>20 || ms.RAMMiB > winmem.MaxRAM>>20 || ms.RAMMiB%2 != 0 {
			return nil, memoryError(file, root, "ram_mib", "%d is not a RAM size (%d to %d MiB, even)", ms.RAMMiB, winmem.MinRAM>>20, winmem.MaxRAM>>20)
		}
		m.RAM = uint64(ms.RAMMiB) << 20
	}
	if strings.TrimSpace(ms.Capture) != "" {
		t, err := timeOf(start)(ms.Capture)
		if err != nil {
			return nil, memoryError(file, root, "capture", "%v", err)
		}
		m.Capture = t
	} else {
		m.Capture = start
		for _, op := range ops {
			if op.When.After(m.Capture) {
				m.Capture = op.When
			}
		}
	}
	if !m.Capture.After(h.Boot) {
		return nil, memoryError(file, root, "capture", "%s is not after the host booted (%s)", host.Stamp(m.Capture), host.Stamp(h.Boot))
	}
	m.Containers = MemoryContainers
	if ms.Containers != nil {
		m.Containers = nil
		for _, c := range ms.Containers {
			switch {
			case !slices.Contains(MemoryContainers, c):
				return nil, memoryError(file, root, "containers", "%q is not a container (want %s)", c, strings.Join(MemoryContainers, " or "))
			case slices.Contains(m.Containers, c):
				return nil, memoryError(file, root, "containers", "%q is listed twice", c)
			}
			m.Containers = append(m.Containers, c)
		}
		if len(m.Containers) == 0 {
			return nil, memoryError(file, root, "containers", "names none; leave the key out for both")
		}
	}
	return m, nil
}

// memoryError is a problem with the memory block, at its key's line.
func memoryError(file string, root *yaml.Node, key, format string, args ...any) error {
	e := &Error{Src: SourceRef{File: file, Line: root.Line, Col: root.Column}, Field: "memory", Msg: fmt.Sprintf(format, args...)}
	block := mappingValue(root, "memory")
	if key != "" {
		e.Field += "." + key
	}
	if n := keyAt(block, key); key != "" && n != nil {
		e.Line, e.Col = n.Line, n.Column
	} else if n := mappingKeys(root)["memory"]; n != nil {
		e.Line, e.Col = n.Line, n.Column
	}
	var errs ErrorList
	errs.add(e)
	return errs.err()
}
