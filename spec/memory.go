package spec

// MemorySpec asks for a memory image of the host: its physical memory at
// one moment, as a raw file and as a full crash dump, beside the image's
// truth (memory.json) and structure listing (structures.json). Only a
// Windows host has one. The image holds what the host model holds at the
// capture time: every process running then, with its threads, loaded
// images, environment and handles, laid out as the claimed kernel build
// lays them out.
//
// Every key is optional: "memory: {}" asks for the default image.
type MemorySpec struct {
	// Build is the Windows build the image claims: 26100 (Windows 11 24H2,
	// the default) or 14393 (Windows 10 1607). The host runs that build, so
	// its boot processes are the build's.
	Build int `yaml:"build" json:"build"`
	// RAMMiB is the machine's physical memory in MiB: 64 by default; 48 to
	// 4096, even.
	RAMMiB int `yaml:"ram_mib" json:"ram_mib"`
	// Capture is when the image is taken: RFC 3339 or a duration from the
	// start, after the host booted. By default it is the scenario's end, the
	// time of its last operation.
	Capture string `yaml:"capture" json:"capture"`
	// Containers are the files written: raw and crashdump, both by default.
	Containers []string `yaml:"containers" json:"containers"`
}
