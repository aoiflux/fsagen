package winmem

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/memory/memcheck"
	"github.com/aoiflux/fsagen/memory/truth"
	"github.com/aoiflux/fsagen/prng"
	"github.com/aoiflux/fsagen/spec"
)

var testStart = time.Date(2026, 3, 12, 6, 0, 0, 0, time.UTC)

// TestHost is a desktop with one interactive user, a program the user
// runs and one that has already exited by the capture.
func testHost(t *testing.T, build uint32) *host.Host {
	t.Helper()
	at := func(v string) (time.Time, error) {
		d, err := time.ParseDuration(v)
		return testStart.Add(d), err
	}
	in := &spec.HostSpec{
		Name: "WS-0417", Boot: "-20m",
		Users:  []spec.HostUser{{Name: "clerk"}},
		Logons: []spec.HostLogon{{ID: "console", User: "clerk", Start: "-18m"}},
		Processes: []spec.HostProcess{
			{ID: "notes", Image: `C:\Users\clerk\AppData\Local\Programs\notes\notes.exe`, Logon: "console", Start: "-7m",
				CommandLine: `"C:\Users\clerk\AppData\Local\Programs\notes\notes.exe" --open C:\Users\clerk\Documents\minutes.txt`},
			{ID: "gone", Image: `C:\Windows\System32\whoami.exe`, Logon: "console", Start: "-6m", Exit: "-5m"},
		},
	}
	h, problems := host.Build(in, testStart, prng.Root(7).Derive("host"), at, build)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return h
}

func generate(t *testing.T, build uint32, seed int64) (*Image, []byte, *truth.Truth) {
	t.Helper()
	h := testHost(t, build)
	img, err := Generate(h, Config{Build: build, Capture: testStart, Key: prng.Root(seed).Derive("memory")})
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	if err := img.WriteRaw(&raw); err != nil {
		t.Fatal(err)
	}
	x, err := img.Truth([]truth.Container{{Kind: truth.Raw, File: "memory.raw", SHA256: strings.Repeat("0", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	return img, raw.Bytes(), x
}

// Each build's image breaks no rule of the structural check against its
// own listing and truth, and holds every process running at the capture,
// with its threads and images.
func TestImagePassesTheStructuralCheck(t *testing.T) {
	for _, build := range Builds() {
		t.Run(itoa(build), func(t *testing.T) {
			img, raw, x := generate(t, build, 1)
			l := img.Listing()
			for _, p := range memcheck.Check(bytes.NewReader(raw), l, x) {
				t.Error(p)
			}
			h := img.mc.h
			live := 0
			for _, p := range h.Processes {
				if p.Live(testStart) {
					live++
				}
			}
			if len(x.Processes) != live || live <= 10 {
				t.Errorf("%d processes in the image, %d running in the host", len(x.Processes), live)
			}
			for _, p := range x.Processes {
				hp := h.Process(p.Host)
				if len(p.Threads) != len(hp.Threads) || len(p.Libraries) != len(hp.Modules) {
					t.Errorf("%s: %d threads and %d images, the host has %d and %d", p.Host, len(p.Threads), len(p.Libraries), len(hp.Threads), len(hp.Modules))
				}
				if p.Host == "gone" {
					t.Error("an exited process is in the image")
				}
			}
			t.Logf("build %d: %d spaces, %d objects, %d links, %d processes", build, len(l.Spaces), len(l.Objects), len(l.Links), len(x.Processes))
		})
	}
}

// One key gives one image, byte for byte; another key moves things.
func TestImageIsDeterministic(t *testing.T) {
	_, a, xa := generate(t, 26100, 1)
	_, b, _ := generate(t, 26100, 1)
	_, c, xc := generate(t, 26100, 2)
	if !bytes.Equal(a, b) {
		t.Error("one key gave two images")
	}
	if bytes.Equal(a, c) || xa.KernelBase == xc.KernelBase && xa.DTB == xc.DTB {
		t.Error("another key gave the same layout")
	}
}

// One image is mapped at one base in every process that loads it.
func TestImagesShareABase(t *testing.T) {
	_, _, x := generate(t, 26100, 1)
	bases := map[string]truth.Addr{}
	for _, p := range x.Processes {
		for _, l := range p.Libraries {
			key := strings.ToLower(l.Path)
			if b, ok := bases[key]; ok && b != l.Base {
				t.Errorf("%s at %s and %s", l.Path, b, l.Base)
			}
			bases[key] = l.Base
		}
	}
}

func TestGenerateRefusesABadConfig(t *testing.T) {
	h := testHost(t, 26100)
	key := prng.Root(1).Derive("memory")
	for _, c := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"another build", Config{Build: 14393, Capture: testStart, Key: key}, "host runs 26100"},
		{"too little RAM", Config{Build: 26100, RAM: 32 << 20, Capture: testStart, Key: key}, "bytes of RAM"},
		{"odd RAM", Config{Build: 26100, RAM: 65<<20 + 4096, Capture: testStart, Key: key}, "bytes of RAM"},
		{"capture at boot", Config{Build: 26100, Capture: h.Boot, Key: key}, "not after boot"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Generate(h, c.cfg)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error naming %q", err, c.want)
			}
		})
	}
	h19, _ := host.Build(nil, testStart, prng.Root(1).Derive("host"), func(string) (time.Time, error) { return testStart, nil }, 19045)
	if _, err := Generate(h19, Config{Build: 19045, Capture: testStart, Key: key}); err == nil {
		t.Error("an image of a build with no profile")
	}
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v /= 10 {
		b = append([]byte{byte('0' + v%10)}, b...)
	}
	return string(b)
}
