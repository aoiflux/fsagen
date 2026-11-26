// Package listing is a memory generator's record of how it laid an image
// out: its address spaces, every object it placed and every pointer it
// stored. The structural check (memory/memcheck) reads the image against it,
// so a writer that clobbers one object with another, stores a pointer to
// nothing or leaves a list half-linked is caught before any reader runs.
// It is written beside the image as structures.json; a reader is never
// scored on it.
package listing

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aoiflux/fsagen/memory/truth"
)

const (
	// FileName is the listing's name in a run's metadata directory.
	FileName = "structures.json"
	// Version is the format's version.
	Version = 1
)

// Link kinds.
const (
	// Pointer is a stored virtual address.
	Pointer = "pointer"
	// List is the forward link of a doubly linked list entry: the entry it
	// points at must point back with its second pointer.
	List = "list"
	// FastRef is an address whose low four bits hold a reference count.
	FastRef = "fastref"
	// Code is an address a reader does not follow as a structure: code, or
	// a stack bound. Its value is checked, not its target.
	Code = "code"
)

// Listing is the generator's layout of one image.
type Listing struct {
	Version int `json:"version"`
	// RAM is the size of physical memory in bytes; every frame lies below it.
	RAM uint64 `json:"ram"`
	// LowStub is the physical address of the processor start block, whose
	// page-table field must hold the kernel's DTB.
	LowStub truth.Addr `json:"low_stub"`
	Spaces  []Space    `json:"spaces"`
	Objects []Object   `json:"objects"`
	Links   []Link     `json:"links"`
}

// Space is one address space. The first is the kernel's.
type Space struct {
	Name string     `json:"name"`
	CR3  truth.Addr `json:"cr3"`
}

// Object is one thing the generator placed.
type Object struct {
	Name string `json:"name"`
	// Type is the structure's name, or a plain description where the PDB
	// types none.
	Type    string     `json:"type"`
	Space   string     `json:"space"`
	Address truth.Addr `json:"address"`
	Size    uint64     `json:"size"`
	// In names the object this one lies inside, when it does: only then may
	// two objects share bytes.
	In string `json:"in,omitempty"`
	// Pool is the pool block the object was allocated in, if any.
	Pool *Pool `json:"pool,omitempty"`
}

// Pool is a pool block: its header's address, its tag, and its size, which
// the header records in 16-byte units.
type Pool struct {
	Header truth.Addr `json:"header"`
	Tag    string     `json:"tag"`
	Bytes  uint64     `json:"bytes"`
}

// Link is one pointer the generator stored.
type Link struct {
	Space string     `json:"space"`
	At    truth.Addr `json:"at"`
	Value truth.Addr `json:"value"`
	Kind  string     `json:"kind"`
	// Target names the space the value points into, when it is not the
	// link's own: a kernel object's pointer into a process's user half.
	Target string `json:"target,omitempty"`
}

// Read loads a listing.
func Read(path string) (*Listing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Listing
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("structure listing: %w", err)
	}
	if l.Version != Version {
		return nil, fmt.Errorf("structure listing: version %d, this build reads %d", l.Version, Version)
	}
	return &l, nil
}

// Write stores the listing, indented, with a final newline.
func (l *Listing) Write(path string) error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Space finds an address space by name.
func (l *Listing) Space(name string) (Space, bool) {
	for _, s := range l.Spaces {
		if s.Name == name {
			return s, true
		}
	}
	return Space{}, false
}
