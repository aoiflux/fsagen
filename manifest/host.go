package manifest

import (
	"github.com/aoiflux/fsagen/compile"
	"github.com/aoiflux/fsagen/host"
	"github.com/aoiflux/fsagen/ledger"
)

// HostTruth is host.json for a run: the program's host model, and each file
// the run wrote with values from it, by the ledger entry that wrote it. An
// operation that was skipped or had nothing to do wrote nothing, so it has
// no artefact.
func HostTruth(prog *compile.Program, entries []ledger.Entry) host.Truth {
	var artefacts []host.Artefact
	for _, e := range entries {
		op := prog.Ops[e.N-1]
		if e.Outcome != ledger.Done || len(op.Witnesses) == 0 {
			continue
		}
		artefacts = append(artefacts, host.Artefact{Path: e.Path, SHA256: e.SHA256After, Op: e.N, Witnesses: op.Witnesses})
	}
	return prog.Host.Truth(artefacts)
}
