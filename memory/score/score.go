// Package score scores what a reader showed of a memory image against what
// its projection expects, in the oracle's categories: for each kind of
// entity, one category counts the entities found by key (precision and
// recall), and one counts the field values of the entities found (field
// accuracy). A value the reader left out of an entity it found is missed; a
// different value is wrong, which counts against both precision and recall
// as the disk oracle counts it.
package score

import (
	"fmt"
	"maps"
	"slices"

	"github.com/aoiflux/fsagen/memory/project"
	"github.com/aoiflux/fsagen/oracle"
)

// kindOrder is the order categories are reported in.
var plural = map[string]string{
	project.Process: "processes", project.Library: "libraries", project.Thread: "threads",
	project.Region: "regions", project.Variable: "variables", project.Handle: "handles",
	project.Loader: "loader entries", project.Compare: "cross-views", project.Scanned: "scanned processes",
}

// Score compares a reader's records with the expected ones. keys names each
// kind's key fields, which are not scored as fields: a record found by its
// key has them right by definition.
func Score(expected, observed []project.Record, keys map[string][]string) []*oracle.Category {
	var out []*oracle.Category
	for _, kind := range project.Kinds() {
		want := byKind(expected, kind)
		got := byKind(observed, kind)
		if len(want) == 0 && len(got) == 0 {
			continue
		}
		ents := &oracle.Category{Name: plural[kind]}
		fields := &oracle.Category{Name: kind + " fields"}
		index := map[string]project.Record{}
		for _, r := range want {
			index[r.Key] = r
		}
		found := map[string]project.Record{}
		for _, r := range got {
			_, known := index[r.Key]
			first, seen := found[r.Key]
			switch {
			case known && !seen:
				found[r.Key] = r
				ents.TP++
			case known:
				ents.FP++
				ents.Extra = append(ents.Extra, oracle.Extra{Line: r.Line, Path: r.Key, Reason: fmt.Sprintf("listed again (first on line %d)", first.Line)})
			default:
				ents.FP++
				ents.Extra = append(ents.Extra, oracle.Extra{Line: r.Line, Path: r.Key, Reason: "the image holds no such " + kind})
			}
		}
		for _, w := range want {
			ents.Expected++
			g, ok := found[w.Key]
			if !ok {
				ents.FN++
				ents.Missing = append(ents.Missing, w.Key)
			}
			for _, name := range slices.Sorted(maps.Keys(w.Fields)) {
				if slices.Contains(keys[kind], name) {
					continue
				}
				fields.Expected++
				if !ok {
					continue
				}
				fields.Checked++
				v, has := g.Fields[name]
				switch {
				case !has:
					fields.FN++
					fields.Wrong = append(fields.Wrong, oracle.Wrong{Line: g.Line, Path: w.Key, Field: name, Expected: w.Fields[name]})
				case v == w.Fields[name]:
					fields.TP++
				default:
					fields.FP++
					fields.FN++
					fields.Wrong = append(fields.Wrong, oracle.Wrong{Line: g.Line, Path: w.Key, Field: name, Expected: w.Fields[name], Found: v})
				}
			}
		}
		ents.Checked = ents.Expected
		ents.Finish()
		fields.Finish()
		out = append(out, ents, fields)
	}
	return out
}

// Perfect says whether every category is without a miss or a false finding.
func Perfect(cats []*oracle.Category) bool {
	for _, c := range cats {
		if c.FP != 0 || c.FN != 0 {
			return false
		}
	}
	return true
}

func byKind(rs []project.Record, kind string) []project.Record {
	var out []project.Record
	for _, r := range rs {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}
