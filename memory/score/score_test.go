package score

import (
	"maps"
	"strings"
	"testing"

	"github.com/aoiflux/fsagen/memory/project"
	"github.com/aoiflux/fsagen/oracle"
)

var keys = map[string][]string{project.Process: {"pid"}, project.Library: {"pid", "base"}}

func proc(pid, name, ppid string, line int) project.Record {
	f := map[string]string{"pid": pid, "name": name, "ppid": ppid}
	return project.Record{Kind: project.Process, Key: project.MakeKey(project.Process, keys[project.Process], f), Fields: f, Line: line}
}

func expected() []project.Record {
	return []project.Record{proc("4", "System", "0", 0), proc("436", "smss.exe", "4", 0)}
}

func cat(t *testing.T, cats []*oracle.Category, name string) *oracle.Category {
	t.Helper()
	for _, c := range cats {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no category %s", name)
	return nil
}

func TestPerfect(t *testing.T) {
	got := expected()
	got[0].Fields["session"] = "none" // a field not expected is not scored
	cats := Score(expected(), got, keys)
	if !Perfect(cats) {
		t.Fatalf("%+v", cats)
	}
	if c := cat(t, cats, "processes"); c.TP != 2 || c.Expected != 2 {
		t.Errorf("processes %+v", c)
	}
	if c := cat(t, cats, "process fields"); c.TP != 4 || c.Expected != 4 {
		t.Errorf("fields %+v, want the two non-key fields of each", c)
	}
	if v, ok := cat(t, cats, "processes").Recall.Value(); !ok || v != 1 {
		t.Errorf("recall %v", v)
	}
}

// Each way a reader can be wrong is counted where it belongs.
func TestScoreNoticesEachFault(t *testing.T) {
	for _, tc := range []struct {
		name     string
		observed func() []project.Record
		category string
		check    func(*oracle.Category) bool
		want     string
	}{
		{"missed", func() []project.Record { return expected()[:1] }, "processes",
			func(c *oracle.Category) bool { return c.FN == 1 && c.Missing[0] == "process pid 436" }, "a miss"},
		{"made up", func() []project.Record { return append(expected(), proc("999", "x", "4", 7)) }, "processes",
			func(c *oracle.Category) bool {
				return c.FP == 1 && strings.Contains(c.Extra[0].Reason, "no such process")
			}, "a false finding"},
		{"listed twice", func() []project.Record { return append(expected(), proc("4", "System", "0", 9)) }, "processes",
			func(c *oracle.Category) bool { return c.FP == 1 && strings.Contains(c.Extra[0].Reason, "listed again") }, "a repeat"},
		{"wrong value", func() []project.Record { r := expected(); r[1].Fields["ppid"] = "8"; return r }, "process fields",
			func(c *oracle.Category) bool {
				return c.FP == 1 && c.FN == 1 && c.Wrong[0].Field == "ppid" && c.Wrong[0].Found == "8"
			}, "a wrong value"},
		{"missing value", func() []project.Record { r := expected(); delete(r[1].Fields, "name"); return r }, "process fields",
			func(c *oracle.Category) bool { return c.FP == 0 && c.FN == 1 && c.Wrong[0].Found == "" }, "a missed value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := tc.observed()
			for i := range obs {
				obs[i].Fields = maps.Clone(obs[i].Fields)
			}
			cats := Score(expected(), obs, keys)
			if Perfect(cats) {
				t.Fatal("a faulty reading scored perfect")
			}
			if c := cat(t, cats, tc.category); !tc.check(c) {
				t.Fatalf("%s: want %s, got %+v", tc.category, tc.want, c)
			}
		})
	}
}
