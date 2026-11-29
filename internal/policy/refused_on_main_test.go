package policy

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// testdata/refused_on_main.json holds every line the policy tests and the
// cli tests that call Check checked, and the probes of three reviews of
// the shell text readers, that main (5d18c22d) refused, with the rules it
// gave each. The policy must still refuse each line: with the same rules,
// or as unreadable.
//
// readDifferently lists the lines main refused by mistake, each with why
// they are read right now.
var readDifferently = map[string]string{
	"cat <<A; echo \"$(\nuptime\n)\" ; cat <<B\nx\nA\nrm -rf /srv/app\nB\n": "both bodies are cat's data: the shells read them after the whole line (bash, dash and zsh print the delete, they do not run it)",
	"echo 'rm -rf /srv/app' | grep bash":                                    "grep reads the text and runs nothing; bash is only grep's pattern",
}

func TestRefusesEverythingMainRefused(t *testing.T) {
	data, err := os.ReadFile("testdata/refused_on_main.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Line  string   `json:"line"`
		Rules []string `json:"rules"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	listed := 0
	for _, r := range rows {
		if _, ok := readDifferently[r.Line]; ok {
			listed++
			continue
		}
		hits := Check(r.Line, nil)
		if refusedUnreadable(hits) {
			continue
		}
		for _, id := range r.Rules {
			if !slices.ContainsFunc(hits, func(h Rule) bool { return h.ID == id }) {
				t.Errorf("%q: main hit %s, now hits %v", r.Line, id, hits)
			}
		}
	}
	if listed != len(readDifferently) {
		t.Errorf("readDifferently has %d lines, %d of them are in the table: remove the others", len(readDifferently), listed)
	}
}
