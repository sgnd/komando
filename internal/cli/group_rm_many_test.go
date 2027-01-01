package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// group remove GROUP T1 T2 takes only T1 and T2 out of the group; the other
// members stay, and the group is not deleted.
func TestGroupRmSeveralTargets(t *testing.T) {
	invHome(t)
	for _, h := range []string{"w1", "w2", "w3"} {
		mustRun(t, "host", "ssh", "add", h, "u@10.0.0.1", "-g", "web")
	}
	d := mustRun(t, "group", "remove", "web", "w1", "w2")
	got := []string{}
	for _, r := range d["removed"].([]any) {
		got = append(got, r.(string))
	}
	if !slices.Equal(got, []string{"w1", "w2"}) {
		t.Errorf("removed %v, want w1 w2", got)
	}
	if l := mustRun(t, "host", "ssh", "show", "w3"); !strings.Contains(stringOf(l), "web") {
		t.Errorf("w3 left the group: %v", l)
	}
}

// The question about a big group stays one short line, and still differs for
// every set of members, also when the change is past the names it shows: a
// yes to one set never answers for another.
func TestDeleteGroupQuestionStaysShort(t *testing.T) {
	if got, want := deleteGroupQuestion("g", []string{"b", "d", "a", "c"}), "Delete group g from 4 entries (a, b, c, d)?"; got != want {
		t.Errorf("a small group: %q, want %q", got, want)
	}
	var names []string
	for i := range 500 {
		names = append(names, fmt.Sprintf("server-%03d", i))
	}
	q := deleteGroupQuestion("web", names)
	if len(q) > 300 {
		t.Errorf("500 members give a question of %d characters: %s", len(q), q)
	}
	for _, part := range []string{"from 500 entries", "server-000, ", "server-009 and 490 more, set ", "; `komando group list web` shows all)?"} {
		if !strings.Contains(q, part) {
			t.Errorf("the question lacks %q: %s", part, q)
		}
	}
	other := slices.Clone(names)
	other[499] = "server-999"
	if deleteGroupQuestion("web", other) == q {
		t.Error("another set of members gives the same question")
	}
	slices.Reverse(names)
	if deleteGroupQuestion("web", names) != q {
		t.Error("the order of the members changes the question")
	}
}
