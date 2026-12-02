package interactive

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// The place a person left the menu at is a value: restored into a new menu
// it shows the same level, the same search and the same highlighted row (UX
// pass 1, item 8).
func TestMenuPlaceRestores(t *testing.T) {
	unicodeMarks(t, true)
	for name, keys := range map[string][]term.Key{
		"first screen":    nil,
		"first, row 3":    runeKeys("3"),
		"a group":         {kEnter},
		"a group, row 2":  {kEnter, kDown},
		"two levels":      {kEnter, kDown, kEnter},
		"a search":        runeKeys("/cac"),
		"a typed search":  runeKeys("ca"),
		"in a level, one": append([]term.Key{kEnter, kDown}, runeKeys("sn")...),
	} {
		a := groupMenu(0, 24)
		press(a, keys...)
		b := groupMenu(0, 24)
		b.Restore(a.Place())
		if got, want := strings.Join(Draw(b.List(), Style{Width: 80}), "\n"), strings.Join(Draw(a.List(), Style{Width: 80}), "\n"); got != want {
			t.Errorf("%s: restored screen\n%s\nwant\n%s", name, got, want)
		}
		if b.List().Current() != a.List().Current() {
			t.Errorf("%s: highlighted %v, want %v", name, b.List().Current(), a.List().Current())
		}
	}
}

// A place that names a word the menu does not have is the part of the way
// that is there: never a panic, never a dead end.
func TestMenuPlaceWithAMissingWord(t *testing.T) {
	m := groupMenu(0, 24)
	m.Restore(Place{Open: []string{groupPrefix + "Data", "nothere", "deeper"}, Cur: 9})
	if got := labels(m.List()); !strings.Contains(got, "database") {
		t.Errorf("the menu shows %q, want the level of Data", got)
	}
	m.Restore(Place{Open: []string{groupPrefix + "Nobody"}})
	if got := labels(m.List()); !strings.HasPrefix(got, "Servers,Data") {
		t.Errorf("the menu shows %q, want the first screen", got)
	}
}

// Build tells where the person was when a command came from the menu, and
// starts at a place it is given.
func TestBuildPlaceOutAndIn(t *testing.T) {
	var left *Place
	keys := kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter) // host, ssh, exec
	got, err := Build(newFake(keys...), testLeaves(), Options{OnTake: func(p Place) { left = &p }})
	if err != nil || !slices.Equal(got, []string{"host", "ssh", "exec"}) {
		t.Fatalf("got %q, %v", got, err)
	}
	if left == nil || !slices.Equal(left.Open, []string{"host", "ssh"}) {
		t.Fatalf("left at %+v, want host ssh opened", left)
	}
	// resumed: the menu is drawn at host ssh, and Esc goes up, not out
	f := newFake(kinds(term.KeyEsc, term.KeyEsc, term.KeyEsc)...)
	_, err = Build(f, testLeaves(), Options{Place: left})
	if err != ErrQuit {
		t.Fatalf("got %v, want ErrQuit after three Esc", err)
	}
	if s := f.out.String(); !strings.HasPrefix(s, "komando › host › ssh") {
		t.Errorf("the first screen drawn is not host ssh:\n%q", s)
	}
}

// No place is reported for a command that was typed, nor when the person
// leaves the menu.
func TestBuildNoPlaceWithoutAMenuPick(t *testing.T) {
	called := false
	on := func(Place) { called = true }
	_, _ = Build(newFake(kinds(term.KeyEsc)...), testLeaves(), Options{OnTake: on})
	_, _ = Build(newFake(), nil, Options{Path: []string{"host", "ssh", "exec"}, OnTake: on, Form: func([]string) (FormSpec, bool) { return FormSpec{}, false }})
	if called {
		t.Error("a place was reported where no menu pick was made")
	}
}
