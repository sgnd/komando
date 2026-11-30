package interactive

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

func leaf(state capability.State, short string, words ...string) capability.Leaf {
	k := capability.Key{Type: words[0]}
	switch len(words) {
	case 2:
		k.Verb = words[1]
	case 3:
		k.Provider, k.Verb = words[1], words[2]
	}
	return capability.Leaf{Key: k, Short: short, State: state}
}

func testLeaves() []capability.Leaf {
	return []capability.Leaf{
		leaf(capability.Built, "run a command on hosts", "host", "ssh", "exec"),
		leaf(capability.Built, "list hosts", "host", "ssh", "list"),
		leaf(capability.New, "not built yet", "host", "ssh", "plan"),
		leaf(capability.Built, "run SQL", "database", "postgres", "query"),
		leaf(capability.Built, "list databases", "database", "postgres", "list"),
	}
}

func labels(l *List) string {
	var v []string
	for _, r := range l.Shown() {
		v = append(v, r.Label)
	}
	return strings.Join(v, ",")
}

// pick moves to the row labelled word and presses Enter.
func pick(t *testing.T, m *Menu, word string) (Result, capability.Leaf) {
	t.Helper()
	l := m.List()
	key(l, term.KeyHome)
	for i, r := range l.Shown() {
		if r.Label == word {
			for range i {
				m.Key(term.Key{Kind: term.KeyDown})
			}
			return m.Key(term.Key{Kind: term.KeyEnter})
		}
	}
	t.Fatalf("no row %q in %q", word, labels(l))
	return Stay, capability.Leaf{}
}

// The top level lists each first word once, in alphabetical order; each
// level below lists the next words; leaves in the plan only are left out.
func TestMenuLevels(t *testing.T) {
	m := NewMenu(testLeaves())
	if got := labels(m.List()); got != "database,host" {
		t.Fatalf("top level %q, want database,host", got)
	}
	if r, _ := pick(t, m, "host"); r != Stay {
		t.Fatalf("opening host gave %v", r)
	}
	if got := labels(m.List()); got != "ssh" {
		t.Fatalf("host level %q, want ssh", got)
	}
	pick(t, m, "ssh")
	if got := labels(m.List()); got != "exec,list" {
		t.Errorf("ssh level %q, want exec,list (plan is not built)", got)
	}
}

// Each row says what it is: a leaf its Short, a word the words below it.
func TestMenuDetails(t *testing.T) {
	m := NewMenu(testLeaves())
	if got := m.List().Shown()[0].Detail; got != "postgres" {
		t.Errorf("database's detail is %q, want postgres", got)
	}
	pick(t, m, "database")
	pick(t, m, "postgres")
	if got := m.List().Shown()[0]; got.Label != "list" || got.Detail != "list databases" {
		t.Errorf("first postgres row is %+v, want list with its Short", got)
	}
}

// Enter on a leaf takes it.
func TestMenuTakesLeaf(t *testing.T) {
	m := NewMenu(testLeaves())
	pick(t, m, "database")
	pick(t, m, "postgres")
	r, l := pick(t, m, "query")
	if r != Take || l.Key.String() != "database postgres query" {
		t.Errorf("Enter on query gave %v %q", r, l.Key.String())
	}
}

// A word that is a command and also has words after it (ssh-gate, and
// ssh-gate line) opens its level with the command itself as the first
// row.
func TestMenuCommandWithWordsAfter(t *testing.T) {
	m := NewMenu([]capability.Leaf{
		leaf(capability.Built, "the gate sshd runs", "gate"),
		leaf(capability.Built, "show the line", "gate", "line"),
	})
	if r, _ := pick(t, m, "gate"); r != Stay {
		t.Fatalf("opening gate gave %v", r)
	}
	if got := m.List().Shown()[0]; got.Label != "this command" || got.Detail != "the gate sshd runs" {
		t.Errorf("first row %+v, want this command with its Short", got)
	}
	if got := labels(m.List()); got != "this command,line" {
		t.Errorf("gate level %q", got)
	}
	if r, l := pick(t, m, "this command"); r != Take || l.Key.String() != "gate" {
		t.Errorf("this command gave %v %q, want Take gate", r, l.Key.String())
	}
	if r, l := pick(t, m, "line"); r != Take || l.Key.String() != "gate line" {
		t.Errorf("line gave %v %q, want Take gate line", r, l.Key.String())
	}
}

// Esc on an empty search goes up one level; at the top it is Back.
func TestMenuEscGoesUp(t *testing.T) {
	m := NewMenu(testLeaves())
	pick(t, m, "database")
	pick(t, m, "postgres")
	if r, _ := m.Key(term.Key{Kind: term.KeyEsc}); r != Stay || labels(m.List()) != "postgres" {
		t.Errorf("Esc in postgres gave %v and %q, want Stay and the database level", r, labels(m.List()))
	}
	m.Key(term.Key{Kind: term.KeyEsc})
	if r, _ := m.Key(term.Key{Kind: term.KeyEsc}); r != Back {
		t.Errorf("Esc at the top gave %v, want Back", r)
	}
}

// Esc with a search clears it and stays on the level.
func TestMenuEscClearsSearchFirst(t *testing.T) {
	m := NewMenu(testLeaves())
	pick(t, m, "host")
	pick(t, m, "ssh")
	typed(m.List(), "ex")
	if r, _ := m.Key(term.Key{Kind: term.KeyEsc}); r != Stay || labels(m.List()) != "exec,list" {
		t.Errorf("Esc with a search gave %v and %q, want the ssh level again", r, labels(m.List()))
	}
}

// Ctrl-C quits from any level.
func TestMenuInterrupt(t *testing.T) {
	m := NewMenu(testLeaves())
	pick(t, m, "host")
	if r, _ := m.Key(term.Key{Kind: term.KeyInterrupt}); r != Quit {
		t.Errorf("Ctrl-C gave %v, want Quit", r)
	}
}

// The question names where the person is.
func TestMenuQuestion(t *testing.T) {
	m := NewMenu(testLeaves())
	if got := m.List().Question; got != "Which command?" {
		t.Errorf("top question %q", got)
	}
	pick(t, m, "database")
	if got := m.List().Question; got != "komando database:" {
		t.Errorf("database question %q, want komando database:", got)
	}
}

// Every built leaf of the real table can be reached by its words and is
// taken as itself; nothing in the plan only is offered.
func TestMenuReachesEveryBuiltLeaf(t *testing.T) {
	all := capability.All()
	built := 0
	for _, want := range all {
		if want.State != capability.Built {
			continue
		}
		built++
		m := NewMenu(all)
		path := want.Key.Path()
		var r Result
		var got capability.Leaf
		for _, w := range path {
			r, got = pick(t, m, w)
		}
		if r == Stay { // a command with words after it
			r, got = pick(t, m, "this command")
		}
		if r != Take || got.Key != want.Key {
			t.Errorf("%s: the menu gave %v %q", want.Key, r, got.Key)
		}
	}
	if built == 0 {
		t.Fatal("no built leaf in the table")
	}
	m := NewMenu(all)
	var walk func(depth int)
	walk = func(depth int) {
		for _, row := range slices.Clone(m.List().Shown()) {
			r, l := pick(t, m, row.Label)
			if r == Take {
				if l.State != capability.Built {
					t.Errorf("%s is offered but not built", l.Key)
				}
				continue
			}
			walk(depth + 1)
			m.Key(term.Key{Kind: term.KeyEsc})
		}
	}
	walk(0)
}

// The first screen has the name and what komando does above the question,
// numbered rows, and Esc says quit; below the top the banner is gone and
// Esc says back.
func TestMenuBannerAndNumbers(t *testing.T) {
	m := NewMenu(testLeaves())
	m.SetBanner("komando", "one safe command line")
	got := Draw(m.List(), Style{Width: 80})
	want := []string{"komando", "one safe command line", "Which command?", "> 1  database  postgres", "  2  host      ssh"}
	if !slices.Equal(got[:len(want)], want) {
		t.Fatalf("top screen:\n%s", strings.Join(got, "\n"))
	}
	if last := got[len(got)-1]; !strings.Contains(last, "Esc quit") || !strings.Contains(last, "digits jump") {
		t.Errorf("key line %q", last)
	}
	pick(t, m, "host")
	got = Draw(m.List(), Style{Width: 80})
	if got[0] != "komando host:" || !strings.HasPrefix(got[1], "> 1  ssh") {
		t.Errorf("below the top:\n%s", strings.Join(got, "\n"))
	}
	if last := got[len(got)-1]; !strings.Contains(last, "Esc back") {
		t.Errorf("key line %q", last)
	}
	m.Key(term.Key{Kind: term.KeyEsc})
	if got := Draw(m.List(), Style{Width: 80}); got[0] != "komando" {
		t.Errorf("back at the top lost the banner:\n%s", strings.Join(got, "\n"))
	}
}

// A digit opens the row it names on Enter: the menu is moved by number
// as well as by arrows.
func TestMenuNumberThenEnter(t *testing.T) {
	m := NewMenu(testLeaves())
	m.Key(term.Key{Kind: term.KeyRune, Rune: '2'})
	m.Key(term.Key{Kind: term.KeyEnter})
	if got := labels(m.List()); got != "ssh" {
		t.Fatalf("2 then Enter opened %q, want the words of host", got)
	}
}

// The banner takes rows from the page, so the key line stays in the
// window; the page is kept when a level opens or closes.
func TestMenuBannerFitsTheWindow(t *testing.T) {
	var leaves []capability.Leaf
	for _, w := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		leaves = append(leaves, leaf(capability.Built, "x", "type"+w, "list"))
	}
	m := NewMenu(leaves)
	m.SetBanner("komando", "one safe command line")
	m.Fit(12)
	if n := len(Draw(m.List(), Style{Width: 80})); n > 11 {
		t.Errorf("the top screen is %d lines in a window of 12 (11 and the line typed above)", n)
	}
	pick(t, m, "typea")
	if n := len(Draw(m.List(), Style{Width: 80})); n > 11 {
		t.Errorf("the level below is %d lines in a window of 12 (11 and the line typed above)", n)
	}
	m.Key(term.Key{Kind: term.KeyEsc})
	if n := len(Draw(m.List(), Style{Width: 80})); n > 11 {
		t.Errorf("back at the top is %d lines in a window of 12 (11 and the line typed above)", n)
	}
}
