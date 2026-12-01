package interactive

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// searchMenu is groupMenu with the typed text already in the first
// screen's search.
func searchMenu(t *testing.T, typedText string) *Menu {
	t.Helper()
	unicodeMarks(t, true)
	m := groupMenu(0, 24)
	press(m, runeKeys("/"+typedText)...)
	return m
}

// A search on the first screen matches every level of the tree, not only
// the first word: typing post finds database postgres (UX pass 1, item 1).
func TestSearchFindsALevelBelowTheFirstWord(t *testing.T) {
	unicodeMarks(t, true)
	leaves := append(testLeaves(), leaf(capability.Built, "", "host", "winrm", "list"))
	m := NewMenu(leaves)
	m.SetText(textOf)
	m.SetGroups([]Group{{Name: "Data", Text: "Databases", Words: []string{"database"}}, {Name: "Servers", Text: "Servers", Words: []string{"host"}}}, nil)
	press(m, runeKeys("/post")...)
	got := labels(m.List())
	for _, want := range []string{"database › postgres", "database › postgres › list", "database › postgres › query"} {
		if !strings.Contains(got, want) {
			t.Errorf("a search for post shows %q, want %q in it", got, want)
		}
	}
	if strings.Contains(got, "winrm") {
		t.Errorf("a search for post shows %q: winrm is no match", got)
	}
}

// A row of a search shows its path and the one-line text of the command.
func TestSearchRowShowsItsPathAndText(t *testing.T) {
	m := searchMenu(t, "redis")
	lines := Draw(m.List(), Style{Width: 80})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "cache › redis › add") || !strings.Contains(joined, "Save a Redis cache") {
		t.Errorf("the rows do not show the path and the text of cache redis add:\n%s", joined)
	}
}

// The exact name comes first, then the names that start with the text,
// then the rest (a path that holds the text, the one-line texts).
func TestSearchRanksExactThenPrefixThenRest(t *testing.T) {
	unicodeMarks(t, true)
	leaves := []capability.Leaf{
		leaf(capability.Built, "", "host", "ssh", "list"),
		leaf(capability.Built, "", "list"),
		leaf(capability.Built, "", "database", "postgres", "list"),
		leaf(capability.Built, "", "database", "postgres", "listen"),
		leaf(capability.Built, "", "database", "postgres", "query"),
	}
	m := NewMenu(leaves)
	m.SetText(func(p []string) string {
		if strings.Join(p, " ") == "database postgres query" {
			return "run SQL and list the rows"
		}
		return ""
	})
	m.SetGroups([]Group{{Name: "Inventory", Text: "x", Words: []string{"list", "host", "database"}}}, nil)
	press(m, runeKeys("/list")...)
	got := strings.Split(labels(m.List()), ",")
	// exact (name is list): the top-level list first, then the other lists in tree order;
	// then names that start with list; then the rest
	want := []string{"list", "host › ssh › list", "database › postgres › list", "database › postgres › listen", "database › postgres › query"}
	if !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// A word that starts a name of a level in the path ranks above a match in
// the text only: post puts postgres before a text that says "post".
func TestSearchPathWordBeforeText(t *testing.T) {
	unicodeMarks(t, true)
	leaves := []capability.Leaf{
		leaf(capability.Built, "", "snippet", "run"),
		leaf(capability.Built, "", "database", "postgres", "list"),
	}
	m := NewMenu(leaves)
	m.SetText(func(p []string) string {
		if strings.Join(p, " ") == "snippet run" {
			return "run a saved command; post the reply"
		}
		return ""
	})
	m.SetGroups([]Group{{Name: "Servers", Text: "x", Words: []string{"snippet"}}, {Name: "Data", Text: "y", Words: []string{"database"}}}, nil)
	press(m, runeKeys("/post")...)
	got := strings.Split(labels(m.List()), ",")
	want := []string{"database › postgres", "database › postgres › list", "snippet › run"}
	if !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// Enter on a row of a search that is a whole command takes it, as if it
// had been picked level by level.
func TestSearchEnterOnACommandTakesIt(t *testing.T) {
	m := searchMenu(t, "redis add")
	r, l := m.Key(kEnter)
	if r != Take || !slices.Equal(l.Key.Path(), []string{"cache", "redis", "add"}) {
		t.Fatalf("Enter took %v %v, want cache redis add", r, l.Key.Path())
	}
}

// Enter on a row that is a word with words after it opens that place, and
// Esc goes up the way it came: one level at a time, then the first screen.
func TestSearchEnterOnAWordOpensThatPlace(t *testing.T) {
	m := searchMenu(t, "redis")
	if first := m.List().Current().Label; first != "cache › redis" {
		t.Fatalf("the first row is %q, want cache › redis", first)
	}
	if r, _ := m.Key(kEnter); r != Stay {
		t.Fatalf("Enter on a word returned %v, want Stay (the place opens)", r)
	}
	lines := Draw(m.List(), Style{Width: 80})
	if lines[0] != "komando › cache › redis" {
		t.Errorf("heading %q, want komando › cache › redis", lines[0])
	}
	if got := labels(m.List()); got != "add,raw" {
		t.Errorf("the place holds %q, want add,raw", got)
	}
	press(m, kEsc)
	if got := labels(m.List()); !strings.Contains(got, "redis") || !strings.Contains(got, "memcached") {
		t.Errorf("one Esc shows %q, want the words of cache", got)
	}
	press(m, kEsc)
	if got := labels(m.List()); !strings.HasPrefix(got, "Servers,Data") {
		t.Errorf("two Esc show %q, want the first screen", got)
	}
}

// A group is a level too: its name is found, and Enter opens it.
func TestSearchFindsAGroup(t *testing.T) {
	m := searchMenu(t, "serv")
	if first := m.List().Current().Label; first != "Servers" {
		t.Fatalf("the first row of a search for serv is %q, want the group Servers", first)
	}
	press(m, kEnter)
	if got := labels(m.List()); got != "host,cluster,registry,copy,snippet" {
		t.Errorf("the group holds %q, want its commands in order", got)
	}
}

// A command in no group (completion) is found and taken as before.
func TestSearchStillFindsCommandsOutsideTheGroups(t *testing.T) {
	m := searchMenu(t, "completion")
	r, l := m.Key(kEnter)
	if r != Take || l.Key.Verb != "completion" {
		t.Fatalf("Enter took %v %+v, want the word completion", r, l.Key)
	}
}

// The words of the path are drawn with > when the terminal has no ›.
func TestSearchPathInAscii(t *testing.T) {
	m := searchMenu(t, "redis")
	unicodeMarks(t, false)
	if s := strings.Join(Draw(m.List(), Style{Width: 80}), "\n"); !strings.Contains(s, "cache > redis") || strings.Contains(s, "›") {
		t.Errorf("no ASCII path:\n%s", s)
	}
}

// The search reaches every level at once: a word of the path can be typed
// with the one before it (database post).
func TestSearchTakesSeveralWords(t *testing.T) {
	m := searchMenu(t, "cache red")
	if first := m.List().Current().Label; first != "cache › redis" {
		t.Errorf("first row %q, want cache › redis", first)
	}
}
