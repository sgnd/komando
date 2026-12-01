package interactive

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

func press(m *Menu, keys ...term.Key) {
	for _, k := range keys {
		m.Key(k)
	}
}

var (
	kEnter = term.Key{Kind: term.KeyEnter}
	kEsc   = term.Key{Kind: term.KeyEsc}
	kDown  = term.Key{Kind: term.KeyDown}
)

func plain(l *List, w int) string { return strings.Join(Draw(l, Style{Width: w}), "\n") }

// The first screen lists the groups, numbered, each with its own sentence;
// a group with no command the menu offers is not shown.
func TestGroupsFirstScreen(t *testing.T) {
	unicodeMarks(t, true)
	m := groupMenu(0, 24)
	if got := labels(m.List()); got != "Servers,Data,Platform,Access,Inventory,Overview,Setup" {
		t.Fatalf("groups %q", got)
	}
	if got := m.List().Shown()[0].Detail; got != "Add servers, copy files, run saved commands" {
		t.Errorf("Servers says %q", got)
	}
	bare := NewMenu([]capability.Leaf{leaf(capability.Built, "", "host", "list")})
	bare.SetGroups(testGroups, nil)
	if got := labels(bare.List()); got != "Servers" {
		t.Errorf("a menu with only host shows groups %q, want Servers", got)
	}
}

// A group opens its commands in the order the group gives, under a heading
// that shows the way; Esc goes back to the groups; the heading has no logo.
func TestGroupOpensItsCommandsInOrder(t *testing.T) {
	unicodeMarks(t, true)
	m := groupMenu(0, 24)
	press(m, kEnter)
	if got := labels(m.List()); got != "host,copy,snippet" {
		t.Fatalf("Servers holds %q, want host,copy,snippet in the group's order", got)
	}
	lines := Draw(m.List(), Style{Width: 80})
	if lines[0] != "komando › Servers" || lines[1] != "" {
		t.Errorf("heading %q, %q; want komando › Servers and a blank line", lines[0], lines[1])
	}
	if strings.Contains(strings.Join(lines, "\n"), "|/ /") {
		t.Error("a level below the first screen draws the logo")
	}
	press(m, kEnter)
	if lines := Draw(m.List(), Style{Width: 80}); lines[0] != "komando › Servers › host" {
		t.Errorf("heading %q, want komando › Servers › host", lines[0])
	}
	press(m, kEsc, kEsc)
	if got := labels(m.List()); !strings.HasPrefix(got, "Servers,Data") {
		t.Errorf("after two Esc the menu shows %q, want the groups", got)
	}
}

// The text of a command in a group is its own short help; the group's
// sentence is not part of the path that asks for it.
func TestGroupLevelsAskForTheCommandsOwnText(t *testing.T) {
	var asked []string
	m := groupMenu(0, 24)
	m.SetText(func(path []string) string { asked = append(asked, strings.Join(path, " ")); return "t" })
	press(m, kEnter)
	for _, a := range asked {
		if strings.Contains(a, "Servers") {
			t.Errorf("the text of %q was asked for under the group's name", a)
		}
	}
}

// In the ASCII fallback the heading separator is >.
func TestHeadingInASCII(t *testing.T) {
	unicodeMarks(t, false)
	m := groupMenu(0, 24)
	press(m, kEnter)
	if got := Draw(m.List(), Style{Width: 80})[0]; got != "komando > Servers" {
		t.Errorf("heading %q, want komando > Servers", got)
	}
}

// A search on the first screen looks through every command of every
// group, with the group's name beside it, and finds the commands in no
// group too.
func TestSearchFindsEveryCommandAcrossGroups(t *testing.T) {
	unicodeMarks(t, true)
	m := groupMenu(0, 24)
	press(m, runeKeys("/")...)
	for _, c := range []struct{ typed, want string }{
		{"redis", "cache"},  // in a group, by a word of its help
		{"mem", "cache"},    // the same
		{"snip", "snippet"}, // the first group
		{"kafka", "queue"},  // the help's own words
		{"docker", "cluster,docker"},
		{"sch", "schema"},                          // in no group
		{"ssh", "host,credential,import,ssh-gate"}, // its help and their help say ssh
	} {
		m = groupMenu(0, 24)
		press(m, runeKeys("/"+c.typed)...)
		if got := labels(m.List()); got != c.want {
			t.Errorf("search %q finds %q, want %q", c.typed, got, c.want)
		}
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/redis")...)
	if g := Draw(m.List(), Style{Width: 80}); !strings.HasSuffix(g[len(g)-3], "  Data") {
		t.Errorf("a found command shows %q, want its group's name at the end", g[len(g)-3])
	}
	// every command the menu offers is found by its name
	for _, g := range testGroups {
		for _, w := range g.Words {
			m = groupMenu(0, 24)
			press(m, runeKeys("/"+w)...)
			if !strings.Contains(","+labels(m.List())+",", ","+w+",") {
				t.Errorf("search %q does not find %s", w, w)
			}
		}
	}
}

// A command found in no group is taken as just its word; one in a group,
// as its leaf, and a command with words after it opens them.
func TestSearchTakesOutsideCommands(t *testing.T) {
	m := groupMenu(0, 24)
	press(m, runeKeys("/schema")...)
	r, l := m.Key(kEnter)
	if r != Take || strings.Join(l.Key.Path(), " ") != "schema" {
		t.Errorf("Enter on schema gave %v %v, want Take schema", r, l.Key.Path())
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/cache")...)
	if r, _ := m.Key(kEnter); r != Stay || labels(m.List()) != "list,memcached,redis" {
		t.Errorf("Enter on cache gave %v and %q, want its words", r, labels(m.List()))
	}
	if lines := Draw(m.List(), Style{Width: 80}); lines[0] != "komando › cache" {
		t.Errorf("heading %q, want komando › cache", lines[0])
	}
}

// ? on the first screen names the commands that are in no group.
func TestHelpNamesTheCommandsInNoGroup(t *testing.T) {
	m := groupMenu(0, 24)
	press(m, runeKeys("?")...)
	got := strings.Join(strings.Fields(plain(m.List(), 100)), " ")
	if !strings.Contains(got, "completion, guide, schema, ssh-gate, version") {
		t.Errorf("the help does not name the commands in no group:\n%s", got)
	}
}

// q closes the menu from every level; after / it is a letter.
func TestQLeavesFromEveryLevel(t *testing.T) {
	m := groupMenu(0, 24)
	if r, _ := m.Key(runeKeys("q")[0]); r != Leave {
		t.Errorf("q on the first screen gave %v, want Leave", r)
	}
	m = groupMenu(0, 24)
	press(m, kEnter, kEnter)
	if r, _ := m.Key(runeKeys("q")[0]); r != Leave {
		t.Errorf("q two levels down gave %v, want Leave", r)
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/q")...)
	if m.List().search != "q" {
		t.Errorf("q after / left the search at %q, want q", m.List().search)
	}
}

// The word komando is drawn whole, five rows, with the one line beside the
// last two rows; where it does not fit, the plain name and the line.
func TestLogoIsTheWholeWord(t *testing.T) {
	unicodeMarks(t, true)
	lines := Draw(groupMenu(80, 24).List(), Style{Width: 80})
	for i, art := range logo {
		if !strings.HasPrefix(lines[i], art) {
			t.Errorf("row %d is %q, want it to start with %q", i, lines[i], art)
		}
	}
	if len(logo) != 5 {
		t.Errorf("the logo has %d rows, want 5", len(logo))
	}
	if !strings.HasSuffix(lines[3], "One safe command line") || !strings.HasSuffix(lines[4], "for servers and data.") {
		t.Errorf("the line is not beside the last two rows:\n%s", strings.Join(lines[:5], "\n"))
	}
	if lines[5] != "" {
		t.Errorf("row 6 is %q, want a blank line", lines[5])
	}
	// a window too narrow for it, and one too short for it, get the name
	for _, c := range []struct{ w, h int }{{60, 24}, {40, 24}, {80, 16}} {
		g := Draw(groupMenu(c.w, c.h).List(), Style{Width: c.w})
		if g[0] != "komando" || !strings.HasPrefix(g[1], "One safe") {
			t.Errorf("%dx%d: first lines %q, %q, want the plain name and the line", c.w, c.h, g[0], g[1])
		}
		if strings.Contains(strings.Join(g, "\n"), "|/ /") {
			t.Errorf("%dx%d draws the logo", c.w, c.h)
		}
	}
}

// Colour: the arrow, the number and the name of the row you are on in the
// accent colour, its sentence in the normal colour, the drawing and the
// line beside it in the second colour, the key line dim; none of it
// without colour.
func TestMenuColours(t *testing.T) {
	unicodeMarks(t, true)
	l := groupMenu(80, 24).List()
	got := Draw(l, Style{Width: 80, Color: true})
	if !strings.HasPrefix(got[0], second+logo[0]+reset) {
		t.Errorf("the logo is not in the second colour: %q", got[0])
	}
	if !strings.Contains(got[4], second+"for servers and data."+reset) {
		t.Errorf("the line beside the logo is not in the second colour: %q", got[4])
	}
	if want := accent + "➤ 1. Servers" + reset + "    Add servers, copy files, run saved commands"; got[6] != want {
		t.Errorf("selected row %q, want %q", got[6], want)
	}
	if strings.Contains(got[7], "\x1b") {
		t.Errorf("a row that is not selected is coloured: %q", got[7])
	}
	if want := dim + "↑↓ | Enter open | / search | 1-7 jump | Q quit" + reset; got[len(got)-1] != want {
		t.Errorf("key line %q, want %q", got[len(got)-1], want)
	}
	for i, line := range Draw(l, Style{Width: 80}) {
		if strings.Contains(line, "\x1b") {
			t.Errorf("line %d has an escape sequence without colour: %q", i, line)
		}
	}
}

// The key line, in the order of use, with bars between the keys.
func TestMenuKeyLine(t *testing.T) {
	unicodeMarks(t, true)
	last := func(m *Menu) string { g := Draw(m.List(), Style{Width: 80}); return g[len(g)-1] }
	m := groupMenu(80, 24)
	if got, want := last(m), "↑↓ | Enter open | / search | 1-7 jump | Q quit"; got != want {
		t.Errorf("first screen %q, want %q", got, want)
	}
	press(m, kEnter)
	if got, want := last(m), "↑↓ | Enter open | / search | 1-3 jump | Esc back | Q quit"; got != want {
		t.Errorf("a group %q, want %q", got, want)
	}
}

// The first screen is drawn the same at every window of one size, and the
// groups show whole at 80 columns: no row is cut with an ellipsis.
func TestFirstScreenRowsAreNotCut(t *testing.T) {
	unicodeMarks(t, true)
	for _, w := range []int{70, 80, 100, 120} {
		for i, line := range Draw(groupMenu(w, 24).List(), Style{Width: w}) {
			if strings.Contains(line, "…") {
				t.Errorf("width %d line %d is cut: %q", w, i, line)
			}
		}
	}
}
