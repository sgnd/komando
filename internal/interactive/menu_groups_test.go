package interactive

import (
	"slices"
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
	if got := labels(m.List()); got != "Servers,Data,Access,Check,Inventory,Setup" {
		t.Fatalf("groups %q", got)
	}
	if got := m.List().Shown()[0].Detail; got != "Servers and clusters: add them, run commands, copy files" {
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
	if got := labels(m.List()); got != "host,cluster,registry,copy,snippet" {
		t.Fatalf("Servers holds %q, want host,cluster,registry,copy,snippet in the group's order", got)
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
		{"redis", "cache › redis,cache › redis › add,cache › redis › raw,cache"}, // the provider and its commands, then the noun by its help
		{"mem", "cache › memcached,cache › memcached › list,cache"},              // the same
		{"snip", "snippet,snippet › list"},                                       // the first group: the noun, and what is under it
		{"kafka", "queue"},                                                       // the help's own words
		{"docker", "docker,docker › list,cluster"},
		{"sch", "schema"},                          // in no group
		{"ssh", "ssh-gate,host,credential,import"}, // the name first, then the help that says ssh
	} {
		m = groupMenu(0, 24)
		press(m, runeKeys("/"+c.typed)...)
		if got := labels(m.List()); got != c.want {
			t.Errorf("search %q finds %q, want %q", c.typed, got, c.want)
		}
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/redis")...)
	if g := Draw(m.List(), Style{Width: 120}); !strings.HasSuffix(g[len(g)-3], "  Data") {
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
	if r, _ := m.Key(runeKeys("Q")[0]); r != Leave {
		t.Errorf("Q on the first screen gave %v, want Leave (the key line says Q quit)", r)
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/q")...)
	if m.List().search != "q" {
		t.Errorf("q after / left the search at %q, want q", m.List().search)
	}
	m = groupMenu(0, 24)
	press(m, runeKeys("/Q")...)
	if m.List().search != "Q" {
		t.Errorf("Q after / left the search at %q, want Q", m.List().search)
	}
}

// logoLine is row i of the block as it is drawn without colour.
func logoLine(i int) string {
	return logoMark[i] + strings.Repeat(" ", logoGap) + strings.TrimRight(logoWord[i], " ")
}

// The first screen's heading is a block of five rows, the three chevrons and
// the name in block letters, then a blank line: no line beside or under it,
// no tagline. In a window narrower than the block (77 cells) or shorter than
// 16 rows it is one line, the chevrons and the name.
func TestBannerIsTheBlockOrOneLine(t *testing.T) {
	unicodeMarks(t, true)
	if logoWidth != 77 {
		t.Errorf("the block is %d cells wide, want 77", logoWidth)
	}
	for _, c := range []struct{ w, h int }{{77, 24}, {80, 24}, {100, 24}, {120, 24}, {80, 16}} {
		g := Draw(groupMenu(c.w, c.h).List(), Style{Width: c.w})
		for i := range logoWord {
			if g[i] != logoLine(i) {
				t.Errorf("%dx%d: row %d is %q, want %q", c.w, c.h, i, g[i], logoLine(i))
			}
		}
		if g[5] != "" || !strings.HasPrefix(g[6], "\u27a4 1. Servers") {
			t.Errorf("%dx%d: after the block %q, %q, want a blank line and the rows", c.w, c.h, g[5], g[6])
		}
		if strings.Contains(strings.Join(g, "\n"), "One safe") {
			t.Errorf("%dx%d draws the tagline", c.w, c.h)
		}
	}
	for _, c := range []struct{ w, h int }{{76, 24}, {60, 24}, {40, 24}, {80, 15}, {80, 12}} {
		g := Draw(groupMenu(c.w, c.h).List(), Style{Width: c.w})
		if g[0] != "\u203a\u203a\u203a komando" || g[1] != "" || !strings.HasPrefix(g[2], "\u27a4 1. Servers") {
			t.Errorf("%dx%d: first lines %q, %q, %q, want the one line, a blank line, the rows", c.w, c.h, g[0], g[1], g[2])
		}
	}
	// a terminal that cannot show the full block gets the one line, in ASCII
	unicodeMarks(t, false)
	if g := Draw(groupMenu(80, 24).List(), Style{Width: 80}); g[0] != ">>> komando" {
		t.Errorf("in ASCII the heading is %q, want >>> komando", g[0])
	}
}

// The block is drawn with the full block character only (no box drawing), in
// rows of one width, strokes two cells wide.
func TestBlockIsDrawnWithFullBlocksOnly(t *testing.T) {
	for i, row := range slices.Concat(logoMark[:], logoWord[:]) {
		for _, r := range row {
			if r != '\u2588' && r != ' ' {
				t.Errorf("row %d has %q, want the full block character and spaces only", i, r)
			}
		}
	}
	for i := range logoMark {
		if term.DisplayWidth(logoMark[i]) != term.DisplayWidth(logoMark[0]) || term.DisplayWidth(logoWord[i]) != term.DisplayWidth(logoWord[0]) {
			t.Errorf("row %d is uneven", i)
		}
	}
}

// Colour: the chevrons of the block in the accent colour and the name in
// bold; the arrow and the number of the row you are on in the accent colour
// and its name bold; everything else, the key line too, in the default
// colour; none of it without colour.
func TestMenuColours(t *testing.T) {
	unicodeMarks(t, true)
	l := groupMenu(80, 24).List()
	got := Draw(l, Style{Width: 80, Color: true})
	if want := accent + logoMark[0] + reset + "   " + bold + strings.TrimRight(logoWord[0], " ") + reset; got[0] != want {
		t.Errorf("heading row %q, want %q", got[0], want)
	}
	if want := accent + "\u27a4 1." + reset + " " + bold + "Servers" + reset + "    Servers and clusters: add them, run commands, copy files"; got[6] != want {
		t.Errorf("selected row %q, want %q", got[6], want)
	}
	if strings.Contains(got[7], "\x1b") {
		t.Errorf("a row that is not selected is coloured: %q", got[7])
	}
	if want := "\u2191\u2193 | Enter open | / search | 1-6 jump | ? help | Esc or Q quit"; got[len(got)-1] != want {
		t.Errorf("key line %q, want %q", got[len(got)-1], want)
	}
	for i, line := range Draw(l, Style{Width: 80}) {
		if strings.Contains(line, "\x1b") {
			t.Errorf("line %d has an escape sequence without colour: %q", i, line)
		}
	}
	// the one-line heading in colour
	got = Draw(groupMenu(60, 24).List(), Style{Width: 60, Color: true})
	if want := accent + "\u203a\u203a\u203a" + reset + " " + bold + "komando" + reset; got[0] != want {
		t.Errorf("one-line heading %q, want %q", got[0], want)
	}
}

// In a search a row whose name is the typed text comes first, then the names
// that start with it, then the rest in their order: "lis" shows every list
// before host and doctor, whose sentences only mention a list, and the
// words nearer the top come first.
func TestSearchRanksTheNameFirst(t *testing.T) {
	for typed, want := range map[string]string{
		"cache":  "cache,cache › list,cache › memcached,cache › redis,cache › memcached › list,cache › redis › add,cache › redis › raw,Data",
		"ssh":    "ssh-gate,host,credential,import",
		"docker": "docker,docker › list,cluster",
	} {
		m := groupMenu(0, 24)
		press(m, runeKeys("/"+typed)...)
		if got := labels(m.List()); got != want {
			t.Errorf("search %q shows %q, want %q", typed, got, want)
		}
	}
	for _, typed := range []string{"lis", "list"} {
		m := groupMenu(0, 24)
		press(m, runeKeys("/"+typed)...)
		got := labels(m.List())
		if !strings.HasPrefix(got, "list,host › list,") || !strings.HasSuffix(got, ",host,doctor,Inventory") {
			t.Errorf("search %q shows %q, want list first, then the other lists, then host, doctor and Inventory by their sentences", typed, got)
		}
	}
	// exact name, then prefix, then the rest, on a plain list too
	l := NewList("Which?", "", []Row{{Value: "a", Label: "my-web", Detail: "web"}, {Value: "b", Label: "web-2"}, {Value: "c", Label: "web"}}, false)
	typed(l, "web")
	if got := values(l.Shown()); got != "c,b,a" {
		t.Errorf("web shows %q, want c,b,a (exact, prefix, rest)", got)
	}
}

// The key line, in the order of use, with bars between the keys.
func TestMenuKeyLine(t *testing.T) {
	unicodeMarks(t, true)
	last := func(m *Menu) string { g := Draw(m.List(), Style{Width: 80}); return g[len(g)-1] }
	m := groupMenu(80, 24)
	if got, want := last(m), "↑↓ | Enter open | / search | 1-6 jump | ? help | Esc or Q quit"; got != want {
		t.Errorf("first screen %q, want %q", got, want)
	}
	press(m, kEnter)
	if got, want := last(m), "↑↓ | Enter open | / search | 1-5 jump | ? help | Esc back | Q quit"; got != want {
		t.Errorf("a group %q, want %q", got, want)
	}
}

// The groups show whole from 80 columns up (the block needs 77): no row is
// cut with an ellipsis, and nothing is cut at 77 to 80.
func TestFirstScreenRowsAreNotCut(t *testing.T) {
	unicodeMarks(t, true)
	for _, w := range []int{77, 78, 79, 80, 100, 120} {
		for i, line := range Draw(groupMenu(w, 24).List(), Style{Width: w}) {
			if strings.Contains(line, "…") {
				t.Errorf("width %d line %d is cut: %q", w, i, line)
			}
		}
	}
}
