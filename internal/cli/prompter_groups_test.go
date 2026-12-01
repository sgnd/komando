package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/out"
)

// leavingSoon are the commands that leave in v0.19.0: in no group of the
// first screen, found by search while they are there.
var leavingSoon = []string{"docker", "fs", "logs", "pkg"}

// `komando --help` and the first screen read one list of groups: each
// command of a group is in that group of the help, every group is a heading
// of the help in the same order, and no command is in two groups.
func TestMenuGroupsAndHelpAgree(t *testing.T) {
	root := treeOf(tcl)
	var heads []string
	for _, g := range root.Groups() {
		heads = append(heads, g.ID+":"+g.Title)
	}
	var want []string
	for _, g := range menuGroups {
		want = append(want, g.id+":"+g.title+":")
	}
	if !slices.Equal(heads, want) {
		t.Errorf("help headings %q, want %q", heads, want)
	}
	seen := map[string]string{}
	for _, g := range menuGroups {
		for _, w := range g.words {
			if prev, dup := seen[w]; dup {
				t.Errorf("%s is in %s and in %s", w, prev, g.id)
			}
			seen[w] = g.id
			if c := childNamed(root, w); c == nil {
				t.Errorf("group %s names %s, which is no command", g.id, w)
			} else if c.GroupID != g.id {
				t.Errorf("%s is in group %s of the menu and %q of the help", w, g.id, c.GroupID)
			}
		}
	}
	for _, w := range menuOutside {
		if _, in := seen[w]; in {
			t.Errorf("%s is in a group and outside every group", w)
		}
		if childNamed(root, w) == nil {
			t.Errorf("%s is listed as outside the groups but is no command", w)
		}
	}
}

// Every command the menu offers is in a group, outside every group on
// purpose, or on its way out: none is lost to a person who browses, or to
// one who searches.
func TestMenuGroupsHoldEveryOfferedCommand(t *testing.T) {
	var tops []string
	for _, l := range treeLeaves(tcl) {
		if w := l.Key.Path()[0]; !slices.Contains(tops, w) {
			tops = append(tops, w)
		}
	}
	for _, w := range tops {
		if menuGroupOf(w) == "" && !slices.Contains(leavingSoon, w) && !slices.Contains(menuOutside, w) {
			t.Errorf("the menu offers %q, which is in no group, not outside on purpose and not leaving", w)
		}
	}
	m := realGroupMenu(80, 24)
	press := func(k ...term.Key) {
		for _, x := range k {
			m.Key(x)
		}
	}
	for _, w := range slices.Concat(tops, menuOutside) {
		m = realGroupMenu(80, 24)
		for _, r := range "/" + w {
			press(term.Key{Kind: term.KeyRune, Rune: r})
		}
		found := false
		for _, r := range m.List().Shown() {
			found = found || r.Label == w
		}
		if !found {
			t.Errorf("a search for %q does not find it", w)
		}
	}
}

// realGroupMenu is the first screen of the real command tree, with its text
// and groups, in a window of the given size.
func realGroupMenu(w, h int) *interactive.Menu {
	m := interactive.NewMenu(treeLeaves(tcl))
	m.SetText(treeText(tcl))
	m.SetBanner(screenBanner...)
	m.SetGroups(screenGroups(), menuOutside)
	m.Resize(w, h)
	return m
}

// At 80 columns no row of the first screen and no row of a group's own
// screen is cut with an ellipsis: a sentence that is too long is shortened
// where it is written, in the command's own short help.
func TestMenuRowsAreNotCutAt80(t *testing.T) {
	was := out.UnicodeOK
	out.UnicodeOK = func() bool { return true }
	t.Cleanup(func() { out.UnicodeOK = was })
	m := realGroupMenu(80, 24)
	check := func(where string) {
		t.Helper()
		for i, line := range interactive.Draw(m.List(), interactive.Style{Width: 80}) {
			if strings.Contains(line, "…") || strings.Contains(line, "...") {
				t.Errorf("%s line %d is cut: %q", where, i, line)
			}
		}
	}
	check("first screen")
	for i := range screenGroups() {
		m.Key(term.Key{Kind: term.KeyHome})
		for range i {
			m.Key(term.Key{Kind: term.KeyDown})
		}
		m.Key(term.Key{Kind: term.KeyEnter})
		check("group " + screenGroups()[i].Name)
		m.Key(term.Key{Kind: term.KeyEsc})
	}
}

// The first screen and every group's screen as the real tree draws them at
// 80 and 120 columns, without colour: the real group list, the real group
// sentences and the commands' own short help, so a changed sentence or a
// command moved between groups shows here (the golden screens of
// internal/interactive draw a copy of the list in their tests).
func TestMenuScreensGolden(t *testing.T) {
	was := out.UnicodeOK
	out.UnicodeOK = func() bool { return true }
	t.Cleanup(func() { out.UnicodeOK = was })
	var b strings.Builder
	for _, w := range []int{80, 120} {
		draw := func(name string, m *interactive.Menu) {
			fmt.Fprintf(&b, "### %s at %d columns\n%s\n\n", name, w, strings.Join(interactive.Draw(m.List(), interactive.Style{Width: w}), "\n"))
		}
		m := realGroupMenu(w, 24)
		draw("first screen", m)
		for i, g := range screenGroups() {
			m.Key(term.Key{Kind: term.KeyHome})
			for range i {
				m.Key(term.Key{Kind: term.KeyDown})
			}
			m.Key(term.Key{Kind: term.KeyEnter})
			draw(g.Name, m)
			m.Key(term.Key{Kind: term.KeyEsc})
		}
	}
	matchGolden(t, "testdata/menu_screens_golden.txt", b.String())
}
