package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/out"
)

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
		if menuGroupOf(w) == "" && !slices.Contains(menuOutside, w) {
			t.Errorf("the menu offers %q, which is in no group and not outside on purpose", w)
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

// The menu and `komando --help` read one list: every command that --help
// shows in a group (not hidden) is a word of the same group in the menu or
// is outside every group on purpose, and every word of a group is in that
// group of --help. The headings agree and come in the same order. (Within a
// group the menu keeps the order of use; --help sorts by name, so only the
// members are compared there.) This test failed when `login` and `logout`
// were in --help under Access and in neither list of the menu.
func TestMenuAndHelpReadOneList(t *testing.T) {
	root := treeOf(tcl)
	helpMembers := map[string][]string{}
	for _, c := range root.Commands() {
		if c.GroupID == "" || c.Hidden || !c.IsAvailableCommand() {
			continue
		}
		helpMembers[c.GroupID] = append(helpMembers[c.GroupID], c.Name())
	}
	for _, g := range menuGroups {
		have := slices.Clone(g.words)
		slices.Sort(have)
		want := slices.Clone(helpMembers[g.id])
		// the commands the menu keeps outside every group are listed in --help under Setup
		if g.id == "setup" {
			want = slices.DeleteFunc(want, func(w string) bool { return slices.Contains(menuOutside, w) })
		}
		slices.Sort(want)
		if !slices.Equal(have, want) {
			t.Errorf("group %s: the menu has %q, --help has %q", g.id, have, want)
		}
	}
	for _, w := range menuOutside {
		if c := childNamed(root, w); c == nil || c.GroupID != "setup" {
			t.Errorf("%s is outside every group of the menu, but --help does not list it under Setup", w)
		}
	}
}

// Access holds the four commands of --help, in the order --help shows them
// (credential, login, logout, vpn), and its line on the first screen names
// the cloud logins.
func TestAccessGroupHoldsTheCloudLogins(t *testing.T) {
	for _, g := range menuGroups {
		if g.id != "access" {
			continue
		}
		if want := []string{"credential", "login", "logout", "vpn"}; !slices.Equal(g.words, want) {
			t.Errorf("Access holds %q, want %q", g.words, want)
		}
		if !strings.Contains(g.text, "cloud logins") {
			t.Errorf("the Access line says %q: it names no cloud logins", g.text)
		}
		return
	}
	t.Fatal("no Access group")
}

// The cloud logins are rows of the menu: login opens aws, and gcp and azure
// (not built yet) say so on their own line; logout opens aws.
func TestLoginAndLogoutAreRowsOfTheMenu(t *testing.T) {
	m := realGroupMenu(100, 40)
	enter, down := term.Key{Kind: term.KeyEnter}, term.Key{Kind: term.KeyDown}
	m.Key(down)
	m.Key(down)
	m.Key(enter) // Access
	rows := func() map[string]string {
		got := map[string]string{}
		for _, r := range m.List().Shown() {
			got[r.Value] = r.Detail
		}
		return got
	}
	access := rows()
	for _, w := range []string{"credential", "login", "logout", "vpn"} {
		if access[w] == "" {
			t.Fatalf("Access has no row %q (rows %v)", w, access)
		}
	}
	if strings.Contains(access["login"], "person only") {
		t.Errorf("the login row says %q: person only is said on the review", access["login"])
	}
	m.Key(down) // login
	m.Key(enter)
	login := rows()
	if login["aws"] == "" || !strings.Contains(login["gcp"], "later release") || !strings.Contains(login["azure"], "later release") {
		t.Errorf("login opens %v: aws, and gcp and azure that say they are not built yet", login)
	}
	m.Key(term.Key{Kind: term.KeyEsc})
	m.Key(down)
	m.Key(enter) // logout
	if logout := rows(); logout["aws"] == "" {
		t.Errorf("logout opens %v, want aws", logout)
	}
}

// Every visible runnable leaf of the command tree is a row of the menu, or a
// command nobody is filled in for (promptSkip): the menu starts from the tree,
// not from the capability table, so a command that works cannot be missing
// (`login aws` was, because the table does not carry it). Written with its
// own walk of the tree.
func TestEveryVisibleLeafOfTheTreeIsAMenuRow(t *testing.T) {
	root := treeOf(tcl)
	rows := map[string]bool{}
	for _, l := range treeLeaves(tcl) {
		rows[strings.Join(l.Key.Path(), " ")] = true
	}
	var walk func(c *cobra.Command, path []string)
	count := 0
	walk = func(c *cobra.Command, path []string) {
		openPath(root, path)
		c, _, _ = root.Find(path)
		for _, sub := range c.Commands() {
			p := append(slices.Clone(path), sub.Name())
			if sub.Hidden || sub.Name() == helpCommandName || slices.Contains(promptSkip, p[0]) {
				continue
			}
			openPath(root, p)
			sub, _, _ = root.Find(p)
			if len(sub.Commands()) > 0 {
				walk(sub, p)
			}
			if sub.Runnable() && sub.Annotations[groupOnly] != "true" && !sub.HasAvailableSubCommands() {
				count++
				if !rows[strings.Join(p, " ")] {
					t.Errorf("%q works and is in --help, but is no row of the menu", strings.Join(p, " "))
				}
			}
		}
	}
	walk(root, nil)
	if count < 300 {
		t.Fatalf("only %d leaves were walked: the walk did not reach the tree", count)
	}
}

// Every row of the menu is a command the tree has: no row for a command that
// is gone.
func TestEveryMenuRowIsInTheTree(t *testing.T) {
	root := treeOf(tcl)
	for _, l := range treeLeaves(tcl) {
		p := l.Key.Path()
		openPath(root, p)
		c, rest, err := root.Find(p)
		if err != nil || len(rest) != 0 || c == root {
			t.Errorf("the menu has a row %q the tree does not have (%v)", strings.Join(p, " "), err)
		}
	}
}

// `komando --help` lists each group's commands in the order of the menu (the
// order of daily use, not A to Z), and `komando` alone lists them in that
// order too: one list, one order. The commands the menu keeps outside every
// group follow Setup's own, in the order of menuOutside.
func TestHelpListsEachGroupInTheMenusOrder(t *testing.T) {
	root := newRoot(tcl)
	usage := root.UsageString()
	sections := map[string][]string{}
	var heading string
	for _, l := range strings.Split(usage, "\n") {
		switch {
		case strings.HasSuffix(l, ":") && !strings.HasPrefix(l, " "):
			heading = strings.TrimSuffix(l, ":")
		case strings.HasPrefix(l, "  ") && heading != "":
			if f := strings.Fields(l); len(f) > 0 {
				sections[heading] = append(sections[heading], f[0])
			}
		default:
			heading = ""
		}
	}
	for _, g := range menuGroups {
		want := slices.Clone(g.words)
		if g.id == "setup" {
			want = append(want, menuOutside...)
		}
		if got := sections[g.title]; !slices.Equal(got, want) {
			t.Errorf("--help lists %s as %q, the menu's order is %q", g.title, got, want)
		}
	}
}

// Every row of the menu opens a form (nothing to ask gives a form of no
// field, and the review comes at once), except the two cloud logins that say
// they are not built yet: no command with something to ask is left to the
// line questions, and no form is made for a command that is gone. (The first
// run of this walk, 2026-12-02, found login aws, login azure, login gcp and
// logout aws missing from the menu, and nothing else.)
func TestEveryMenuRowOpensItsForm(t *testing.T) {
	fillTest(t)
	s := &screenForms{cl: tcl}
	rows := 0
	for _, l := range treeLeaves(tcl) {
		p := l.Key.Path()
		rows++
		if _, ok := s.form(p); !ok && !slices.ContainsFunc(menuNotBuilt, func(nb []string) bool { return slices.Equal(nb, p) }) {
			t.Errorf("the menu row %q opens no form", strings.Join(p, " "))
		}
	}
	if rows < 300 {
		t.Fatalf("only %d rows were walked", rows)
	}
}
