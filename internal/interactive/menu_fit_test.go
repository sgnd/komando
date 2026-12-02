package interactive

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

// bigMenu is a flat menu of many commands: more rows than any page.
func bigMenu(width, height int) *Menu {
	var leaves []capability.Leaf
	for i := range 40 {
		leaves = append(leaves, leaf(capability.Built, "x", fmt.Sprintf("word%02d", i), "list"))
	}
	m := NewMenu(leaves)
	m.SetBanner("komando")
	m.Resize(width, height)
	return m
}

// Whatever is on the screen, it is never more lines than the window has,
// with the line the person typed above it: the help wraps to several lines
// and those lines count; so does the search line, the heading and the
// banner. A full page, with ? on, with a search running, at the bottom of
// the list, at 80x12, 80x19 and 80x24, at every level.
func TestEveryScreenFitsTheWindow(t *testing.T) {
	unicodeMarks(t, true)
	enter, down, end := term.Key{Kind: term.KeyEnter}, term.Key{Kind: term.KeyDown}, term.Key{Kind: term.KeyEnd}
	levels := map[string]func(h int) *Menu{
		"first screen": func(h int) *Menu { return groupMenu(80, h) },
		"a group":      func(h int) *Menu { m := groupMenu(80, h); press(m, append(runeKeys("2"), enter)...); return m },
		"two levels": func(h int) *Menu {
			m := groupMenu(80, h)
			press(m, append(runeKeys("2"), enter, down, enter)...)
			return m
		},
		"a long level":  func(h int) *Menu { return bigMenu(80, h) },
		"a long, below": func(h int) *Menu { m := bigMenu(80, h); press(m, enter); return m },
	}
	states := map[string][]term.Key{
		"plain":           nil,
		"help":            runeKeys("?"),
		"search":          runeKeys("/e"),
		"search, bottom":  append(runeKeys("/e"), end),
		"help, bottom":    append(runeKeys("?"), end),
		"typed, no match": runeKeys("zzzz"),
	}
	for _, h := range []int{12, 19, 24} {
		for ln, mk := range levels {
			for sn, keys := range states {
				m := mk(h)
				press(m, keys...)
				got := Draw(m.List(), Style{Width: 80})
				if len(got) > h-1 {
					t.Errorf("%s, %s, 80x%d: %d lines, want at most %d:\n%s", ln, sn, h, len(got), h-1, plain(m.List(), 80))
				}
			}
		}
	}
}

// The highlighted row stays on the page that is drawn, however the page
// shrank (help on, a search running).
func TestHighlightedRowStaysOnTheShrunkPage(t *testing.T) {
	unicodeMarks(t, true)
	m := bigMenu(80, 19)
	press(m, term.Key{Kind: term.KeyEnter}, term.Key{Kind: term.KeyEnd})
	press(m, runeKeys("?")...)
	found := false
	for _, line := range Draw(m.List(), Style{Width: 80}) {
		found = found || strings.HasPrefix(line, "\u27a4")
	}
	if !found {
		t.Errorf("no highlighted row after ? at the end of a long list:\n%s", plain(m.List(), 80))
	}
}
