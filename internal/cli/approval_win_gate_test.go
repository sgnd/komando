package cli

import "testing"

// C212: on Windows, "Allow once" turns on only when the script box has
// shown its last line, as on macOS; the box's scroll bar (SCROLLINFO)
// says where it stands.
func TestWinScrolledToEnd(t *testing.T) {
	for _, c := range []struct {
		min, max, page, pos int
		want                bool
	}{
		{0, 99, 20, 0, false},  // the top of 100 lines, 20 shown
		{0, 99, 20, 79, false}, // one line short of the end
		{0, 99, 20, 80, true},  // the last line shows
		{0, 99, 20, 95, true},  // scrolled past (clamped by Windows)
		{0, 10, 20, 0, true},   // everything fits
		{0, 99, 0, 99, false},  // no page size: the fallback decides
		{0, 0, 0, 0, true},     // an empty box
	} {
		if got := winScrolledToEnd(c.min, c.max, c.page, c.pos); got != c.want {
			t.Errorf("winScrolledToEnd(%d, %d, %d, %d) = %v", c.min, c.max, c.page, c.pos, got)
		}
	}
}

// When the box's scroll bar has no page size, the place of its last
// character decides: on screen inside the box, or not.
func TestWinLastCharShown(t *testing.T) {
	for _, c := range []struct {
		y, h int
		want bool
	}{{10, 200, true}, {199, 200, true}, {200, 200, false}, {900, 200, false}, {-16, 200, false}, {0, 0, false}} {
		if got := winLastCharShown(c.y, c.h); got != c.want {
			t.Errorf("winLastCharShown(%d, %d) = %v", c.y, c.h, got)
		}
	}
}

// Only scrolling after the window showed, by keyboard or mouse input,
// counts: another program that scrolls the box with a message makes no
// input. The tick count wraps after 49 days.
func TestWinPersonScrolled(t *testing.T) {
	for _, c := range []struct {
		input, shown uint32
		want         bool
	}{
		{1000, 1000, false},    // no input since the window showed
		{999, 1000, false},     // input before it
		{1500, 1000, true},     // input after
		{5, 0xFFFFFFF0, true},  // after, across the wrap
		{0xFFFFFFF0, 5, false}, // before, across the wrap
	} {
		if got := winPersonScrolled(c.input, c.shown); got != c.want {
			t.Errorf("winPersonScrolled(%d, %d) = %v", c.input, c.shown, got)
		}
	}
}

// The working paths stay: a short script (nothing scrolls) allows at once;
// a long one allows once its end showed; with a code field Allow is the
// default (Enter after the code allows) whenever it is on, Deny otherwise.
func TestWinButtons(t *testing.T) {
	for _, c := range []struct {
		scrolls, seen, code bool
		on, def             bool
	}{
		{false, false, false, true, false}, // short script: Allow on, Deny default
		{false, false, true, true, true},   // short, with a code: Allow default
		{true, false, false, false, false}, // long, not read: Allow off
		{true, false, true, false, false},  // long, not read, with a code: Deny default
		{true, true, false, true, false},   // long, read to the end
		{true, true, true, true, true},     // long, read, with a code: Allow default again
	} {
		on, def := winButtons(c.scrolls, c.seen, c.code)
		if on != c.on || def != c.def {
			t.Errorf("winButtons(%v, %v, %v) = %v, %v", c.scrolls, c.seen, c.code, on, def)
		}
	}
}
