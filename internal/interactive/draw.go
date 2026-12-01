package interactive

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
)

// Style is how a screen is drawn: the window's width, and whether colour is
// used. Colour only ever adds to a word: the highlighted row starts with
// the arrow either way, and every line reads the same without it.
type Style struct {
	Width int
	Color bool
}

// maxWidth is the widest a screen draws, whatever the window: 100 columns.
// The text beside a row is a command's short help, up to about 70 columns
// after the number and the word; 100 shows nearly all of it whole, and a
// longer line is harder to follow from the word to its text.
const maxWidth = 100

// The colours read on a light and a dark terminal alike (the status line's
// note on colorOK): bold cyan is the accent, for the arrow and the number
// and name of the row you are on; green is the second colour, for the logo,
// the one line beside it and the first word of a heading; the key line is
// dim. Whether to use them is decided once, by the caller (internal/cli
// colorOK: not with NO_COLOR, not off a terminal), and the screen reads the
// same without them: the arrow, the numbers and the words carry it.
const (
	accent = "\x1b[1;36m"
	second = "\x1b[32m"
	bold   = "\x1b[1m"
	dim    = "\x1b[2m"
	reset  = "\x1b[0m"
)

// paint puts colour c around s when the style uses colour.
func (s Style) paint(c, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return c + text + reset
}

// fullLogoHeight is the window height from which the first screen draws the
// logo block (the logo, a blank line, seven group rows, a blank line and the
// key line fit from here); a shorter window gets the name and the one line
// only, so the rows keep their room.
const fullLogoHeight = 19

// logo is the name on the first screen, five rows, with the one line
// beside its last two rows.
var logo = [...]string{
	` _                                          _`,
	`| | __  ___   _ __ ___    __ _  _ __    __| |  ___`,
	`| |/ / / _ \ | '_ ` + "`" + ` _ \  / _` + "`" + ` || '_ \  / _` + "`" + ` | / _ \`,
	`|   < | (_) || | | | | || (_| || | | || (_| || (_) |`,
	`|_|\_\ \___/ |_| |_| |_| \__,_||_| |_| \__,_| \___/`,
}

// logoGap is the columns between the logo and the line beside it.
const logoGap = 4

// logoWidth is the widest row of the logo.
var logoWidth = func() int {
	w := 0
	for _, r := range logo {
		w = max(w, term.DisplayWidth(r))
	}
	return w
}()

// wide is the width the banner is shaped for when the window's is not known.
func (l *List) wide() int {
	if l.width <= 0 {
		return maxWidth
	}
	return min(l.width, maxWidth)
}

// beside is the one line of the banner wrapped into the room beside the logo
// (at most two rows, the last two of it), and whether the logo fits at all:
// not in a short window, and not where the line would need more than two
// rows or a word would be cut.
func (l *List) beside(w int) (lines []string, ok bool) {
	if len(l.Banner) == 0 || l.compact {
		return nil, false
	}
	if len(l.Banner) < 2 || l.Banner[1] == "" {
		return nil, w >= logoWidth
	}
	room := w - logoWidth - logoGap
	if room < 1 {
		return nil, false
	}
	lines = wrap(l.Banner[1], room)
	for _, ln := range lines {
		if term.DisplayWidth(ln) > room {
			return nil, false
		}
	}
	return lines, len(lines) <= 2
}

// bannerRows is how many lines the banner takes: none without one, the
// name and the line and a blank line in a window too small for the logo,
// the logo block and a blank line otherwise.
func (l *List) bannerRows() int {
	switch {
	case len(l.Banner) == 0:
		return 0
	}
	if _, ok := l.beside(l.wide()); !ok {
		return len(l.Banner) + 1
	}
	return len(logo) + 1
}

// banner is the lines above the rows: the name drawn big with the line
// beside it, or the plain name and the line where there is no room for the
// logo. An empty banner is none.
func (l *List) banner(s Style, w int) []string {
	if len(l.Banner) == 0 {
		return nil
	}
	besideLines, ok := l.beside(w)
	if !ok {
		lines := []string{s.paint(bold, term.TruncateWidth(l.Banner[0], w))}
		if len(l.Banner) > 1 {
			lines = append(lines, s.paint(second, term.TruncateWidth(l.Banner[1], w)))
		}
		return append(lines, "")
	}
	var lines []string
	for i, art := range logo {
		row := s.paint(second, art)
		// the line sits beside the last rows, in a column of its own
		if j := i - (len(logo) - len(besideLines)); j >= 0 && j < len(besideLines) {
			row += strings.Repeat(" ", logoWidth-term.DisplayWidth(art)+logoGap) + s.paint(second, besideLines[j])
		}
		lines = append(lines, row)
	}
	return append(lines, "")
}

// crumbs is the heading of a level below the first: komando, then each word
// opened, with the last in bold and the first in the second colour.
func (s Style) crumbs(words []string, w int) string {
	sep := out.Marks(" › ")
	plain := strings.Join(words, sep)
	if !s.Color || term.DisplayWidth(plain) > w {
		return term.TruncateWidth(plain, w)
	}
	parts := make([]string, len(words))
	for i, c := range words {
		switch {
		case i == len(words)-1:
			parts[i] = s.paint(bold, c)
		case i == 0:
			parts[i] = s.paint(second, c)
		default:
			parts[i] = c
		}
	}
	return strings.Join(parts, s.paint(dim, sep))
}

// pointer is the arrow of the highlighted row; a terminal that cannot show
// it gets >.
func pointer() string { return out.Marks("➤") }

// Draw is the list as lines, top to bottom, in an order that never
// changes: the banner (first screen only) or the heading of a level, the
// question or the search being typed, the help when asked for, the rows of
// the page, a line under them when there is something to say, and the key
// line (after a blank line, on a menu). It only reads l.
func Draw(l *List, s Style) []string {
	w := min(s.Width, maxWidth)
	lines := l.banner(s, w)
	if len(l.Crumbs) > 0 {
		lines = append(lines, s.crumbs(l.Crumbs, w), "")
	}
	if l.Question != "" || !l.Numbered {
		q := l.Question
		if l.search != "" {
			q += " " + l.search
		}
		lines = append(lines, term.TruncateWidth(q, w))
	}
	if l.Numbered && (l.searching || l.search != "") {
		lines = append(lines, term.TruncateWidth(strings.TrimRight("Search: "+l.search, " "), w))
	}
	if l.help {
		help := l.Help
		if help == "" {
			help = "no help for this question"
		}
		for _, h := range wrap(help, w-2) {
			lines = append(lines, "  "+h)
		}
	}
	shown := l.Shown()
	page := shown[min(l.top, len(shown)):min(l.top+l.page, len(shown))]
	labelW := 0
	for _, r := range shown {
		labelW = max(labelW, term.DisplayWidth(term.CleanText(r.Label)))
	}
	// the rows are numbered until something is typed: from then on a digit is
	// search text, so no number is drawn that a digit would not reach
	numbered := l.Numbered && l.search == "" && !l.searching
	numW, prefixW := 0, 2 // the digits of the largest number; the columns before the label
	if numbered {
		numW = len(fmt.Sprint(len(shown)))
		prefixW += numW + 2 // the number, its dot and a space
	}
	labelW = min(labelW, max(1, (w-prefixW-2)/2))
	for i, r := range page {
		mark, on := "  ", l.top+i == l.cur
		if on {
			mark = pointer() + " "
		}
		if numbered {
			mark += fmt.Sprintf("%*d. ", numW, l.top+i+1)
		}
		label := term.TruncateWidth(term.CleanText(r.Label), labelW)
		head := mark + label
		pad, detail := "", term.CleanText(r.Detail)
		if detail != "" {
			pad = strings.Repeat(" ", labelW-term.DisplayWidth(label)+2)
			detail = term.TruncateWidth(detail, max(0, w-term.DisplayWidth(head)-term.DisplayWidth(pad)))
		}
		line := head
		if on { // the arrow, the number and the name: the row you are on
			line = s.paint(accent, head)
		}
		line += pad + detail
		if tag := term.CleanText(r.Tag); tag != "" && detail != "" && term.DisplayWidth(head+pad+detail)+2+term.DisplayWidth(tag) <= w {
			line += "  " + s.paint(dim, tag)
		}
		lines = append(lines, line)
	}
	if under := l.under(len(shown)); under != "" {
		lines = append(lines, term.TruncateWidth(under, w))
	}
	if l.Numbered {
		lines = append(lines, "") // the keys stand apart from the rows
	}
	return append(lines, s.paint(dim, l.keys(w, len(shown))))
}

// keys is the key line of the list: the words of what each key does, in
// at most w columns, the keys that matter most first. n is how many rows
// are shown.
func (l *List) keys(w, n int) string {
	if l.Numbered {
		return l.menuKeys(w, n)
	}
	esc := "Esc back"
	switch {
	case l.search != "" || l.searching:
		esc = "Esc clear"
	case l.EscQuits:
		esc = "Esc quit"
	}
	return keyLine(w, "Enter take", esc, "type to search", "? help", "Ctrl-C quit")
}

// menuKeys is the key line of a menu, short and separated by bars, in the
// order of use: the arrows, Enter, the search, the number, then how to go
// back and how to leave. With something typed q is a letter, so the line
// says how to clear it and that Ctrl-C stops. A narrow window drops the
// number, then the search, then the arrows; Enter and the keys that leave
// stay.
func (l *List) menuKeys(w, n int) string {
	if l.search != "" || l.searching {
		return keyBar(w, []string{"↑↓", "Enter open", "Esc clear", "Ctrl-C quit"}, "↑↓")
	}
	hints, jump := []string{"↑↓", "Enter open", "/ search"}, fmt.Sprintf("1-%d jump", n)
	if n > 1 {
		hints = append(hints, jump)
	}
	if !l.EscQuits {
		hints = append(hints, "Esc back")
	}
	return keyBar(w, append(hints, "Q quit"), jump, "/ search", "↑↓")
}

// keyBar joins the key hints with " | " in at most w columns. While the
// line is too wide it drops the hints named in drop, one by one in that
// order; what is left is cut at w.
func keyBar(w int, hints []string, drop ...string) string {
	for {
		line := out.Marks(strings.Join(hints, " | "))
		if term.DisplayWidth(line) <= w || len(drop) == 0 {
			return term.TruncateWidth(line, w)
		}
		hints = slices.DeleteFunc(hints, func(h string) bool { return h == drop[0] })
		drop = drop[1:]
	}
}

// keyLine joins the key hints with " · " in at most w columns. A narrow
// window drops whole hints, the least needed first: the third to the one
// before the last, in order, then the second. The first and the last
// (stop) stay.
func keyLine(w int, hints ...string) string {
	var drop []int
	for i := 2; i < len(hints)-1; i++ {
		drop = append(drop, i)
	}
	if len(hints) > 2 {
		drop = append(drop, 1)
	}
	keep := make([]bool, len(hints))
	for i := range keep {
		keep[i] = true
	}
	for {
		var shown []string
		for i, h := range hints {
			if keep[i] {
				shown = append(shown, h)
			}
		}
		line := out.Marks(strings.Join(shown, " · "))
		if term.DisplayWidth(line) <= w || len(drop) == 0 {
			return term.TruncateWidth(line, w)
		}
		keep[drop[0]], drop = false, drop[1:]
	}
}

// DrawForm is the form as lines: the command's words, then the field
// being filled (a list as Draw shows it, or the question with what is
// typed), then its key line. It only reads f.
func DrawForm(f *Form, s Style) []string {
	w := min(s.Width, maxWidth)
	lines := []string{term.TruncateWidth(term.CleanText(f.Title), w)}
	if f.notice != "" {
		for _, n := range wrap("! "+f.notice, w-2) {
			lines = append(lines, "  "+n)
		}
	}
	if f.more != nil {
		return append(lines, Draw(f.more, s)...)
	}
	if l := f.list(); l != nil {
		return append(lines, Draw(l, s)...)
	}
	x, t := f.Field(), f.Text()
	if x.Clean != nil {
		t, _ = x.Clean(t) // a pasted password is never drawn
		t = hideTyped(t)
	}
	def := ""
	if x.Default != nil {
		def = x.Default(f.answers(f.cur))
	}
	q := x.Ask + " " + t
	switch {
	case t == "" && def != "":
		q = x.Ask + " [" + def + "]"
	case t == "":
		q = x.Ask
	}
	lines = append(lines, term.TruncateWidth(q, w))
	if !f.hideHelp && x.Help != "" { // the reason and the example on first sight; ? hides them
		for _, h := range wrap(x.Help, w-2) {
			lines = append(lines, "  "+h)
		}
	}
	if f.problem != "" {
		lines = append(lines, term.TruncateWidth("  ! "+f.problem, w))
	}
	esc := "Esc back"
	if t != "" {
		esc = "Esc clear"
	}
	return append(lines, keyLine(w, "Enter next", esc, "Tab skip", "? help", "Ctrl-C quit"))
}

// DrawReview is the review as lines: the question, each whole line with a
// $ first, what running it does in words, then its keys. A line wider than
// the window wraps; no part of it is cut, so what runs is what was shown.
func DrawReview(r *Review, s Style) []string {
	w := min(s.Width, maxWidth)
	lines := []string{"Run this?"}
	for _, line := range r.lines {
		for i, part := range hardWrap("komando "+line, max(1, w-4)) {
			prefix := "    "
			if i == 0 {
				prefix = "  $ "
			}
			lines = append(lines, prefix+part)
		}
	}
	for _, t := range wrap(r.tier, w-2) {
		if t != "" {
			lines = append(lines, "  "+t)
		}
	}
	return append(lines, keyLine(w, "Enter run", "Esc back to the form", "Ctrl-C quit"))
}

// hideTyped draws a password still being typed into an address as ***:
// what follows scheme://user: up to the @, or to the end while no @ has
// come yet. Clean takes it out only once the @ shows it was one, so until
// then a host:port with no user is hidden too; only the drawing changes.
func hideTyped(s string) string {
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	rest := s[i+3:]
	c, at := strings.Index(rest, ":"), strings.Index(rest, "@")
	switch {
	case c < 0 || at >= 0 && at < c:
		return s
	case at < 0:
		return s[:i+3+c+1] + "***"
	}
	return s[:i+3+c+1] + "***" + rest[at:]
}

// hardWrap breaks s into parts of at most w columns, keeping every
// character: after the last space that fits, or inside a word wider than
// w. Put back together, the parts are s.
func hardWrap(s string, w int) []string {
	var parts []string
	var part []rune
	for _, r := range s {
		part = append(part, r)
		for len(part) > 1 && term.DisplayWidth(string(part)) > w {
			cut := len(part) - 1 // the rune that does not fit starts the next part
			for i := cut - 1; i > 0; i-- {
				if part[i] == ' ' {
					cut = i + 1
					break
				}
			}
			parts = append(parts, string(part[:cut]))
			part = append([]rune(nil), part[cut:]...)
		}
	}
	return append(parts, string(part))
}

// under is the line below the rows: why there are none, or how many more
// there are; "" when there is nothing to say.
func (l *List) under(n int) string {
	switch {
	case n == 0 && l.search != "" && l.Free:
		return "  Enter takes " + l.search + " as typed"
	case n == 0 && l.search != "":
		return "  nothing matches " + l.search
	case n == 0:
		return "  nothing to pick"
	case n > l.page:
		return fmt.Sprintf("  ... %d more: type part of a name to narrow the list", n-l.page)
	}
	return ""
}

// wrap breaks s into lines of at most w columns, at spaces; a word wider
// than w is cut.
func wrap(s string, w int) []string {
	w = max(w, 1)
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case term.DisplayWidth(line)+1+term.DisplayWidth(word) <= w:
			line += " " + word
		default:
			lines = append(lines, term.TruncateWidth(line, w))
			line = word
		}
	}
	return append(lines, term.TruncateWidth(line, w))
}
