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

// The colours, and why these. Contrast of ANSI cyan and green against the
// background of ten common terminal palettes (xterm, Terminal.app Basic and
// Pro, Solarized, VS Code, GNOME Tango; WCAG ratio, estimated from the
// palettes' published values, not measured on a screen): cyan 2.0 to 10.6,
// worst on light backgrounds (xterm 2.0, Solarized light 2.9, Terminal.app
// Basic 3.0); green 2.2 to 9.7, the same shape (green is no longer used). Dim (SGR 2), which a
// terminal draws by blending the text halfway or 60% toward the background,
// reads 1.9 to 6.7 and is under 4.5 on six of the ten. The default text
// colour reads on every palette, since the person chose it. So only what
// is repeated in another form is coloured: the arrow and its number (the
// row is also the one that starts with the arrow, and its name is bold) and
// the three chevrons of the mark (decoration; the name beside them is
// bold); the words that tell a person what to do (a row's name and
// sentence, the key line, a heading) are in the default colour. Whether to use
// colour at all is decided once, by the caller (internal/cli colorOK: not
// with NO_COLOR, not off a terminal, not TERM=dumb), and the screen reads
// the same without it.
const (
	accent = "\x1b[1;36m" // bold cyan: the three chevrons, the arrow and the number of the row you are on
	bold   = "\x1b[1m"
	// dim: only the line that says how many answered lines are above the
	// form (chief, 2026-12-01); it repeats nothing a person needs to act
	dim   = "\x1b[2m"
	reset = "\x1b[0m"
)

// paint puts colour c around s when the style uses colour.
func (s Style) paint(c, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return c + text + reset
}

// bannerMark is the product's mark in one line: three chevrons (> in ASCII,
// on a terminal that cannot show them).
const bannerMark = "\u203a\u203a\u203a"

// logoMark is the mark as a block: three chevrons, five rows, strokes two
// cells wide, drawn with the full block character only. logoWord is the
// name in the same hand. The block is logoMark, a gap of logoGap cells and
// logoWord, 77 cells wide, in the accent colour and in bold.
var logoMark = [...]string{
	"██  ██  ██  ",
	" ██  ██  ██ ",
	"  ██  ██  ██",
	" ██  ██  ██ ",
	"██  ██  ██  ",
}

var logoWord = [...]string{
	"██   ██  ██████  ███    ███  █████  ███    ██ ██████   ██████ ",
	"██  ██  ██    ██ ████  ████ ██   ██ ████   ██ ██   ██ ██    ██",
	"█████   ██    ██ ██ ████ ██ ███████ ██ ██  ██ ██   ██ ██    ██",
	"██  ██  ██    ██ ██  ██  ██ ██   ██ ██  ██ ██ ██   ██ ██    ██",
	"██   ██  ██████  ██      ██ ██   ██ ██   ████ ██████   ██████ ",
}

// logoGap is the cells between the mark and the name in the block.
const logoGap = 3

// logoWidth is the width of the block.
var logoWidth = term.DisplayWidth(logoMark[0]) + logoGap + term.DisplayWidth(logoWord[0])

// blockHeight is the window height from which the first screen draws the
// block: the block, a blank line, six group rows, a blank line and the key
// line fit from here. A shorter window, or one narrower than the block, or
// a terminal that cannot show the full block character, gets the one line.
const blockHeight = 16

// wide is the width the screen is shaped for when the window's is not known.
func (l *List) wide() int {
	if l.width <= 0 {
		return maxWidth
	}
	return min(l.width, maxWidth)
}

// block says whether the banner is drawn as the block: there is a banner,
// the window is tall enough, and w columns hold it whole.
func (l *List) block(w int) bool {
	return len(l.Banner) > 0 && !l.noBanner && !l.compact && !l.noteTight && w >= logoWidth && out.UnicodeOK()
}

// bannerRows is how many lines the banner takes: none without one, the
// block and a blank line, or the one line and a blank line.
func (l *List) bannerRows() int {
	switch {
	case len(l.Banner) == 0 || l.noBanner:
		return 0
	case l.block(l.wide()):
		return len(logoWord) + 1
	}
	return 2
}

// banner is the lines above the rows: the mark in the accent colour and the
// name in bold, as a block of five rows where the window has the room, else
// as one line; then a blank line. Without colour it reads the same. No line
// beside it or under it: the name is enough. An empty banner is none.
func (l *List) banner(s Style, w int) []string {
	if len(l.Banner) == 0 || l.noBanner {
		return nil
	}
	if l.block(w) {
		var lines []string
		for i := range logoWord {
			lines = append(lines, s.paint(accent, logoMark[i])+strings.Repeat(" ", logoGap)+s.paint(bold, strings.TrimRight(logoWord[i], " ")))
		}
		return append(lines, "")
	}
	mark := out.Marks(bannerMark)
	name := term.TruncateWidth(l.Banner[0], max(0, w-term.DisplayWidth(mark)-1))
	return []string{s.paint(accent, mark) + " " + s.paint(bold, name), ""}
}

// crumbs is the heading of a level below the first: komando, then each word
// opened, with the last in bold.
func (s Style) crumbs(words []string, w int) string {
	sep := out.Marks(" › ")
	plain := strings.Join(words, sep)
	if !s.Color || term.DisplayWidth(plain) > w {
		return term.TruncateWidth(plain, w)
	}
	parts := make([]string, len(words))
	for i, c := range words {
		parts[i] = c
		if i == len(words)-1 {
			parts[i] = s.paint(bold, c)
		}
	}
	return strings.Join(parts, sep)
}

// pointer is the arrow of the highlighted row; a terminal that cannot show
// it gets >.
func pointer() string { return out.Marks("➤") }

// Picture is a screen: its lines, top to bottom, and where the terminal
// cursor rests on it (Row from the first line, Col in columns). Every
// screen says where the cursor goes in the same place it builds its lines,
// and frame.draw is the one place that puts it there. The rule: the cursor
// is at the insertion point of the field being asked (after the typed
// text, drawn as it is drawn: a hidden password adds no cell), on the
// highlighted row of a list while nothing is typed to search it, and after
// the question on the review. A person looks at the cursor to see where
// their typing goes, and a screen reader or a braille display follows it.
type Picture struct {
	Lines    []string
	Row, Col int
}

// endOf is the cursor at the end of line row of a screen w columns wide,
// in a cell of its own: a line that fills the window puts it on its last
// column. gap is how many cells it sits after the text (1 where the text
// typed next starts after a space).
func endOf(lines []string, row, gap, w int) Picture {
	return Picture{Lines: lines, Row: row, Col: min(term.DisplayWidth(lines[row])+gap, max(0, w-1))}
}

// Draw is the list as lines: see listPicture.
func Draw(l *List, s Style) []string { return listPicture(l, s).Lines }

// Draw is the list as lines, top to bottom, in an order that never
// changes: the banner (first screen only) or the heading of a level, the
// question or the search being typed, the help when asked for, the rows of
// the page, a line under them when there is something to say, and the key
// line (after a blank line, on a menu). The cursor is after the search
// while one is being typed, else at the start of the highlighted row (the
// design's rule: a reader's review cursor lands on it), else after the
// question. It only reads l.
func listPicture(l *List, s Style) Picture {
	w := min(s.Width, maxWidth)
	lines := l.banner(s, w)
	askRow, searchRow, curRow := -1, -1, -1
	if len(l.Crumbs) > 0 {
		lines = append(lines, s.crumbs(l.Crumbs, w), "")
	}
	if l.Question != "" || !l.Numbered {
		q := l.Question
		if l.search != "" {
			q += " " + l.search
		}
		lines = append(lines, term.TruncateWidth(q, w))
		askRow = len(lines) - 1
	}
	if l.Numbered && (l.searching || l.search != "") {
		lines = append(lines, term.TruncateWidth(strings.TrimRight("Search: "+l.search, " "), w))
		searchRow = len(lines) - 1
	}
	if l.help {
		for _, h := range l.helpLines(w) {
			lines = append(lines, "  "+h)
		}
	}
	shown := l.Shown()
	labelW, prefixW, numbered, numW := l.columns(shown, w)
	page := shown[min(l.top, len(shown)):min(l.top+l.page, len(shown))]
	for i, r := range page {
		mark, on := "  ", l.top+i == l.cur
		if on {
			mark = pointer() + " "
			curRow = len(lines)
		}
		if numbered {
			mark += fmt.Sprintf("%*d. ", numW, l.top+i+1)
		}
		label := term.TruncateWidth(term.CleanText(r.shown()), labelW)
		head := mark + label
		pad := ""
		parts := l.detailParts(r, w-prefixW-labelW-2)
		if len(parts) > 0 {
			pad = strings.Repeat(" ", labelW-term.DisplayWidth(label)+2)
		}
		detail := ""
		if len(parts) > 0 {
			detail = parts[0]
		}
		line := head
		if on { // the arrow and the number in colour, the name in bold
			line = s.paint(accent, strings.TrimRight(mark, " ")) + mark[len(strings.TrimRight(mark, " ")):] + s.paint(bold, label)
		}
		line += pad + detail
		if tag := term.CleanText(r.Tag); tag != "" && detail != "" && term.DisplayWidth(head+pad+detail)+2+term.DisplayWidth(tag) <= w {
			line += "  " + tag
		}
		lines = append(lines, line)
		for _, part := range parts[min(1, len(parts)):] { // the rest of a wrapped detail, under the first line
			lines = append(lines, strings.Repeat(" ", prefixW+labelW+2)+part)
		}
	}
	if under := l.under(len(shown)); under != "" {
		lines = append(lines, term.TruncateWidth(under, w))
	}
	lines = append(lines, l.noteLines(w)...)
	if l.Numbered {
		lines = append(lines, "") // the keys stand apart from the rows
	}
	lines = append(lines, l.keys(w, len(shown)))
	switch {
	case searchRow >= 0: // a menu's search, as it is typed
		return endOf(lines, searchRow, 0, w)
	case askRow >= 0 && l.search != "": // a pick list's search follows its question
		return endOf(lines, askRow, 0, w)
	case curRow >= 0:
		return Picture{Lines: lines, Row: curRow}
	case askRow >= 0: // no row to stand on: after the question
		return endOf(lines, askRow, 1, w)
	}
	return Picture{Lines: lines}
}

// columns are the columns of the rows at width w: the width of the label
// column, the columns before the label (the arrow and the number), whether
// the rows are numbered and the digits of the largest number.
func (l *List) columns(shown []Row, w int) (labelW, prefixW int, numbered bool, numW int) {
	for _, r := range shown {
		labelW = max(labelW, term.DisplayWidth(term.CleanText(r.shown())))
	}
	// the rows are numbered until something is typed: from then on a digit is
	// search text, so no number is drawn that a digit would not reach
	numbered = (l.Numbered || l.Digits) && l.search == "" && !l.searching
	prefixW = 2 // the arrow and a space
	if numbered {
		numW = len(fmt.Sprint(len(shown)))
		prefixW += numW + 2 // the number, its dot and a space
	}
	return min(labelW, max(1, (w-prefixW-2)/2)), prefixW, numbered, numW
}

// detailParts is the detail of a row in lines of at most dw columns: a
// menu's is one line, cut at dw; a pick list's wraps at spaces, so what it
// says is never cut off.
func (l *List) detailParts(r Row, dw int) []string {
	detail := strings.TrimSpace(term.CleanText(r.Detail))
	switch {
	case detail == "":
		return nil
	case l.Numbered:
		return []string{term.TruncateWidth(detail, max(0, dw))}
	}
	parts := hardWrap(detail, max(1, dw))
	for i := range parts {
		parts[i] = strings.TrimRight(parts[i], " ")
	}
	return parts
}

// shown is the label as it is drawn: the words of a path with › between
// them, or > where the terminal has no ›.
func (r Row) shown() string {
	if r.Path != "" {
		return out.Marks(r.Label)
	}
	return r.Label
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
// number, then the search, then the arrows, then the help; Enter and the
// keys that leave stay. The first screen says that Esc leaves, as Q does.
func (l *List) menuKeys(w, n int) string {
	if l.search != "" || l.searching {
		return keyBar(w, []string{"↑↓", "Enter open", "Esc clear", "Ctrl-C quit"}, "↑↓")
	}
	hints, jump := []string{"↑↓", "Enter open", "/ search"}, fmt.Sprintf("1-%d jump", n)
	if n > 1 {
		hints = append(hints, jump)
	}
	hints = append(hints, "? help")
	if l.EscQuits {
		return keyBar(w, append(hints, "Esc or Q quit"), jump, "/ search", "↑↓", "? help")
	}
	return keyBar(w, append(hints, "Esc back", "Q quit"), jump, "/ search", "↑↓", "? help")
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

// keyLine joins the key hints with " | " in at most w columns, as the
// menu's key line does (plain text, bars between the keys). A narrow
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
		line := strings.Join(shown, " | ")
		if term.DisplayWidth(line) <= w || len(drop) == 0 {
			return term.TruncateWidth(line, w)
		}
		keep[drop[0]], drop = false, drop[1:]
	}
}

// DrawForm is the form as lines: see formPicture.
func DrawForm(f *Form, s Style) []string { return formPicture(f, s).Lines }

// formPicture is the form: the command's words, then the fields answered,
// then the field being filled (a list as Draw shows it, or the question
// with what is typed), then its key line. The cursor is on the field being
// filled. It only reads f.
func formPicture(f *Form, s Style) Picture {
	w := min(s.Width, maxWidth)
	head := []string{term.TruncateWidth(term.CleanText(f.Title), w)}
	if f.notice != "" {
		for _, n := range wrap("! "+f.notice, w-2) {
			head = append(head, "  "+n)
		}
	}
	active := f.activeLines(s, w)
	answered := f.answered(s, w, len(head)+len(active.Lines))
	return Picture{
		Lines: slices.Concat(head, answered, active.Lines),
		Row:   len(head) + len(answered) + active.Row,
		Col:   active.Col,
	}
}

// answered are the lines of the fields answered so far, each its one
// line with the answer, as the line questions left them on the screen
// (decided 2026-12-01); an answer wider than the window wraps onto the lines
// under it, whole. When they do not fit above the other lines (taken: the
// heading and the field being asked), whole fields go from the top and one
// dim line says how many fields are above.
func (f *Form) answered(s Style, w, taken int) []string {
	var fields [][]string
	total := 0
	for i := 0; i < f.cur && i < len(f.fields); i++ {
		if f.shown(i) {
			g := wrapLine(f.answeredLine(i), w)
			fields, total = append(fields, g), total+len(g)
		}
	}
	limit := f.h - 1 // every screen keeps one row of the window free
	if f.h <= 0 || taken+total <= limit {
		return slices.Concat(fields...)
	}
	room := limit - taken - 1 // one line says how many fields are above
	if room < 0 {
		return nil // no row left even for that line: the field being asked goes first
	}
	var kept []string
	n := 0
	for i := len(fields) - 1; i >= 0 && len(kept)+len(fields[i]) <= room; i-- {
		kept, n = append(slices.Clone(fields[i]), kept...), n+1
	}
	return append([]string{s.paint(dim, term.TruncateWidth(fmt.Sprintf("  %d more above", len(fields)-n), w))}, kept...)
}

// wrapLine is a line of text in lines of at most w columns, the next lines
// two columns in, never cut.
func wrapLine(line string, w int) []string {
	line = term.CleanText(line)
	if term.DisplayWidth(line) <= w {
		return []string{line}
	}
	parts := hardWrap(line, max(1, w))
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		p = strings.TrimRight(p, " ")
		if i > 0 {
			p = "  " + strings.TrimLeft(p, " ")
		}
		out = append(out, p)
	}
	// the indent can push a line over w: wrap those again, in the same indent
	var fit []string
	for i, p := range out {
		if term.DisplayWidth(p) <= w || i == 0 {
			fit = append(fit, p)
			continue
		}
		for _, q := range hardWrap(strings.TrimLeft(p, " "), max(1, w-2)) {
			fit = append(fit, "  "+strings.TrimRight(q, " "))
		}
	}
	return fit
}

// answeredLine is field i as it was answered: its one line, then the
// answer; a picked row by its label, a pasted password never.
func (f *Form) answeredLine(i int) string {
	x := f.fields[i]
	a := f.answers(i)
	def := ""
	if x.Default != nil {
		def = x.Default(a)
	}
	if x.Rows != nil {
		rows := x.Rows(a)
		return strings.TrimRight(fieldLine(x, rowLabel(rows, def), false)+" "+rowLabel(rows, f.taken[x.Key]), " ")
	}
	t := f.text[x.Key]
	if x.Clean != nil {
		t, _ = x.Clean(t)
		t = hideTyped(t)
	}
	return strings.TrimRight(fieldLine(x, def, true)+" "+t, " ")
}

// activeLines are the lines of the field being asked (its one line, or
// its list), with its help after ?, a refusal, and the keys; the cursor
// is where the answer is typed (Row from the first of these lines).
func (f *Form) activeLines(s Style, w int) Picture {
	if f.nothing != nil { // nothing of its kind is saved: say so, and offer the way out
		keys := []string{"Esc back", "Ctrl-C quit"}
		if !f.needs(f.cur) {
			keys = append([]string{"Tab skip"}, keys...)
		}
		if f.nothing.Path != nil {
			keys = append([]string{"Enter add one"}, keys...)
		}
		lines := slices.Clone(wrap(f.nothing.Text, w))
		row := len(lines) - 1 // after what it says
		return endOf(append(lines, keyLine(w, keys...)), row, 1, w)
	}
	if l := f.list(); l != nil {
		problem := problemLines(f.problem, w)
		if len(problem) > 0 && f.h > 0 { // the rows give way to the refusal, whole
			shorter := *l
			shorter.Resize(f.w, f.h-2-len(problem))
			l = &shorter
		}
		drawn := listPicture(l, s)
		// why the row was refused, above the keys; the list stays
		last := len(drawn.Lines) - 1
		drawn.Lines = append(drawn.Lines[:last:last], append(problem, drawn.Lines[last])...)
		return drawn
	}
	var lines []string
	x, t := f.Field(), f.Text()
	if x.Clean != nil {
		t, _ = x.Clean(t) // a pasted password is never drawn
		t = hideTyped(t)
	}
	def := ""
	if x.Default != nil {
		def = x.Default(f.answers(f.cur))
	}
	q := fieldLine(x, def, true)
	if t != "" {
		q += " " + t
	}
	// one column less, so the cursor after the last character has a cell
	// of its own on the line
	lines = append(lines, wrapLine(q, w-1)...)
	cursor := len(lines) - 1
	if f.help { // the question and its help only after ?
		help := x.Help
		if help == "" {
			help = "no help for this question"
		}
		for _, h := range wrap(help, w-2) {
			lines = append(lines, "  "+h)
		}
	}
	if f.problem != "" { // what is allowed, and the example, on as many lines as it takes
		p := f.problem
		if x.Example != "" && !strings.Contains(f.problem, x.Example) && !strings.Contains(f.problem, ", like ") { // a refusal with its own example keeps it alone
			p += ", like " + x.Example
		}
		lines = append(lines, problemLines(p, w)...)
	}
	esc := "Esc back"
	if t != "" {
		esc = "Esc clear"
	}
	hints := []string{"Enter next", esc}
	if def != "" { // Tab takes the default, as Enter on an empty field does
		hints = append(hints, "Tab keep default")
	}
	lines = append(lines, keyLine(w, append(hints, "? help", "Ctrl-C quit")...))
	gap := 0
	if t == "" {
		gap = 1 // the text typed next starts after a space
	}
	return endOf(lines, cursor, gap, w)
}

// problemLines is why an answer was refused, from "  ! ", wrapped to the
// window with the next lines under the words, never cut. "" gives none.
func problemLines(problem string, w int) []string {
	if problem == "" {
		return nil
	}
	var lines []string
	for i, part := range hardWrap(strings.Join(strings.Fields(term.CleanText(problem)), " "), max(1, w-4)) {
		prefix := "    "
		if i == 0 {
			prefix = "  ! "
		}
		lines = append(lines, prefix+strings.TrimRight(part, " "))
	}
	return lines
}

// DrawReview is the review as lines: see reviewPicture.
func DrawReview(r *Review, s Style) []string { return reviewPicture(r, s).Lines }

// reviewPicture is the review: the question, each whole line with a $
// first, what running it does in words, then its keys. A line wider than
// the window wraps; no part of it is cut, so what runs is what was shown.
// The cursor is after the question, where the answer (Enter) is given.
func reviewPicture(r *Review, s Style) Picture {
	w := min(s.Width, maxWidth)
	var body []string // the lines of the commands, then what running them does
	for _, line := range r.lines {
		for i, part := range hardWrap("komando "+line, max(1, w-4)) {
			prefix := "    "
			if i == 0 {
				prefix = "  $ "
			}
			body = append(body, prefix+part)
		}
	}
	for _, t := range wrap(r.tier, w-2) {
		if t != "" {
			body = append(body, "  "+t)
		}
	}
	back := "Esc back to the form"
	if r.Menu { // no form was asked: Esc goes to the menu
		back = "Esc back to the menu"
	}
	keys := []string{"Enter run", back, "Ctrl-C quit"}
	if r.More { // the advanced fields wait behind O
		keys = []string{"Enter run", "O more options", back, "Ctrl-C quit"}
	}
	room := r.h - 1 - 2 // the window keeps one row free; Run this? and the keys
	if r.h <= 0 || len(body) <= room {
		r.top = 0
		return endOf(append(append([]string{"Run this?"}, body...), keyLine(w, keys...)), 0, 1, w)
	}
	// too tall: Run this?, the command's first words and the keys stay;
	// the rest scrolls in the middle under a line that says how much more
	// there is (second read, N3)
	room = max(1, room-2) // the first words, and the more line
	rest := body[1:]
	r.top = max(0, min(r.top, len(rest)-room))
	shown := rest[r.top:min(len(rest), r.top+room)]
	more := fmt.Sprintf("  %d more lines above and below: ↑↓ to read them", len(rest)-len(shown))
	switch {
	case r.top == 0:
		more = fmt.Sprintf("  %d more lines below: ↓ to read them", len(rest)-len(shown))
	case r.top+room >= len(rest):
		more = fmt.Sprintf("  %d more lines above: ↑ to read them", len(rest)-len(shown))
	}
	lines := append([]string{"Run this?", body[0]}, shown...)
	lines = append(lines, s.paint(dim, term.TruncateWidth(more, w)))
	return endOf(append(lines, keyLine(w, append([]string{"↑↓ read"}, keys...)...)), 0, 1, w)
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
