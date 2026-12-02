// Package interactive is komando's interactive mode: the screens that
// help a person build a command line (C162). It returns the line as
// argv; internal/cli runs it as if it was typed, so every check of a typed
// line still applies. It reads keys and draws, nothing more: no command
// runs here (TestInteractiveImports).
package interactive

import (
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Row is one entry of a list: the value it stands for, the name shown and
// a detail beside it.
type Row struct {
	Value, Label, Detail string
	// Tag is a short word drawn dim after the detail when the line has room
	// for it: the group a command found by search belongs to.
	Tag string
	// Path, when set, is the words of a command found by search from the top
	// of the tree (database postgres add), with a space between them: the row
	// is ranked on its own words, the last one its name. Label is the same
	// words with › between them.
	Path string
}

// name is the word a search ranks a row by: the last word of its path, else
// its label.
func (r Row) name() string {
	if f := strings.Fields(r.Path); len(f) > 0 {
		return f[len(f)-1]
	}
	return r.Label
}

// words is the text a search looks through for the name and the path of a
// row, lower case: the path's words with a space between them.
func (r Row) words() string {
	if r.Path != "" {
		return strings.ToLower(r.Path)
	}
	return strings.ToLower(r.Label)
}

// Result is what a key did to a screen.
type Result int

const (
	Stay   Result = iota // nothing ends: draw again
	Take                 // a value was taken
	Back                 // Esc on an empty search: one level back
	Leave                // q on an empty search: the whole menu closes, nothing runs
	Quit                 // Ctrl-C: nothing runs
	Switch               // a form asks to go to another command (Form.SwitchTo)
	More                 // O on a review: ask the more options
)

// MaxRows is how many rows a list shows at once, as the line prompts do
// (promptMaxRows); typing narrows it.
const MaxRows = 30

// List is a list with type-to-search. Free: when no row matches, Enter
// takes the typed text as it is (a selector such as @web or tag:prod).
type List struct {
	Question string
	Help     string
	Rows     []Row
	Free     bool
	// Banner is the first screen's name (the first element): drawn above the
	// rows as a block of the three chevrons and the name in block letters, or
	// as one line in a window too small for the block.
	Banner []string
	// Crumbs is the heading of a level below the first: the words from the
	// top ("komando", a group, a command), drawn as one line with a blank
	// line after it instead of a question.
	Crumbs []string
	// SearchRows, when set, are the rows a search looks through instead of
	// Rows: the first screen lists groups, and a search there finds every
	// command of every group.
	SearchRows []Row
	// SearchFunc makes SearchRows the first time a search needs them, for a
	// tree too large to list before anyone types.
	SearchFunc func() []Row
	// Numbered draws the number of each row, and a digit typed on an empty
	// search jumps to that row (more digits make a longer number). It makes
	// the list a menu: / starts the search, and q leaves.
	// Text a person types in a list of names is search, so only the menu is
	// numbered.
	Numbered bool
	// Digits draws the number of each row and a digit on an empty search
	// moves to that row, as on a menu, but nothing else of a menu: a pick
	// list of a form (the old numbered line lists, kept: owner, 2026-12-01).
	Digits bool
	// Note is one sentence drawn under the rows of a menu, in the normal
	// colour, until something is typed: what the person can do first (the
	// first screen of an empty data folder). "" is none.
	Note string
	// EscQuits says Esc leaves the screen instead of going back: the top
	// level of the menu.
	EscQuits bool

	search    string
	searching bool // a menu's search was started with /: every key is text now
	compact   bool // the window is too short for the block banner (Resize)
	width     int  // the window's width, when it is known (Resize); 0 is wide enough
	height    int  // the window's height, when it is known (Resize); 0 is no limit
	noBanner  bool // the banner is left out: help and the rows need its lines
	noteTight bool // the banner is the one line: the note and the rows need its lines
	help      bool // the help line is shown
	cur       int  // the highlighted row, in Shown
	top       int  // the first row of the page, in Shown
	page      int  // rows on the page that starts at top
	budget    int  // lines the rows have, when the window's height is known (fit); 0 is no limit
	num       int  // the number being typed on a numbered list
}

// NewList is a list of rows with nothing typed, the first row highlighted.
func NewList(question, help string, rows []Row, free bool) *List {
	return &List{Question: question, Help: help, Rows: rows, Free: free, page: MaxRows}
}

// Fit sets the page to a window of height rows: at most MaxRows, at
// least one.
func (l *List) Fit(height int) { l.Resize(0, height) }

// Resize sets the page to a window of width columns and height rows.
func (l *List) Resize(width, height int) {
	l.width, l.height = width, height
	l.compact = height < blockHeight
	l.fit()
}

// fit sets the page: the rows that fit in the window once every other line
// of the screen is counted, each wrapped line of the help included, with
// the line the person typed above the screen. The page is worked out again
// when the window changes, when help opens or closes and when the search
// changes, because each of them changes the other lines. With the help
// open, the banner gives way if the rows would not have three lines
// otherwise; in a window too small for even that, one row stays.
func (l *List) fit() {
	l.noBanner, l.noteTight = false, false
	if l.height <= 0 {
		l.budget = 0
		l.scroll()
		return
	}
	avail := l.height - 1
	rest := l.otherLines()
	page := avail - rest - l.bannerRows()
	if l.Note != "" && page < len(l.Shown()) && l.block(l.wide()) { // the note must not push a group off the screen
		l.noteTight = true
		page = avail - rest - l.bannerRows()
	}
	if need := min(3, len(l.Shown())); page < need && l.bannerRows() > 0 {
		if alone := avail - rest; alone > page {
			page, l.noBanner = alone, true
		}
	}
	l.budget = max(1, page)
	l.scroll()
}

// pageAt is how many rows the page that starts at top holds: at most
// MaxRows, and as many as fit in the lines the rows have, a row that wraps
// counting each of its lines; one at least.
func (l *List) pageAt(top int) int {
	if l.budget <= 0 {
		return MaxRows
	}
	if l.Numbered { // one line a row: no detail wraps
		return max(1, min(MaxRows, l.budget))
	}
	shown := l.Shown()
	w := l.wide()
	labelW, prefixW, _, _ := l.columns(shown, w)
	used, n := 0, 0
	for i := top; i < len(shown) && n < MaxRows; i++ {
		lines := max(1, len(l.detailParts(shown[i], w-prefixW-labelW-2)))
		if n > 0 && used+lines > l.budget {
			break
		}
		used, n = used+lines, n+1
	}
	return max(1, n)
}

// otherLines is the lines of the screen that are neither rows nor banner:
// the heading or the question, the search line, the help (wrapped as it is
// drawn), the line under the rows (counted always: it is there when rows
// are left out), the blank line before a menu's keys and the key line.
func (l *List) otherLines() int {
	n := 2 // the line under the rows, the key line
	if len(l.Crumbs) > 0 {
		n += 2
	}
	if l.Question != "" || !l.Numbered {
		n++
	}
	if l.Numbered && (l.searching || l.search != "") {
		n++
	}
	if l.Numbered {
		n++
	}
	if l.help {
		n += len(l.helpLines(l.wide()))
	}
	n += len(l.noteLines(l.wide()))
	return n
}

// noteLines is the note as it is drawn at width w, wrapped; none while a
// search runs, which uses the rows for its results.
func (l *List) noteLines(w int) []string {
	if l.Note == "" || !l.Numbered || l.searching || l.search != "" {
		return nil
	}
	return wrap(l.Note, w)
}

// helpLines is the help as it is drawn: wrapped to w, two columns in.
func (l *List) helpLines(w int) []string {
	help := l.Help
	if help == "" {
		help = "no help for this question"
	}
	return wrap(help, w-2)
}

// Shown is the rows that match the search: on name and detail, ignoring
// case, the same match as the line prompts, the best match first.
func (l *List) Shown() []Row {
	if l.search == "" {
		return l.Rows
	}
	want := strings.ToLower(l.search)
	rows := l.Rows
	if l.SearchRows == nil && l.SearchFunc != nil {
		l.SearchRows = l.SearchFunc()
	}
	if l.SearchRows != nil {
		rows = l.SearchRows
	}
	// a row whose name is the typed text comes first, then the names that
	// start with it, then the rows whose path starts with it (a word of a
	// level above), then the rest, each in the order the rows have
	var exact, prefix, onPath, rest []Row
	for _, r := range rows {
		if !strings.Contains(r.words()+" "+strings.ToLower(r.Detail+" "+r.Tag), want) {
			continue
		}
		switch name := strings.ToLower(r.name()); {
		case name == want || r.Path != "" && r.words() == want:
			exact = append(exact, r)
		case strings.HasPrefix(name, want):
			prefix = append(prefix, r)
		case r.Path != "" && pathHas(strings.Fields(r.Path), want):
			onPath = append(onPath, r)
		default:
			rest = append(rest, r)
		}
	}
	// in a kind that names what was typed the words nearer the top come first
	// (list before host list), and rows at the same depth keep the order the
	// rows have; the rest stay in the order of the tree
	for _, kind := range [][]Row{exact, prefix, onPath} {
		slices.SortStableFunc(kind, func(a, b Row) int { return len(strings.Fields(a.Path)) - len(strings.Fields(b.Path)) })
	}
	return slices.Concat(exact, prefix, onPath, rest)
}

// pathHas says whether a word of the path starts with want, or the words of
// the path from some word on start with it (database post).
func pathHas(path []string, want string) bool {
	for i := range path {
		if strings.HasPrefix(strings.ToLower(strings.Join(path[i:], " ")), want) {
			return true
		}
	}
	return false
}

// Current is the highlighted row; the zero Row when nothing is shown.
func (l *List) Current() Row {
	if s := l.Shown(); l.cur < len(s) {
		return s[l.cur]
	}
	return Row{}
}

// Key applies one key. Take comes with the value taken.
func (l *List) Key(k term.Key) (Result, string) {
	r, v := l.key(k)
	l.fit() // the help, the search line and the rows shown may have changed
	return r, v
}

func (l *List) key(k term.Key) (Result, string) {
	n := len(l.Shown())
	digit := k.Kind == term.KeyRune && (l.Numbered || l.Digits) && l.search == "" && !l.searching && k.Rune >= '0' && k.Rune <= '9'
	if !digit {
		l.num = 0 // any other key ends the number
	}
	switch k.Kind {
	case term.KeyRune:
		if digit {
			l.jump(int(k.Rune-'0'), n)
			return Stay, ""
		}
		fresh := l.search == "" && !l.searching // nothing typed, no search started
		switch {
		case k.Rune == '?' && fresh:
			l.help = !l.help
			return Stay, ""
		case k.Rune == '/' && fresh && l.Numbered:
			l.searching = true
			return Stay, ""
		case (k.Rune == 'q' || k.Rune == 'Q') && fresh && l.Numbered:
			return Leave, "" // close the menu (the key line says Q quit); after / or a letter, q and Q are text
		}
		l.setSearch(l.search + string(k.Rune))
	case term.KeyPaste:
		l.setSearch(l.search + term.CleanText(k.Text))
	case term.KeyBackspace:
		if r := []rune(l.search); len(r) > 0 {
			l.setSearch(string(r[:len(r)-1]))
		}
	case term.KeyClear:
		l.setSearch("")
	case term.KeyUp:
		l.move(-1, n)
	case term.KeyDown:
		l.move(1, n)
	case term.KeyPageUp:
		l.move(-l.page, n)
	case term.KeyPageDown:
		l.move(l.page, n)
	case term.KeyHome:
		l.move(-n, n)
	case term.KeyEnd:
		l.move(n, n)
	case term.KeyEnter:
		switch {
		case n > 0:
			return Take, l.Current().Value
		case l.Free && l.search != "":
			return Take, l.search
		}
	case term.KeyEsc:
		if l.search == "" && !l.searching {
			return Back, ""
		}
		l.setSearch("")
		l.searching = false
	case term.KeyEOF:
		// Ctrl-D, as in a shell: on nothing typed it leaves, as Q and Esc do
		// (the menu closes; a list of a form goes back); with text it does nothing
		if l.search == "" && !l.searching {
			if l.Numbered {
				return Leave, ""
			}
			return Back, ""
		}
	case term.KeyInterrupt:
		return Quit, ""
	}
	return Stay, ""
}

// setSearch narrows the list to s and starts again at its first row.
func (l *List) setSearch(s string) {
	l.search, l.cur, l.top = s, 0, 0
	l.help = false // typing starts the search: the help paragraph under the question goes
}

// jump adds digit d to the number being typed and moves to that row. A
// number past the last row starts again with d alone; row 0 does not
// exist, so nothing moves for it.
func (l *List) jump(d, n int) {
	l.num = l.num*10 + d
	if l.num > n {
		l.num = d
	}
	if l.num >= 1 && l.num <= n {
		l.cur = l.num - 1
		l.scroll()
	}
}

// move moves the highlight by d rows, never past either end.
func (l *List) move(d, n int) {
	if n == 0 {
		return
	}
	l.cur = max(0, min(n-1, l.cur+d))
	l.scroll()
}

// scroll keeps the highlighted row on the page, and sets how many rows the
// page holds.
func (l *List) scroll() {
	if l.cur < l.top {
		l.top = l.cur
	}
	for l.cur >= l.top+l.pageAt(l.top) {
		l.top++
	}
	l.page = l.pageAt(l.top)
}
