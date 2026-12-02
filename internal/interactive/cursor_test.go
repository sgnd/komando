package interactive

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/cli/kit/term/termtest"
)

// The terminal cursor sits where the person types: at the end of the text
// of the field being asked, on the highlighted row of a list, after the
// search being typed, after "Run this?". These tests read the bytes the
// screen wrote through a small terminal (cells, carriage return, line
// feed, cursor up, cursor right, clear to the end) and look where its
// cursor ended up, so they see what a reader and a braille display see.

// recordTerm is a fake terminal that remembers how many bytes had been
// drawn each time the screen waited for a key.
type recordTerm struct {
	*fakeTerm
	marks []int
}

func (r *recordTerm) ReadKey() (term.Key, error) {
	r.marks = append(r.marks, r.out.Len())
	return r.fakeTerm.ReadKey()
}

// after runs build on a window w columns wide with the keys, and returns
// the test terminal as it stood once the last key was applied and the
// screen waited for the next one.
func after(t *testing.T, w int, keys []term.Key, build func(Terminal) error) *termtest.Emu {
	t.Helper()
	f := newFake(keys...)
	f.w = w
	rt := &recordTerm{fakeTerm: f}
	if err := build(rt); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	e := termtest.New(w)
	e.Write(f.out.String()[:rt.marks[len(keys)]])
	return e
}

// formAt is after for the form of a host add: a name, an address that
// may carry a password, a choice, a yes or no.
func formAt(t *testing.T, w int, keys ...term.Key) *termtest.Emu {
	t.Helper()
	fields := []Field{
		{Key: "arg0", Ask: "Name", Example: "web1", Required: true},
		{Key: "arg1", Ask: "Address", Example: "ssh://user@host", Required: true, Clean: func(v string) (string, bool) {
			re := regexp.MustCompile(`^(\w+://[^:@/]+):[^@]*@`)
			if re.MatchString(v) {
				return re.ReplaceAllString(v, "$1@"), true
			}
			return v, false
		}},
		{Key: "flag:system", Ask: "System", Rows: rows(Row{Value: "linux", Label: "Linux"}, Row{Value: "mac", Label: "macOS"}), Required: true},
		{Key: "flag:test", Ask: "Test it now", Rows: rows(Row{Value: "yes", Label: "Yes"}, Row{Value: "no", Label: "No"}), Required: true},
	}
	form := func([]string) (FormSpec, bool) {
		return FormSpec{Title: "komando host ssh add", Fields: fields, Line: func(a Answers) Line {
			return Line{Words: []string{"host", "ssh", "add"}, Shown: []string{"host ssh add"}, Tier: "This changes the saved hosts."}
		}}, true
	}
	return after(t, w, keys, func(tm Terminal) error {
		_, err := Build(tm, testLeaves(), Options{Form: form, Path: []string{"host", "ssh", "add"}})
		return err
	})
}

func curRow(e *termtest.Emu) int { r, _ := e.Cursor(); return r }
func curCol(e *termtest.Emu) int { _, c := e.Cursor(); return c }

func at(t *testing.T, e *termtest.Emu, row, col int) {
	t.Helper()
	if r, c := e.Cursor(); r != row || c != col {
		t.Fatalf("the cursor is at row %d, column %d; want row %d, column %d. The screen:\n%s", r, c, row, col, e.Picture())
	}
}

// "Name, like web1:" is 16 columns; the typed text starts after a space.
const afterName = len("Name, like web1:") + 1

func TestCursorSitsAfterTheFieldLabel(t *testing.T) {
	for _, w := range []int{80, 40} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			e := formAt(t, w)
			at(t, e, 1, afterName) // row 0 is the command, row 1 the field, row 2 the keys
		})
	}
}

func TestCursorFollowsTypingAndBackspace(t *testing.T) {
	for _, w := range []int{80, 40} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			at(t, formAt(t, w, text("abc")...), 1, afterName+3)
			at(t, formAt(t, w, join(text("abc"), kinds(term.KeyBackspace))...), 1, afterName+2)
			at(t, formAt(t, w, join(text("abc"), kinds(term.KeyClear))...), 1, afterName)
		})
	}
}

func TestCursorStaysOnTheFieldWhenAnErrorLineShows(t *testing.T) {
	e := formAt(t, 80, kinds(term.KeyEnter)...) // an empty required field: "an answer is needed here"
	if got := strings.Join(e.Screen(), "\n"); !strings.Contains(got, "! an answer is needed here") {
		t.Fatalf("no error line:\n%s", got)
	}
	at(t, e, 1, afterName)
}

func TestCursorStaysOnTheFieldWhenHelpOpensAndCloses(t *testing.T) {
	open := formAt(t, 80, text("?")...)
	if got := strings.Join(open.Screen(), "\n"); !strings.Contains(got, "no help for this question") {
		t.Fatalf("help is not open:\n%s", got)
	}
	at(t, open, 1, afterName)
	at(t, formAt(t, 80, text("??")...), 1, afterName)
}

func TestCursorIsOnTheSecondField(t *testing.T) {
	// the first answer stays above as "Name, like web1: web1"; the address is on row 2
	e := formAt(t, 80, join(text("web1"), kinds(term.KeyEnter))...)
	if got := e.Screen()[1]; got != "Name, like web1: web1" {
		t.Fatalf("row 1 = %q", got)
	}
	at(t, e, 2, len("Address, like ssh://user@host:")+1)
	at(t, formAt(t, 80, join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"))...), 2, len("Address, like ssh://user@host:")+1+len("root@10.0.0.5"))
}

// A password pasted into an address is drawn as ***: the cursor follows
// what is drawn, not what is typed, so it never tells how long it is.
func TestCursorOnAPasswordFieldFollowsWhatIsDrawn(t *testing.T) {
	typed := join(text("web1"), kinds(term.KeyEnter), text("ssh://bob:secret"))
	e := formAt(t, 80, typed...)
	if got := e.Screen()[2]; got != "Address, like ssh://user@host: ssh://bob:***" {
		t.Fatalf("row 2 = %q", got)
	}
	at(t, e, 2, len(e.Screen()[2]))
	if strings.Contains(strings.Join(e.Screen(), "\n"), "secret") {
		t.Error("the password is on the screen")
	}
}

func TestCursorWithAWideCharacterCountsTwoColumns(t *testing.T) {
	for _, w := range []int{80, 40} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			e := formAt(t, w, text("web\u540d\u524d")...) // two characters of two columns each
			at(t, e, 1, afterName+3+4)
		})
	}
}

// A line longer than the window wraps and the cursor is on its last
// line, in a cell of its own, never on the edge.
func TestCursorOnAWrappedAnswerIsOnItsLastLine(t *testing.T) {
	for _, w := range []int{40, 60} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			e := formAt(t, w, text(strings.Repeat("x", 45))...)
			scr := e.Screen()
			last := 0
			for i, l := range scr {
				if l != "" && strings.Trim(l, " x") == "" { // the rows of x
					last = i
				}
			}
			if curRow(e) != last {
				t.Fatalf("the cursor is on row %d, the typed text ends on row %d:\n%s", curRow(e), last, strings.Join(scr, "\n"))
			}
			if want := term.DisplayWidth(scr[last]); curCol(e) != want || curCol(e) >= w {
				t.Fatalf("column %d, want %d (the end of %q), inside %d columns", curCol(e), want, scr[last], w)
			}
		})
	}
}

func TestCursorOnAChoiceIsOnTheRowAtItsStart(t *testing.T) {
	e := formAt(t, 80, join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"), kinds(term.KeyEnter))...)
	scr := e.Screen()
	row := -1
	for i, l := range scr {
		if strings.HasPrefix(l, pointer()+" 1. Linux") {
			row = i
		}
	}
	if row < 0 {
		t.Fatalf("no highlighted row:\n%s", strings.Join(scr, "\n"))
	}
	at(t, e, row, 0)
	// Down moves the highlight, and the cursor with it
	e = formAt(t, 80, join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"), kinds(term.KeyEnter, term.KeyDown))...)
	at(t, e, row+1, 0)
	if !strings.HasPrefix(e.Screen()[row+1], pointer()+" 2. macOS") {
		t.Fatalf("row %d is not the highlighted one:\n%s", row+1, strings.Join(e.Screen(), "\n"))
	}
}

func TestCursorOnYesOrNoIsOnTheHighlightedAnswer(t *testing.T) {
	keys := join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"), kinds(term.KeyEnter, term.KeyEnter), kinds(term.KeyDown))
	e := formAt(t, 80, keys...)
	scr := e.Screen()
	if !strings.HasPrefix(scr[curRow(e)], pointer()+" 2. No") || curCol(e) != 0 {
		t.Fatalf("the cursor is at row %d, column %d:\n%s", curRow(e), curCol(e), strings.Join(scr, "\n"))
	}
}

func TestCursorAfterTheWindowIsResized(t *testing.T) {
	f := newFake(join(text("abc"), kinds(term.KeyResize))...)
	f.w, f.sizeAt = 60, map[int][2]int{4: {40, 24}} // the emulator stays 60 wide; the screen draws for 40 after the resize
	rt := &recordTerm{fakeTerm: f}
	form := func([]string) (FormSpec, bool) {
		return FormSpec{Title: "komando host ssh add", Fields: []Field{{Key: "arg0", Ask: "Name", Example: "web1", Required: true}}, Line: func(Answers) Line { return Line{} }}, true
	}
	_, _ = Build(rt, testLeaves(), Options{Form: form, Path: []string{"host", "ssh", "add"}})
	e := termtest.New(60)
	e.Write(f.out.String()[:rt.marks[4]])
	at(t, e, 1, afterName+3)
	if got := e.Screen(); len(got) < 3 || got[1] != "Name, like web1: abc" {
		t.Fatalf("after the resize: %q", got)
	}
}

func TestCursorOnTheReviewIsAfterTheQuestion(t *testing.T) {
	keys := join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter))
	e := formAt(t, 80, keys...)
	if got := e.Screen(); got[0] != "Run this?" {
		t.Fatalf("not the review:\n%s", strings.Join(got, "\n"))
	}
	at(t, e, 0, len("Run this?")+1)
}

func menuAt(t *testing.T, w int, keys ...term.Key) *termtest.Emu {
	t.Helper()
	return after(t, w, keys, func(tm Terminal) error {
		_, err := Build(tm, testLeaves(), Options{Text: textOf})
		return err
	})
}

// The menu: the cursor rests at the start of the highlighted row, as the
// design says, so a reader's review cursor lands on it.
func TestCursorOnTheMenuIsOnTheHighlightedRow(t *testing.T) {
	for _, w := range []int{80, 40} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			e := menuAt(t, w)
			if !strings.HasPrefix(e.Screen()[curRow(e)], pointer()) || curCol(e) != 0 {
				t.Fatalf("cursor at row %d, column %d:\n%s", curRow(e), curCol(e), strings.Join(e.Screen(), "\n"))
			}
			first := curRow(e)
			e = menuAt(t, w, kinds(term.KeyDown)...)
			if curRow(e) != first+1 || !strings.HasPrefix(e.Screen()[curRow(e)], pointer()) || curCol(e) != 0 {
				t.Fatalf("after Down: cursor at row %d, column %d:\n%s", curRow(e), curCol(e), strings.Join(e.Screen(), "\n"))
			}
		})
	}
}

func TestCursorOnTheMenuSearchIsAfterWhatIsTyped(t *testing.T) {
	e := menuAt(t, 80, text("/ho")...)
	scr := e.Screen()
	i := -1
	for n, l := range scr {
		if strings.HasPrefix(l, "Search:") {
			i = n
		}
	}
	if i < 0 {
		t.Fatalf("no search line:\n%s", strings.Join(scr, "\n"))
	}
	at(t, e, i, len(scr[i]))
}

func TestCursorGoesBackWhenTheFormEndsAndTheScreenIsCleared(t *testing.T) {
	// the rows are erased from where the cursor is: nothing is left, and the
	// cursor is at the start of the line the screen began on
	f := newFake(join(text("web1"), kinds(term.KeyEnter), text("root@10.0.0.5"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter))...)
	form := func([]string) (FormSpec, bool) {
		return FormSpec{Title: "komando host ssh add", Fields: []Field{
			{Key: "arg0", Ask: "Name", Example: "web1", Required: true},
			{Key: "arg1", Ask: "Address", Required: true},
		}, Line: func(Answers) Line { return Line{Words: []string{"host"}, Shown: []string{"host"}} }}, true
	}
	if _, err := Build(f, testLeaves(), Options{Form: form, Path: []string{"host", "ssh", "add"}}); err != nil {
		t.Fatal(err)
	}
	e := termtest.New(80)
	e.Write("typed line\r\n") // what the person typed above the screen stays
	e.Write(f.out.String())
	if got := strings.Join(e.Screen(), "|"); got != "typed line|" {
		t.Errorf("the screen left rows behind: %q", got)
	}
	at(t, e, 1, 0)
}

// Text that fills the window to its last column: the cursor still has a
// cell after it, so the line wraps one column early.
func TestCursorHasACellWhenTheTextFillsTheWindow(t *testing.T) {
	const w = 40
	e := formAt(t, w, text(strings.Repeat("x", w-afterName))...) // "Name, like web1: " and x's: 40 columns whole
	scr := e.Screen()
	if curRow(e) != 2 || curCol(e) != term.DisplayWidth(scr[curRow(e)]) || curCol(e) >= w {
		t.Fatalf("the cursor is at row %d, column %d:\n%s", curRow(e), curCol(e), strings.Join(scr, "\n"))
	}
}
