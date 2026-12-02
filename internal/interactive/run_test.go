package interactive

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

// fakeTerm is a terminal with nothing behind it: scripted keys in, the
// bytes drawn out. No raw mode, no pty.
type fakeTerm struct {
	keys      []term.Key
	end       error // what ReadKey says when the keys are used up
	w, h      int
	out       strings.Builder
	suspended int
	sizeAt    map[int][2]int // after n keys were read, the window is this size
	read      int
}

func (f *fakeTerm) ReadKey() (term.Key, error) {
	if len(f.keys) == 0 {
		return term.Key{}, f.end
	}
	k := f.keys[0]
	f.keys = f.keys[1:]
	f.read++
	if s, ok := f.sizeAt[f.read]; ok {
		f.w, f.h = s[0], s[1]
	}
	return k, nil
}

func (f *fakeTerm) Write(p []byte) (int, error) { return f.out.Write(p) }
func (f *fakeTerm) Size() (int, int)            { return f.w, f.h }
func (f *fakeTerm) Suspend() error              { f.suspended++; return nil }
func (f *fakeTerm) Restore()                    {}

func newFake(keys ...term.Key) *fakeTerm {
	return &fakeTerm{keys: keys, end: io.EOF, w: 80, h: 24}
}

func kinds(ks ...term.KeyKind) []term.Key {
	var out []term.Key
	for _, k := range ks {
		out = append(out, term.Key{Kind: k})
	}
	return out
}

func text(s string) []term.Key {
	var out []term.Key
	for _, r := range s {
		out = append(out, term.Key{Kind: term.KeyRune, Rune: r})
	}
	return out
}

func join(parts ...[]term.Key) []term.Key {
	var out []term.Key
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Enter on a word opens it, Enter on a whole command takes it: the words
// come back as the person would have typed them.
func TestBuildReturnsTheWordsOfTheCommand(t *testing.T) {
	// top level: database, host. Down to host, then ssh, then exec.
	f := newFake(kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter)...)
	got, err := Build(f, testLeaves(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "ssh", "exec"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
}

// Typing narrows the list, as it does in every list.
func TestBuildTypeToSearch(t *testing.T) {
	f := newFake(join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter))...)
	got, err := Build(f, testLeaves(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
}

// Esc goes up one level; Esc at the top leaves the menu: nothing runs.
func TestBuildEscGoesUpThenLeaves(t *testing.T) {
	f := newFake(kinds(term.KeyEnter, term.KeyEsc, term.KeyEsc)...)
	got, err := Build(f, testLeaves(), Options{})
	if !errors.Is(err, ErrQuit) || got != nil {
		t.Fatalf("got %q, %v; want ErrQuit and no words", got, err)
	}
	if f.read != 3 {
		t.Errorf("read %d keys, want 3: the first Esc only went up", f.read)
	}
}

// Ctrl-C stops at once, at any level: nothing runs.
func TestBuildCtrlCStops(t *testing.T) {
	f := newFake(kinds(term.KeyEnter, term.KeyInterrupt)...)
	got, err := Build(f, testLeaves(), Options{})
	if !errors.Is(err, ErrStop) || got != nil {
		t.Fatalf("got %q, %v; want ErrStop and no words", got, err)
	}
}

// What the terminal says (idle, too small, closed) comes back as it is,
// so the caller can tell a fallback from a stop; the rows are cleared.
func TestBuildPassesTheScreensErrors(t *testing.T) {
	for _, want := range []error{term.ErrIdle, term.ErrTooSmall, io.EOF} {
		f := newFake()
		f.end = want
		got, err := Build(f, testLeaves(), Options{})
		if !errors.Is(err, want) || got != nil {
			t.Errorf("end %v: got %q, %v", want, got, err)
		}
		if !strings.HasSuffix(f.out.String(), "\r\x1b[J") {
			t.Errorf("end %v: the rows were not cleared: %q", want, f.out.String())
		}
	}
}

// The menu is drawn in place: each redraw goes up over the rows drawn
// before and clears from there; on exit the rows are gone and the cursor
// is at the start of the line the menu began on.
func TestBuildDrawsInPlaceAndLeavesNothing(t *testing.T) {
	f := newFake(kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter)...)
	if _, err := Build(f, testLeaves(), Options{}); err != nil {
		t.Fatal(err)
	}
	s := f.out.String()
	first := listPicture(NewMenu(testLeaves()).List(), Style{Width: 80})
	if !strings.HasPrefix(s, strings.Join(first.Lines, "\r\n")) {
		t.Errorf("the first draw is not the top menu:\n%q", s)
	}
	// the cursor rests on the highlighted row: the first draw leaves it on
	// the first row (one move up to put it there, three rows from the last),
	// and after Down it is on the second row, so the redraw goes up one row
	// from there, not three from the last
	if first.Row != 0 || !strings.Contains(s, "\x1b[3A\r\r\x1b[J  1. database") {
		t.Errorf("a redraw does not clear from the first row:\n%q", s)
	}
	if !strings.Contains(s, "quit\x1b[2A\r\x1b[1A\r\x1b[J") {
		t.Errorf("with the highlight on row 1 a redraw does not go up one row:\n%q", s)
	}
	if !strings.HasSuffix(s, "\r\x1b[J") {
		t.Errorf("the rows stay on the screen after the last key:\n%q", s)
	}
	// raw mode does not turn a line feed into a return
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' && (i == 0 || s[i-1] != '\r') {
			t.Fatalf("a line feed with no carriage return at %d: %q", i, s)
		}
	}
}

// A window that changed size is read again: a short window shows fewer
// rows.
func TestBuildResizeFitsThePage(t *testing.T) {
	var leaves []capability.Leaf
	for _, w := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		leaves = append(leaves, leaf(capability.Built, "x", "type"+w, "list"))
	}
	f := newFake(kinds(term.KeyResize, term.KeyInterrupt)...)
	f.sizeAt = map[int][2]int{1: {80, 8}}
	if _, err := Build(f, leaves, Options{}); !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	m := NewMenu(leaves)
	m.Fit(8)
	want := Draw(m.List(), Style{Width: 80})
	if !strings.Contains(f.out.String(), strings.Join(want, "\r\n")) {
		t.Errorf("no draw for a window 8 rows high:\n%q", f.out.String())
	}
}

// Ctrl-Z clears the rows, stops the program, and draws the menu again on
// the next line when it comes back.
func TestBuildSuspendRedraws(t *testing.T) {
	f := newFake(kinds(term.KeySuspend, term.KeyInterrupt)...)
	if _, err := Build(f, testLeaves(), Options{}); !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	if f.suspended != 1 {
		t.Fatalf("suspended %d times, want 1", f.suspended)
	}
	first := strings.Join(Draw(NewMenu(testLeaves()).List(), Style{Width: 80}), "\r\n")
	if n := strings.Count(f.out.String(), first); n != 2 {
		t.Errorf("the menu was drawn %d times, want 2 (before and after the stop)", n)
	}
}

// A leaf in the plan only is never offered.
func TestBuildOffersBuiltLeavesOnly(t *testing.T) {
	leaves := []capability.Leaf{leaf(capability.New, "later", "host", "ssh", "plan")}
	f := newFake(kinds(term.KeyEnter)...)
	f.end = io.EOF
	got, err := Build(f, leaves, Options{})
	if got != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("got %q, %v: a planned leaf was taken", got, err)
	}
}

// The first draw has the banner above the menu, as the owner's reference
// shows it, and every redraw goes up over the banner too.
func TestBuildDrawsTheBanner(t *testing.T) {
	banner := []string{"komando"}
	f := newFake(kinds(term.KeyDown, term.KeyInterrupt)...)
	if _, err := Build(f, testLeaves(), Options{Banner: banner}); !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	m := NewMenu(testLeaves())
	m.SetBanner(banner...)
	m.Resize(80, 24)
	first := listPicture(m.List(), Style{Width: 80})
	if !strings.HasPrefix(f.out.String(), strings.Join(first.Lines, "\r\n")) || first.Lines[0] != logoLine(0) {
		t.Errorf("the first draw has no banner:\n%q", f.out.String())
	}
	// the cursor is on the highlighted row, under the banner: a redraw goes
	// up from there, to the first row of the banner
	if first.Row != len(logoWord)+1 {
		t.Fatalf("the cursor is on row %d, want the first row of the menu (%d)", first.Row, len(logoWord)+1)
	}
	if up := "\x1b[" + fmt.Sprint(first.Row) + "A\r\x1b[J"; !strings.Contains(f.out.String(), up) {
		t.Errorf("a redraw does not go up over the banner (%q)", up)
	}
}

// A window that became narrower is drawn again at its width: no row is
// wider than it, and the redraw goes up over the rows of the first draw.
func TestBuildResizeNarrower(t *testing.T) {
	f := newFake(kinds(term.KeyResize, term.KeyInterrupt)...)
	f.w, f.h = 80, 24
	f.sizeAt = map[int][2]int{1: {60, 24}}
	banner := []string{"komando"}
	if _, err := Build(f, testLeaves(), Options{Banner: banner}); !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	m := NewMenu(testLeaves())
	m.SetBanner(banner...)
	m.Resize(80, 24)
	first := listPicture(m.List(), Style{Width: 80})
	m.Resize(60, 24)
	narrow := Draw(m.List(), Style{Width: 60})
	for _, l := range narrow {
		if term.DisplayWidth(l) > 60 {
			t.Errorf("row %q is wider than the window", l)
		}
	}
	redraw := "\x1b[" + fmt.Sprint(first.Row) + "A\r\x1b[J" + strings.Join(narrow, "\r\n")
	if !strings.Contains(f.out.String(), redraw) {
		t.Errorf("no redraw at 60 columns over the first draw:\n%q", f.out.String())
	}
}

// q at the top leaves quietly, as Esc does; / then q searches for q.
func TestBuildQuitKey(t *testing.T) {
	f := newFake(text("q")...)
	if got, err := Build(f, testLeaves(), Options{}); got != nil || !errors.Is(err, ErrQuit) {
		t.Fatalf("q gave %q, %v, want ErrQuit", got, err)
	}
	f = newFake(append(text("/q"), term.Key{Kind: term.KeyInterrupt})...)
	if _, err := Build(f, testLeaves(), Options{}); !errors.Is(err, ErrStop) {
		t.Fatalf("/ then q gave %v, want the search to take q and Ctrl-C to stop", err)
	}
}

// The words beside each row are the text Build was given, drawn in colour
// only when asked to.
func TestBuildDrawsTheText(t *testing.T) {
	o := Options{Text: textOf}
	f := newFake(kinds(term.KeyInterrupt)...)
	if _, err := Build(f, testLeaves(), o); !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), "Databases: run SQL, list them") {
		t.Errorf("the text of database is not drawn:\n%q", f.out.String())
	}
	if strings.Contains(f.out.String(), "\x1b[1;") {
		t.Errorf("colour drawn without Color:\n%q", f.out.String())
	}
	o.Color = true
	f = newFake(kinds(term.KeyInterrupt)...)
	Build(f, testLeaves(), o)
	if !strings.Contains(f.out.String(), accent) {
		t.Errorf("no colour drawn with Color:\n%q", f.out.String())
	}
}
