package interactive

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

var (
	// ErrQuit: Esc at the top of the menu, or q anywhere in it. Nothing runs, nothing is said.
	ErrQuit = errors.New("left the menu")
	// ErrStop: Ctrl-C. Nothing runs.
	ErrStop = errors.New("stopped at the menu")
)

// Terminal is the screen session Build drives. *term.Screen is one; tests
// use a fake with no terminal behind it. Build never opens or restores
// the terminal: whoever opened it restores it, on every way out.
type Terminal interface {
	ReadKey() (term.Key, error)
	Write(p []byte) (int, error)
	Size() (w, h int)
	Suspend() error
}

// Options are how Build draws the screens: Color draws the three chevrons,
// the arrow and the number of the highlighted row in the accent colour
// (never by colour alone: the row starts with the arrow either way; the
// caller decides, by the CLI's colour rule), Banner is the name, for the
// mark and name above the first screen, Text is what the command
// at a path says of itself (its own short help, the one source) for the row
// beside the word, Groups are the headings of the first screen, and Outside
// the commands that are in no group, found by search. Form is the form of
// the command at a path, made by internal/cli from the command itself;
// false (or no Form) means it has none, and Build gives the command's
// words for the line questions to finish. Path, when set, is a command a
// person typed with something missing: Build opens its form at once, with
// no menu, and Esc out of the form leaves (ErrQuit).
type Options struct {
	Color   bool
	Banner  []string
	Text    func(path []string) string
	Groups  []Group
	Outside []string
	Form    func(path []string) (FormSpec, bool)
	Path    []string
	// Place, when set, is where the menu starts: the place a person left it
	// at (OnTake gave it). OnTake, when set, is told where the menu was when
	// a command was taken from it: not for a typed one, nor when the menu is left.
	Place  *Place
	OnTake func(Place)
	// Note is one sentence under the groups of the first screen, until
	// something is typed: what to do first when nothing is saved yet. "" is none.
	Note string
}

// Build shows the menu of the command tree, then the form of the command
// a person took, then the review of the line its answers make, and
// returns the words of that line as they would have typed them. It only
// builds a line: it runs nothing. A sensitive value is never asked here:
// internal/cli leaves it out of the form, and the command reads it hidden
// once the screen is gone. Without a form the words are the command's
// alone, and the line questions that follow ask the rest. ErrQuit is Esc
// at the top or q in the menu, ErrStop Ctrl-C; any other error is the
// terminal's (term.ErrIdle, term.ErrTooSmall, io.EOF), which has put the
// terminal back already. On every way out the rows drawn are cleared.
func Build(t Terminal, leaves []capability.Leaf, o Options) ([]string, error) {
	m := NewMenu(leaves)
	m.SetBanner(o.Banner...)
	m.SetText(o.Text)
	m.SetNote(o.Note)
	if len(o.Groups) > 0 {
		m.SetGroups(o.Groups, o.Outside)
	}
	s := &session{t: t, f: &frame{t: t}, color: o.Color}
	defer s.f.clear()
	s.w, s.h = t.Size()
	if o.Path != nil && o.Form != nil {
		words, err := s.open(o.Form, o.Path, nil)
		if errors.Is(err, errBack) {
			return nil, ErrQuit
		}
		return words, err
	}
	var back *FormPlace // the form of a command that stopped, to open again with its answers
	if o.Place != nil {
		m.Restore(*o.Place)
		back = o.Place.Form
	}
	s.fit = func() { m.Resize(s.w, s.h) }
	s.fit()
	for {
		if back != nil && o.Form != nil { // back to the form: its answers kept, Esc on its first field goes to the menu
			mem := back
			back = nil
			words, err := s.open(o.Form, mem.Path, mem)
			s.fit = func() { m.Resize(s.w, s.h) }
			s.fit()
			if errors.Is(err, errBack) {
				continue
			}
			if err == nil && o.OnTake != nil {
				o.OnTake(s.placeOf(m))
			}
			return words, err
		}
		k, err := s.key(func() Picture { return listPicture(m.List(), s.style()) })
		if err != nil {
			return nil, err
		}
		switch r, l := m.Key(k); r {
		case Take:
			path := l.Key.Path()
			if o.Form == nil {
				if o.OnTake != nil {
					o.OnTake(m.Place())
				}
				return path, nil
			}
			words, err := s.open(o.Form, path, nil)
			s.fit = func() { m.Resize(s.w, s.h) }
			s.fit()
			if errors.Is(err, errBack) {
				continue // the menu, where it was
			}
			if err == nil && o.OnTake != nil {
				o.OnTake(s.placeOf(m))
			}
			return words, err
		case Back, Leave:
			return nil, ErrQuit
		case Quit:
			return nil, ErrStop
		}
	}
}

// open is the form of the command at path, filled in; a form that offers
// another command's (a list with nothing to pick offers adding one) goes on
// with that command's form. A command with no form gives its words.
func (s *session) open(form func([]string) (FormSpec, bool), path []string, mem *FormPlace) ([]string, error) {
	s.asked = nil
	for {
		spec, ok := form(path)
		if !ok {
			return path, nil
		}
		words, err := s.fill(spec, mem)
		if s.filled != nil { // the answers of the form that ended the run, for going back to it
			s.asked = s.filled.place(path)
		}
		var sw errSwitch
		if !errors.As(err, &sw) {
			return words, err
		}
		path, mem, s.asked = sw.path, nil, nil
	}
}

// placeOf is where the person is in the menu now, with the form of the
// command taken from it when that asked something.
func (s *session) placeOf(m *Menu) Place {
	p := m.Place()
	p.Form = s.asked
	return p
}

// errSwitch: the form asked to go on with the form of another command.
type errSwitch struct{ path []string }

func (e errSwitch) Error() string { return "switch to " + strings.Join(e.path, " ") }

// errBack: Esc on the form's first field, or on the review of a command
// with nothing to ask: back to the menu.
var errBack = errors.New("back to the menu")

// session is the screen while Build runs: the terminal, the rows drawn,
// the window's size and how the screen on it fits a new size.
type session struct {
	t     Terminal
	f     *frame
	color bool
	w, h  int
	fit   func() // the screen shown takes the window's size

	filled *Form      // the form fill asked last, with its answers; nil when it asked nothing
	asked  *FormPlace // the form of the command that was taken, with its answers
}

func (s *session) style() Style { return Style{Width: s.w, Color: s.color} }

// key draws the screen and returns the next key for it. A resize or a
// stop and resume is handled here: the size is read again and the screen
// drawn again.
func (s *session) key(picture func() Picture) (term.Key, error) {
	for {
		s.f.draw(picture())
		k, err := s.t.ReadKey()
		if err != nil {
			return k, err
		}
		switch k.Kind {
		case term.KeyResize:
		case term.KeySuspend:
			s.f.clear()
			if err := s.t.Suspend(); err != nil {
				return k, err
			}
		default:
			return k, nil
		}
		s.w, s.h = s.t.Size() // the window may have changed while it was stopped
		s.fit()
	}
}

// fill asks the form, then shows the review of the line its answers make.
// Esc on the review goes back to the form with every answer kept; Esc on
// the form's first field goes back to the menu (errBack); O on the review
// asks the more options, then the review comes again. A form that asks
// nothing has its review at once, or none when the command only reads and
// has no option of its own (spec.Reads): then the line runs on Enter from
// the menu. A reading command with options keeps its review, with O.
func (s *session) fill(spec FormSpec, mem *FormPlace) ([]string, error) {
	form := NewForm(spec.Title, spec.Fields)
	s.fit = func() { form.Resize(s.w, s.h) }
	s.fit()
	empty := form.Done() // nothing to ask: no field, or none shown with no answers yet
	s.filled = nil
	if mem != nil { // back to the form of a command that stopped: its answers, on its last field
		form.load(mem)
		empty = false
	}
	if !empty {
		s.filled = form
	}
	var a Answers
	if empty {
		a = Answers{}
	}
	reviewed := false // a review was shown: the line that comes after O is reviewed too
	for {
		for a == nil {
			k, err := s.key(func() Picture { return formPicture(form, s.style()) })
			if err != nil {
				return nil, err
			}
			switch r, got := form.Key(k); r {
			case Take:
				a = got
			case Back:
				return nil, errBack
			case Quit, Leave:
				return nil, ErrStop
			case Switch:
				return nil, errSwitch{path: form.SwitchTo()}
			}
		}
		line := spec.Line(a)
		if line.Problem != "" {
			form.Reopen(line.Problem)
			a = nil
			continue
		}
		if empty && spec.Reads && !form.HasMore() && !reviewed { // nothing to ask, nothing to change, no option of its own: Enter on the menu was the run
			if spec.Unreviewed != nil {
				spec.Unreviewed()
			}
			return line.Words, nil
		}
		rv := NewReview(line.Tier, line.Shown...)
		rv.More, rv.Menu, reviewed = form.HasMore(), empty, true // with nothing asked, Esc goes to the menu
		s.fit = func() { rv.Resize(s.w, s.h) }
		s.fit()
		again := false
		for a != nil && !again {
			k, err := s.key(func() Picture { return reviewPicture(rv, s.style()) })
			if err != nil {
				return nil, err
			}
			switch rv.Key(k) {
			case Take:
				return line.Words, nil
			case Back:
				if empty {
					return nil, errBack
				}
				form.Reopen("")
				s.fit = func() { form.Resize(s.w, s.h) }
				s.fit()
				a = nil
			case More:
				s.fit = func() { form.Resize(s.w, s.h) }
				s.fit()
				if r, got := form.OpenMore(); r == Take { // none of them is asked with these answers
					a, again = got, true
				} else {
					a = nil
				}
			case Quit:
				return nil, ErrStop
			}
		}
	}
}

// frame is the rows drawn so far, so a redraw goes up over them and
// replaces them in place, below the line the person typed. Raw mode does
// not turn a line feed into a return, so rows are joined by both.
type frame struct {
	t   Terminal
	n   int // rows on the screen now
	row int // the row the cursor is on, from the first
}

// draw replaces the rows on the screen with the picture and puts the
// cursor where the picture says. It is the one place the cursor is
// moved: every screen is drawn through it, so no screen leaves the cursor
// at the end of its last line (the key line) by forgetting to.
func (f *frame) draw(p Picture) {
	var b strings.Builder
	f.erase(&b)
	b.WriteString(strings.Join(p.Lines, "\r\n"))
	f.n = len(p.Lines)
	if f.n == 0 {
		_, _ = f.t.Write([]byte(b.String()))
		return
	}
	row := min(max(p.Row, 0), f.n-1)
	if up := f.n - 1 - row; up > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", up)
	}
	b.WriteString("\r")
	if p.Col > 0 {
		fmt.Fprintf(&b, "\x1b[%dC", p.Col)
	}
	f.row = row
	_, _ = f.t.Write([]byte(b.String()))
}

// clear takes the rows off the screen and leaves the cursor at the start
// of the line they began on.
func (f *frame) clear() {
	var b strings.Builder
	if f.erase(&b); b.Len() > 0 {
		_, _ = f.t.Write([]byte(b.String()))
	}
}

// erase goes up from the cursor to the first row and clears from there.
func (f *frame) erase(b *strings.Builder) {
	if f.n == 0 {
		return
	}
	if f.row > 0 {
		fmt.Fprintf(b, "\x1b[%dA", f.row)
	}
	b.WriteString("\r\x1b[J")
	f.n, f.row = 0, 0
}
