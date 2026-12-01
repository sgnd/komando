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

// Options are how Build draws the screens: Color draws the arrow and the
// highlighted row in the accent colour, the logo in the second and the key
// line dim (never by colour alone: the row starts with the arrow either way;
// the caller decides, by the CLI's colour rule), Banner is the name and what
// komando does, for the logo of the first screen, Text is what the command
// at a path says of itself (its own short help, the one source) for the row
// beside the word, Groups are the headings of the first screen, and Outside
// the commands that are in no group, found by search.
type Options struct {
	Color   bool
	Banner  []string
	Text    func(path []string) string
	Groups  []Group
	Outside []string
}

// Build shows the menu of the command tree and returns the words of the
// command a person took, as they would have typed them. It only builds a
// line: it runs nothing, and a value is never part of it (a command's
// arguments are asked for by the line prompts that follow, as for a typed
// line). ErrQuit is Esc at the top or q anywhere, ErrStop Ctrl-C; any other error is
// the terminal's (term.ErrIdle, term.ErrTooSmall, io.EOF), which has put
// the terminal back already. On every way out the rows drawn are cleared.
func Build(t Terminal, leaves []capability.Leaf, o Options) ([]string, error) {
	m := NewMenu(leaves)
	m.SetBanner(o.Banner...)
	m.SetText(o.Text)
	if len(o.Groups) > 0 {
		m.SetGroups(o.Groups, o.Outside)
	}
	f := &frame{t: t}
	defer f.clear()
	w, h := t.Size()
	m.Resize(w, h)
	for {
		f.draw(Draw(m.List(), Style{Width: w, Color: o.Color}))
		k, err := t.ReadKey()
		if err != nil {
			return nil, err
		}
		switch k.Kind {
		case term.KeyResize:
			w, h = t.Size()
			m.Resize(w, h)
			continue
		case term.KeySuspend:
			f.clear()
			if err := t.Suspend(); err != nil {
				return nil, err
			}
			w, h = t.Size() // the window may have changed while it was stopped
			m.Resize(w, h)
			continue
		}
		switch r, l := m.Key(k); r {
		case Take:
			return l.Key.Path(), nil
		case Back, Leave:
			return nil, ErrQuit
		case Quit:
			return nil, ErrStop
		}
	}
}

// frame is the rows drawn so far, so a redraw goes up over them and
// replaces them in place, below the line the person typed. Raw mode does
// not turn a line feed into a return, so rows are joined by both.
type frame struct {
	t Terminal
	n int // rows on the screen now
}

// draw replaces the rows on the screen with lines.
func (f *frame) draw(lines []string) {
	var b strings.Builder
	f.erase(&b)
	b.WriteString(strings.Join(lines, "\r\n"))
	f.n = len(lines)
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

func (f *frame) erase(b *strings.Builder) {
	if f.n == 0 {
		return
	}
	if f.n > 1 {
		fmt.Fprintf(b, "\x1b[%dA", f.n-1)
	}
	b.WriteString("\r\x1b[J")
	f.n = 0
}
