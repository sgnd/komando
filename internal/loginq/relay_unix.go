//go:build !windows

package loginq

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
)

// Supported: this system can give a child pipes of its own (see the relay).
const Supported = true

// Pipes are the start's ends of a session server's relay.
type Pipes struct {
	Events  *os.File // serve's events, read here
	Answers *os.File // the answers, written here; nil when nobody answers
	child   []*os.File
}

// Attach gives c the child's ends of new anonymous pipes: the events pipe's
// write end as its descriptor 3 and, with answers, the answers pipe's read
// end as its descriptor 4. Nothing else gets them: Go opens every descriptor
// close-on-exec, so only the child c starts has them, and Started closes
// this process's copies of the child's ends.
func Attach(c *exec.Cmd, answers bool) (*Pipes, error) {
	if len(c.ExtraFiles) != 0 {
		return nil, errors.New("the session server already has a descriptor 3")
	}
	er, ew, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p := &Pipes{Events: er, child: []*os.File{ew}}
	if answers {
		ar, aw, err := os.Pipe()
		if err != nil {
			er.Close()
			ew.Close()
			return nil, err
		}
		p.Answers = aw
		p.child = append(p.child, ar)
	}
	c.ExtraFiles = p.child
	return p, nil
}

// Started closes this process's copies of the child's ends, once the child
// has its own: else serve's end closing would never show here, and only
// serve may write events.
func (p *Pipes) Started() {
	for _, f := range p.child {
		f.Close()
	}
}

// Close closes every end held here.
func (p *Pipes) Close() {
	p.Started()
	p.Events.Close()
	if p.Answers != nil {
		p.Answers.Close()
	}
}

// ChildEnds are the session server's ends of the relay: descriptor 3 (the
// events) and, with answers, descriptor 4 (the answers), each made
// close-on-exec so that no program serve starts gets a copy.
func ChildEnds(answers bool) (io.WriteCloser, io.ReadCloser) {
	syscall.CloseOnExec(3)
	w := os.NewFile(3, "komando-relay-events")
	if !answers {
		return w, nil
	}
	syscall.CloseOnExec(4)
	return w, os.NewFile(4, "komando-relay-answers")
}
