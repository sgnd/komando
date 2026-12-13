//go:build !windows

package loginq

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
)

// Supported: this system can give a child a pipe of its own (see the relay).
const Supported = true

// Attach gives c the child's end of a new anonymous pipe as its descriptor 3
// and returns the parent's end, and a function that closes the child's end
// here once the child has started. Nothing else gets the pipe: Go opens every
// descriptor close-on-exec, so only the child c starts has it.
func Attach(c *exec.Cmd) (*os.File, func(), error) {
	if len(c.ExtraFiles) != 0 {
		return nil, nil, errors.New("the session server already has a descriptor 3")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	c.ExtraFiles = []*os.File{w}
	return r, func() { w.Close() }, nil
}

// Writer is the session server's end of the pipe: descriptor 3, closed on
// exec so that no program it starts gets a copy.
func Writer() io.WriteCloser {
	syscall.CloseOnExec(3)
	return os.NewFile(3, "komando-relay")
}
