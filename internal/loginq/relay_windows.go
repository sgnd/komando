//go:build windows

package loginq

import (
	"io"
	"os"
	"os/exec"
)

// Supported: os/exec has no descriptor 3 for a child here (the same reason
// the browser sign-in has no channel), so there is no relay: a question of a
// VPN's server is not asked, and its stop says so.
const Supported = false

// Pipes are the start's ends of a session server's relay (none here).
type Pipes struct {
	Events  *os.File
	Answers *os.File
}

// Attach gives nothing here.
func Attach(*exec.Cmd, bool) (*Pipes, error) { return nil, nil }

// Started does nothing here.
func (p *Pipes) Started() {}

// Close does nothing here.
func (p *Pipes) Close() {}

// ChildEnds gives nothing here.
func ChildEnds(bool) (io.WriteCloser, io.ReadCloser) { return nil, nil }
