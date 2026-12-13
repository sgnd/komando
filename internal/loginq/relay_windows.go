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

// Attach gives nothing here.
func Attach(*exec.Cmd) (*os.File, func(), error) { return nil, func() {}, nil }

// Writer gives nothing here.
func Writer() io.WriteCloser { return nil }
