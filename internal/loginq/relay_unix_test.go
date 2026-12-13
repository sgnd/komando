//go:build !windows

package loginq

import (
	"os"
	"os/exec"
	"testing"
)

// A command that already passes a descriptor 3 is not given the relay: the
// session server would read the wrong descriptor.
func TestAttachRefusesACommandWithItsOwnDescriptors(t *testing.T) {
	c := exec.Command("true")
	c.ExtraFiles = []*os.File{os.Stdin}
	if p, err := Attach(c, true); err == nil || p != nil || len(c.ExtraFiles) != 1 {
		t.Errorf("got %v %v, files %d", p, err, len(c.ExtraFiles))
	}
}
