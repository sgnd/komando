//go:build !windows

package netx

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fdHeldByChild starts a shell and says whether it holds fd.
func fdHeldByChild(t *testing.T, fd int) bool {
	t.Helper()
	n := strconv.Itoa(fd)
	b, err := exec.Command("sh", "-c", "if [ -e /dev/fd/"+n+" ]; then echo held; else echo free; fi").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)) == "held"
}

// An app's channel that komando inherited (no close-on-exec, as an
// inherited descriptor is) reaches every child komando starts, until
// KeepFromChildren: then no child holds it.
func TestAppChannelIsClosedInAChild(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_SETFD, 0); err != nil { // as inherited
		t.Fatal(err)
	}
	if !fdHeldByChild(t, fds[0]) {
		t.Fatal("the test cannot see an inherited descriptor in a child")
	}
	KeepFromChildren(fds[0])
	if fdHeldByChild(t, fds[0]) {
		t.Error("a child still holds the app's channel")
	}
}

// Only one end of a stream socketpair is taken; a closed descriptor, a
// pipe, a file and a datagram socket are not.
func TestAppChannelNeedsAStreamSocketpair(t *testing.T) {
	stream, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(stream[1])
	c, err := AppChannel(stream[0])
	if err != nil {
		t.Fatalf("a stream socketpair: %v", err)
	}
	c.Close()
	var pipe [2]int
	if err := unix.Pipe(pipe[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	dgram, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dgram[0])
	defer unix.Close(dgram[1])
	file, err := unix.Open(t.TempDir()+"/f", unix.O_CREAT|unix.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(file)
	closed, _ := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	unix.Close(closed[0])
	unix.Close(closed[1])
	for name, fd := range map[string]int{"a pipe": pipe[0], "a datagram socket": dgram[0], "a file": file, "a closed descriptor": closed[0]} {
		if _, err := AppChannel(fd); err != ErrNotAppChannel {
			t.Errorf("%s: %v", name, err)
		}
	}
}
