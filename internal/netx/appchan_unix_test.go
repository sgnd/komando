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

// inherited is one end of a stream socketpair with no close-on-exec, as a
// descriptor komando inherited is; the other end is closed at the end.
func inherited(t *testing.T) int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unix.Close(fds[0])
		unix.Close(fds[1])
		passed.Lock()
		delete(passed.fds, fds[0]) // the number comes back for the next test's descriptor
		passed.Unlock()
	})
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	return fds[0]
}

// Without --sign-in-to-app nothing is touched: a child still gets the
// descriptor (credential run -- gpg --passphrase-fd 3). With it, no child
// holds the app's channel.
func TestAppChannelIsClosedInAChildOnlyWithTheFlag(t *testing.T) {
	fd := inherited(t)
	PrepareAppChannel([]string{"credential", "run", "--", "gpg", "--passphrase-fd", "3", "--sign-in-to-app"}, fd)
	if !fdHeldByChild(t, fd) {
		t.Fatal("without the flag a child lost the descriptor it was given")
	}
	PrepareAppChannel([]string{"vpn", "globalprotect", "start", "corp", "--sign-in-to-app"}, fd)
	if fdHeldByChild(t, fd) {
		t.Error("with the flag a child still holds the app's channel")
	}
}

// The flag is read only before --, and only when it is true.
func TestAsksAppChannel(t *testing.T) {
	for args, want := range map[string]bool{
		"vpn globalprotect start corp --sign-in-to-app":                        true,
		"vpn globalprotect start --sign-in-to-app=true corp":                   true,
		"vpn globalprotect start --sign-in-to-app=1 corp":                      true,
		"vpn globalprotect start --sign-in-to-app=false corp":                  false,
		"vpn globalprotect start corp":                                         false,
		"credential run -- prog --sign-in-to-app":                              false,
		"vpn globalprotect start corp --sign-in-to-app --sign-in-to-app=false": false,
		"vpn globalprotect start corp --sign-in-to-app=false --sign-in-to-app": true,
		"vpn globalprotect start corp --sign-in-to-app=maybe":                  false,
	} {
		if got := AsksAppChannel(strings.Fields(args)); got != want {
			t.Errorf("%s: %v", args, got)
		}
	}
}

// Only one end of a stream socketpair that was passed open is taken, and
// once: not a socket komando was not passed, a closed descriptor, a pipe,
// a file or a datagram socket.
func TestAppChannelNeedsAPassedStreamSocketpair(t *testing.T) {
	flag := []string{"--sign-in-to-app"}
	fd := inherited(t)
	if _, err := AppChannel(fd); err != ErrNotAppChannel {
		t.Errorf("a socket that was not passed: %v", err)
	}
	PrepareAppChannel(flag, fd)
	c, err := AppChannel(fd)
	if err != nil {
		t.Fatalf("a passed stream socketpair: %v", err)
	}
	c.Close()
	if _, err := AppChannel(fd); err != ErrNotAppChannel {
		t.Errorf("taken twice: %v", err)
	}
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
		PrepareAppChannel(flag, fd)
		if _, err := AppChannel(fd); err != ErrNotAppChannel {
			t.Errorf("%s: %v", name, err)
		}
	}
}
