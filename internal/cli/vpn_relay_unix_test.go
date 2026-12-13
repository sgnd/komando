//go:build !windows

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/store"
)

// The session server's stand-in for the descriptor test: it says what its
// descriptors 3 and 4 are, and whether each is close-on-exec once serve has
// taken them, and sends the start one event.
func TestRelayFDChild(t *testing.T) {
	if os.Getenv("KOMANDO_TEST_RELAY_FD_CHILD") != "1" {
		t.Skip("the stand-in program of TestSessionServerOfAnAppModeParentGetsTheRelayNotTheAppSocket")
	}
	in := bufio.NewReader(os.Stdin)
	readTicket(in)
	kinds := []string{fdKind(3), fdKind(4)}
	w, answers := loginq.ChildEnds(slices.Contains(os.Args, loginq.AskFlag))
	for _, fd := range []uintptr{3, 4} {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		kinds = append(kinds, fmt.Sprintf("cloexec=%v", errno == 0 && flags&syscall.FD_CLOEXEC != 0))
	}
	os.WriteFile(os.Getenv("KOMANDO_TEST_RELAY_FD_RESULT"), []byte(strings.Join(kinds, " ")), 0o600)
	loginq.NewSide(w, answers).Needs(loginq.Code)
	os.Exit(1)
}

func fdKind(fd int) string {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "none"
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFIFO:
		return "pipe"
	case syscall.S_IFSOCK:
		return "socket"
	}
	return "other"
}

// A start in app mode holds the app's channel on its own descriptor 3
// (close-on-exec, see netx.PrepareAppChannel). The session server it starts
// has its descriptor 3 from the relay: a pipe, never the app's socket, and
// nothing reaches the app from it.
func TestSessionServerOfAnAppModeParentGetsTheRelayNotTheAppSocket(t *testing.T) {
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "office", "--proxy-address", "127.0.0.1:1") // the store the ticket's key comes from
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	for _, fd := range fds { // non-blocking, so the read deadline below can end the read
		if err := syscall.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	app := os.NewFile(uintptr(fds[0]), "app-end")
	appPeer := os.NewFile(uintptr(fds[1]), "app-peer")
	t.Cleanup(func() { app.Close(); appPeer.Close() })

	result := filepath.Join(t.TempDir(), "fd3")
	c := exec.Command(os.Args[0], "-test.run=^TestRelayFDChild$", "--")
	c.Env = append(os.Environ(), "KOMANDO_TEST_RELAY_FD_CHILD=1", "KOMANDO_TEST_RELAY_FD_RESULT="+result)
	saved := serveCommand
	serveCommand = func(string, string, string, *store.VpnSession) *exec.Cmd { return c }
	t.Cleanup(func() { serveCommand = saved })

	ask := func(loginq.Question) (string, error) { t.Error("asked"); return "", nil }
	_, _, err = spawnServeAsking(context.Background(), "office", filepath.Join(t.TempDir(), "office.log"), 20*time.Second, "", &store.VpnSession{}, &serveRelay{Ask: ask})
	var n *serveNeedsLogin
	if !errors.As(err, &n) || n.kind != loginq.Code {
		t.Fatalf("the relay's event did not arrive: %v", err)
	}
	if b, _ := os.ReadFile(result); strings.TrimSpace(string(b)) != "pipe pipe cloexec=true cloexec=true" {
		t.Errorf("the session server's descriptors 3 and 4 are %q, want the relay's pipes, close-on-exec", b)
	}
	// nothing came to the app's end
	appPeer.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if k, err := appPeer.Read(make([]byte, 16)); k != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the app's channel got %d bytes (%v) from the session server", k, err)
	}
}
