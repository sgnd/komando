package netx

import (
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// C131: an openconnect session's SOCKS port counts only while a process
// the session started (its ocproxy) listens on it. A listener of any other
// process on that port gets neither the login nor the targets.
func TestSocksHeldBy(t *testing.T) {
	if !listenersKnown {
		t.Skip("this system does not tell who listens on a port")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	// this test process stands in for ocproxy: the go command started it
	if !socksHeldBy(os.Getppid(), addr) {
		t.Error("the listener of a process the session started does not count")
	}
	// a session process that did not start the listener
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	if socksHeldBy(other.Process.Pid, addr) {
		t.Error("a listener another process opened counts as the session's")
	}
	if socksHeldBy(os.Getppid(), "127.0.0.1:x") {
		t.Error("an address without a port counts")
	}
	l.Close()
	if socksHeldBy(os.Getppid(), addr) {
		t.Error("a closed port still counts")
	}
}

// Only openconnect sessions have a SOCKS port from a separate process;
// komando's own clients serve their port themselves.
func TestSocksHeldOnlyChecksOpenconnect(t *testing.T) {
	if !SocksHeld(&store.VpnSession{PID: 1, Exe: "komando", Socks: "127.0.0.1:1"}) {
		t.Error("a session of komando's own client is checked as openconnect")
	}
	if listenersKnown && SocksHeld(&store.VpnSession{PID: os.Getpid(), Exe: "openconnect", Socks: "127.0.0.1:1"}) {
		t.Error("an openconnect session with no listener of its own counts")
	}
	// a healthy session: its ocproxy (here this test, started by the session process) holds the port
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !SocksHeld(&store.VpnSession{PID: os.Getppid(), Exe: "openconnect", Socks: l.Addr().String()}) {
		t.Error("a healthy openconnect session counts as down")
	}
}
