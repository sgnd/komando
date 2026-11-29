package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// A server whose pinned host key is this computer's own SSH host key is
// this computer under another name or address: the gate treats it as
// here. Another key, or no pin, is judged by the address alone.
func TestGateSeesThisComputerByHostKey(t *testing.T) {
	invHome(t)
	pub := func() ssh.PublicKey {
		k, _, _ := ed25519.GenerateKey(rand.Reader)
		p, _ := ssh.NewPublicKey(k)
		return p
	}
	own, other := pub(), pub()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh_host_ed25519_key.pub"), ssh.MarshalAuthorizedKey(own), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := sshdHostKeys
	sshdHostKeys = filepath.Join(dir, "ssh_host_*_key.pub")
	t.Cleanup(func() { sshdHostKeys = saved })

	me := &store.Host{Name: "lanbox", Address: "203.0.113.7", Port: 2222}
	them := &store.Host{Name: "web1", Address: "203.0.113.8"}
	if _, err := sshx.PinHostKey("203.0.113.7:2222", own, false); err != nil {
		t.Fatal(err)
	}
	if _, err := sshx.PinHostKey("203.0.113.8:22", other, false); err != nil {
		t.Fatal(err)
	}
	if !gateSameHostKey(me) {
		t.Error("a server with this computer's host key is not seen as here")
	}
	if gateSameHostKey(them) || gateSameHostKey(&store.Host{Name: "new", Address: "203.0.113.9"}) {
		t.Error("another server, or one never reached, is taken for this computer")
	}
}

// An address of this computer's own network interfaces (its LAN address)
// is this computer.
func TestGateSeesOwnAddresses(t *testing.T) {
	if gateHereOrUnknown("203.0.113.10") {
		t.Error("a documentation address is not this computer")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			if !gateHereOrUnknown(n.IP.String()) || !gateHereOrUnknown(net.JoinHostPort(n.IP.String(), "22")) {
				t.Errorf("%s is this computer's own address", n.IP)
			}
			return
		}
	}
	t.Skip("SKIPPED: this computer has no address but loopback; TestGateLocalAddr pins own addresses through gateStubInterfaces")
}

// TestSSHGateHostKeyTarget: a key's command on a server whose pinned host
// key is this computer's own is refused as here, also when another host
// key file of this computer cannot be read as a key.
func TestSSHGateHostKeyTarget(t *testing.T) {
	invHome(t)
	gateStubInterfaces(t)
	k, _, _ := ed25519.GenerateKey(rand.Reader)
	own, _ := ssh.NewPublicKey(k)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh_host_aaa_key.pub"), []byte("not a key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh_host_ed25519_key.pub"), ssh.MarshalAuthorizedKey(own), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := sshdHostKeys
	sshdHostKeys = filepath.Join(dir, "ssh_host_*_key.pub")
	t.Cleanup(func() { sshdHostKeys = saved })
	err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["lanbox"] = &store.Host{Name: "lanbox", Address: "203.0.113.7", Port: 2222, User: "u"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshx.PinHostKey("203.0.113.7:2222", own, false); err != nil {
		t.Fatal(err)
	}
	_, _, e := gateCheck([]string{"host", "ssh", "exec", "lanbox", "--", "uptime"}, fullKey)
	if e == nil || e.Code != "SSH_GATE_REFUSED" || !strings.Contains(e.Message, "the server lanbox is on this computer (its host key is this computer's own)") {
		t.Errorf("a server with this computer's host key: %+v", e)
	}
}
