package netx

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// cmdLockVpn is a WireGuard VPN as `vpn wireguard add` stores it, with its
// private key priv in an environment variable. Its peer never answers: the
// tests only open the device.
func cmdLockVpn(t *testing.T, priv, peerPub string) *store.Vpn {
	t.Helper()
	t.Setenv("KOMANDO_TEST_WG_LOCK_KEY", priv)
	conf := "[Interface]\nAddress = 10.78.0.2/32\n\n[Peer]\nPublicKey = " + peerPub + "\nEndpoint = 127.0.0.1:9\nAllowedIPs = 10.78.0.0/24\n"
	return &store.Vpn{Name: "office", Kind: "wireguard", Config: conf, KeyRef: "env:KOMANDO_TEST_WG_LOCK_KEY"}
}

// otherHolder is a live process other than this one: the test runner's
// parent.
func otherHolder(pub string, command bool) KeyHolder {
	pid := os.Getppid()
	return KeyHolder{PublicKey: pub, PID: pid, ProcStart: ProcessStart(pid), Home: "/other", Vpn: "landing", Command: command}
}

func wantKeyInUse(t *testing.T, err error, want string) {
	t.Helper()
	var e *out.Error
	if !errors.As(err, &e) || e.Code != "VPN_KEY_IN_USE" {
		t.Fatalf("err = %v; want VPN_KEY_IN_USE", err)
	}
	if !strings.Contains(e.Message+" "+e.Hint, want) || !strings.Contains(e.Message, "landing") {
		t.Fatalf("err = %q (hint %q); want it to name the holder and %q", e.Message, e.Hint, want)
	}
}

// A plain command claims the key while its tunnel runs and gives it back
// on Close.
func TestOpenWireGuardClaimsKeyPerCommand(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	_, closer, err := openWireGuard(context.Background(), cmdLockVpn(t, priv, peer))
	if err != nil {
		t.Fatal(err)
	}
	h, _ := KeyInUse(pub)
	if h == nil || h.PID != os.Getpid() || !h.Command {
		t.Fatalf("while open: holder %+v; want this command", h)
	}
	closer.Close()
	if h, _ := KeyInUse(pub); h != nil {
		t.Fatalf("after Close: holder %+v; want none", h)
	}
}

// Another command on the same key: wait for it, then VPN_KEY_IN_USE
// naming it, never a tunnel that breaks both.
func TestOpenWireGuardKeyHeldByCommand(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	if o, err := ClaimKey(otherHolder(pub, true)); err != nil || o != nil {
		t.Fatalf("setup claim: %v %v", o, err)
	}
	old := CommandKeyWait
	CommandKeyWait = 300 * time.Millisecond
	t.Cleanup(func() { CommandKeyWait = old })
	_, _, err := openWireGuard(context.Background(), cmdLockVpn(t, priv, peer))
	wantKeyInUse(t, err, "another komando command")
}

// The other command ends while this one waits: this one goes ahead.
func TestOpenWireGuardWaitsForCommand(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	other := otherHolder(pub, true)
	if _, err := ClaimKey(other); err != nil {
		t.Fatal(err)
	}
	old := CommandKeyWait
	CommandKeyWait = 10 * time.Second
	t.Cleanup(func() { CommandKeyWait = old })
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = ReleaseKey(pub, other.PID)
	}()
	_, closer, err := openWireGuard(context.Background(), cmdLockVpn(t, priv, peer))
	if err != nil {
		t.Fatalf("after the other command ended: %v", err)
	}
	closer.Close()
}

// A `vpn wireguard start` session holds the key: no wait, the error names it.
func TestOpenWireGuardKeyHeldBySession(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	if _, err := ClaimKey(otherHolder(pub, false)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _, err := openWireGuard(context.Background(), cmdLockVpn(t, priv, peer))
	wantKeyInUse(t, err, "komando vpn wireguard stop landing")
	if time.Since(start) > 5*time.Second {
		t.Fatalf("waited %s for a session holder", time.Since(start))
	}
}

// `vpn serve` claims the key first; its own open must not refuse itself.
func TestOpenWireGuardOwnClaim(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	pid := os.Getpid()
	if _, err := ClaimKey(KeyHolder{PublicKey: pub, PID: pid, ProcStart: ProcessStart(pid), Home: "/a", Vpn: "office"}); err != nil {
		t.Fatal(err)
	}
	_, closer, err := openWireGuard(context.Background(), cmdLockVpn(t, priv, peer))
	if err != nil {
		t.Fatal(err)
	}
	closer.Close()
	if h, _ := KeyInUse(pub); h == nil || h.Command {
		t.Fatalf("after Close: holder %+v; want the serve claim kept", h)
	}
}

// Ctrl-C during the wait for another command is the cancel, not
// VPN_KEY_IN_USE.
func TestOpenWireGuardWaitCancelled(t *testing.T) {
	_, priv, pub := testKeyLock(t)
	_, _, peer := testKeyLock(t)
	if _, err := ClaimKey(otherHolder(pub, true)); err != nil {
		t.Fatal(err)
	}
	old := CommandKeyWait
	CommandKeyWait = 10 * time.Second
	t.Cleanup(func() { CommandKeyWait = old })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	_, _, err := openWireGuard(ctx, cmdLockVpn(t, priv, peer))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v; want the cancel", err)
	}
}

// Another home's command holds the key: the hint starts this home's own
// session, with no KOMANDO_HOME of the other home.
func TestKeyInUseErrCommandOtherHome(t *testing.T) {
	v := &store.Vpn{Name: "office", Kind: "wireguard"}
	h := &KeyHolder{PID: 1, Home: "/elsewhere", Vpn: "landing", Command: true}
	var e *out.Error
	if !errors.As(KeyInUseErr(v, h), &e) || strings.Contains(e.Hint, "KOMANDO_HOME") || !strings.Contains(e.Hint, "komando vpn wireguard start office") {
		t.Fatalf("hint = %q", e.Hint)
	}
}
