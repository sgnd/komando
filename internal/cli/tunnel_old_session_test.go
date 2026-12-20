package cli

import (
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// liveSession records VPN v and a running background session of it whose proxy
// runs guard version guard (0: the record has no guard at all, as a komando
// from before the guard left it). The session's process is a stand-in this
// test starts and ends.
func liveSession(t *testing.T, v *store.Vpn, guard int) *exec.Cmd {
	t.Helper()
	child := sleeperCmd()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _, _ = child.Process.Wait() })
	// a refused tunnel starts no process; one that is started anyway is a
	// stand-in, never this test program run as `tunnel serve`
	saved := tunnelServeCommand
	tunnelServeCommand = func(string, []string) *exec.Cmd {
		t.Error("a tunnel process was started")
		return exec.Command("false")
	}
	t.Cleanup(func() { tunnelServeCommand = saved })
	if err := store.Update(store.Save(), func(s *store.State) error { s.Vpns[v.Name] = v; return nil }); err != nil {
		t.Fatal(err)
	}
	s := newVpnSession(v.Name, "")
	s.PID, s.ProcStart, s.Guard = child.Process.Pid, netx.ProcessStart(child.Process.Pid), guard
	if err := store.UpdateRuntime(store.Save(), func(st *store.State) error { st.Sessions[v.Name] = s; return nil }); err != nil {
		t.Fatal(err)
	}
	return child
}

// sessionRecord is the runtime record of VPN name's session as JSON ("" when
// there is none), to see that nothing in it changed.
func sessionRecord(t *testing.T, name string) string {
	t.Helper()
	s := mustState(t).Sessions[name]
	if s == nil {
		return ""
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// startTunnel runs `host ssh tunnel start` with args and reports whether it
// got as far as starting its background process (a stand-in, ended at once).
func startTunnel(t *testing.T, args ...string) (started bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	saved := tunnelServeCommand
	tunnelServeCommand = func(string, []string) *exec.Cmd { started = true; cancel(); return sleeperCmd() }
	t.Cleanup(func() { tunnelServeCommand = saved })
	root := newRoot(tcl)
	t.Cleanup(endCommand)
	root.SetArgs(append([]string{"-o", "json", "host", "ssh", "tunnel", "start"}, args...))
	var buf, errBuf strings.Builder
	savedW, savedErr := tcl.out.W, tcl.out.Err
	tcl.out.W, tcl.out.Err = &buf, &errBuf
	_ = root.ExecuteContext(withCall(ctx, tcl))
	tcl.out.W, tcl.out.Err = savedW, savedErr
	return started
}

// wantKept: the session of VPN name is still the one recorded as before, and
// its process still runs.
func wantKept(t *testing.T, name, before string, child *exec.Cmd) {
	t.Helper()
	if got := sessionRecord(t, name); got != before {
		t.Errorf("the session's record changed:\n got %s\nwant %s", got, before)
	}
	if !netx.Alive(child.Process.Pid) {
		t.Error("the session's process was stopped")
	}
}

// wantReconnect: err is the refusal for VPN v's old session, with the commands
// that reconnect it and the details an app reads.
func wantReconnect(t *testing.T, v *store.Vpn, signIn string, args ...string) {
	t.Helper()
	e := wantCode(t, "VPN_RECONNECT_REQUIRED", args...)
	if e.Exit != 6 {
		t.Errorf("exit %d, want 6", e.Exit)
	}
	for _, c := range []string{"`komando vpn " + v.Kind + " stop " + v.Name + "`", "`komando vpn " + v.Kind + " start " + v.Name + "`"} {
		if !strings.Contains(e.Hint, c) {
			t.Errorf("the hint does not name %s: %q", c, e.Hint)
		}
	}
	d := detailsOf(t, e.Details)
	if d["vpn"] != v.Name || d["kind"] != v.Kind || d["sign_in"] != signIn {
		t.Errorf("details %v, want vpn %s, kind %s, sign_in %s", e.Details, v.Name, v.Kind, signIn)
	}
}

// detailsOf is an error's details as a program reads them: from JSON.
func detailsOf(t *testing.T, details any) map[string]string {
	t.Helper()
	b, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]string
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("details %s: %v", b, err)
	}
	return d
}

// ownStackKinds are the kinds whose sessions connect inside a network of their
// own: a session of one from before the far-end guard cannot carry a client.
func ownStackKinds() []string {
	var kinds []string
	for k, d := range netx.Kinds {
		if d.Dials == netx.DialsFar {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// A client's proxy (-D) through a session that an older komando started is
// refused, and the session is left as it was: its process runs and its record
// is unchanged, for every kind with a network of its own and for a record with
// no guard at all. A forward (-L) still goes through it.
func TestTunnelProxyKeepsAnOldSession(t *testing.T) {
	for _, kind := range ownStackKinds() {
		for _, guard := range []int{0, 1} {
			t.Run(kind+"/guard"+string(rune('0'+guard)), func(t *testing.T) {
				invHome(t)
				v := &store.Vpn{Name: "office", Kind: kind}
				child := liveSession(t, v, guard)
				before := sessionRecord(t, "office")
				wantReconnect(t, v, "saved", "host", "ssh", "tunnel", "start", "office", "-D", "0")
				wantKept(t, "office", before, child)
				if st := mustState(t); len(st.Tunnels) != 0 {
					t.Errorf("a tunnel was recorded: %v", st.Tunnels)
				}
				if startTunnel(t, "office", "-D", "0") {
					t.Error("the proxy's process was started")
				}
				wantKept(t, "office", before, child)
				if !startTunnel(t, "office", "-L", "0:10.0.0.5:22") {
					t.Error("a forward through the old session was refused")
				}
				if !netx.Alive(child.Process.Pid) {
					t.Error("a forward stopped the old session")
				}
			})
		}
	}
}

// The details say when reconnecting needs a person: a VPN that asks for a
// one-time code or a browser sign-in, or whose password is not saved.
func TestTunnelProxyOldSessionSaysWhoSignsIn(t *testing.T) {
	for _, c := range []struct {
		v      *store.Vpn
		signIn string
	}{
		{&store.Vpn{Name: "office", Kind: "openvpn", MFA: true}, "person"},
		{&store.Vpn{Name: "office", Kind: "anyconnect", User: "ops"}, "person"},
		{&store.Vpn{Name: "office", Kind: "ipsec"}, "saved"},
	} {
		t.Run(c.v.Kind, func(t *testing.T) {
			invHome(t)
			child := liveSession(t, c.v, 1)
			before := sessionRecord(t, "office")
			wantReconnect(t, c.v, c.signIn, "host", "ssh", "tunnel", "start", "office", "-D", "0")
			wantKept(t, "office", before, child)
		})
	}
}

// A tailnet session with no guard at all is refused for any tunnel, and kept;
// one with the first guard carries both.
func TestTunnelThroughAnUnguardedTailnetSession(t *testing.T) {
	invHome(t)
	v := &store.Vpn{Name: "office", Kind: "tailscale", MFA: true}
	child := liveSession(t, v, 0)
	before := sessionRecord(t, "office")
	wantReconnect(t, v, "person", "host", "ssh", "tunnel", "start", "office", "-D", "0")
	wantReconnect(t, v, "person", "host", "ssh", "tunnel", "start", "office", "-L", "0:100.64.0.5:22")
	wantReconnect(t, v, "person", "host", "ssh", "tunnel", "start", "office", "-D", "0", "--dry-run")
	wantKept(t, "office", before, child)

	invHome(t)
	child = liveSession(t, v, 1)
	if !startTunnel(t, "office", "-D", "0") || !startTunnel(t, "office", "-L", "0:100.64.0.5:22") {
		t.Error("a tailnet session with the first guard was refused")
	}
	if !netx.Alive(child.Process.Pid) {
		t.Error("the tailnet session was stopped")
	}
}

// serveLine runs `tunnel serve ID` in this process and returns its first READY
// or ERROR line, then stops it.
func serveLine(t *testing.T, id string) string {
	t.Helper()
	cmd := []string{"tunnel", "serve", id}
	closeStoreAtEnd(t)
	line, err := ticketLine(cmd)
	if err != nil {
		t.Fatal(err)
	}
	root := newRoot(tcl)
	t.Cleanup(endCommand)
	root.SetArgs(cmd)
	buf := &lockedBuf{}
	savedW, savedIn, savedArgs := tcl.out.W, tcl.stdin, tcl.args
	tcl.out.W, tcl.stdin, tcl.args = buf, strings.NewReader(line+"\n"), append([]string{"komando"}, cmd...)
	defer func() { tcl.out.W, tcl.stdin, tcl.args = savedW, savedIn, savedArgs }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _ = root.ExecuteContextC(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("tunnel serve did not stop")
		}
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(l, "READY ") || strings.HasPrefix(l, "ERROR ") {
				return l
			}
		}
	}
	t.Fatalf("tunnel serve said nothing: %q", buf.String())
	return ""
}

// recordProxyTunnel records the tunnel t-1, a client's proxy (-D) through VPN office.
func recordProxyTunnel(t *testing.T) {
	t.Helper()
	if err := store.UpdateRuntime(store.Save(), func(s *store.State) error {
		s.Tunnels["t-1"] = &store.Tunnel{ID: "t-1", Via: "office", Kind: "dynamic", Spec: "127.0.0.1:0"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The tunnel's own process (a tunnel komando starts again, or one whose start
// raced a session an older komando started) refuses the old session the same
// way and leaves it running; after a person stops and starts the VPN, the
// session is guarded and the proxy is served.
func TestTunnelServeKeepsAnOldSessionUntilAPersonReconnects(t *testing.T) {
	invHome(t)
	v := &store.Vpn{Name: "office", Kind: "openvpn"}
	child := liveSession(t, v, 1)
	before := sessionRecord(t, "office")
	recordProxyTunnel(t)
	line := serveLine(t, "t-1")
	var e struct {
		Code    string `json:"code"`
		Exit    int    `json:"exit"`
		Details any    `json:"details"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "ERROR ")), &e); err != nil || e.Code != "VPN_RECONNECT_REQUIRED" || e.Exit != 6 {
		t.Fatalf("tunnel serve: %q", line)
	}
	if d := detailsOf(t, e.Details); d["vpn"] != "office" || d["sign_in"] != "saved" {
		t.Errorf("details %v", e.Details)
	}
	wantKept(t, "office", before, child)

	// the person reconnects: stop ends the old session, start records a guarded one
	mustRun(t, "vpn", "openvpn", "stop", "office")
	if sessionRecord(t, "office") != "" {
		t.Fatal("vpn stop kept the session")
	}
	liveSession(t, v, netx.GuardVersion)
	if line := serveLine(t, "t-1"); !strings.HasPrefix(line, "READY ") {
		t.Errorf("after a reconnect, tunnel serve: %q", line)
	}
	if !startTunnel(t, "office", "-D", "0") {
		t.Error("after a reconnect, the proxy was refused")
	}
}

// guardedCloser is a route's closer that says which proxy guard its session
// runs, and notes that it was closed.
type guardedCloser struct {
	guard  int
	closed *bool
}

func (c guardedCloser) Close() error      { *c.closed = true; return nil }
func (c guardedCloser) SessionGuard() int { return c.guard }

// The route Open gives is checked too: a session an older komando started
// after the first check, whose guard (1) is older than a proxy's client needs
// (2), is refused, and its route is closed, not served.
func TestTunnelServeRefusesAnOldRoute(t *testing.T) {
	rig := routeEnv(t)
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Vpns["office"] = &store.Vpn{Name: "office", Kind: "wireguard"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	recordProxyTunnel(t)
	closed := false
	openRoute = func(context.Context, *store.Vpn, time.Duration) (netx.Dialer, io.Closer, error) {
		return rig.dial, guardedCloser{guard: 1, closed: &closed}, nil
	}
	if line := serveLine(t, "t-1"); !strings.HasPrefix(line, "ERROR ") || !strings.Contains(line, `"VPN_RECONNECT_REQUIRED"`) {
		t.Errorf("tunnel serve: %q", line)
	}
	if !closed {
		t.Error("the old session's route was left open")
	}
}

// tunnel start reads why its tunnel process stopped from that process's
// ERROR line: VPN_RECONNECT_REQUIRED keeps its details there, and stays a
// stop no flag lifts, so an AI agent is not told to add one.
func TestTunnelErrKeepsReconnectRequired(t *testing.T) {
	invHome(t)
	var buf strings.Builder
	saved := tcl.out.W
	tcl.out.W = &buf
	_ = serveFail(tcl, netx.ReconnectRequired(&store.Vpn{Name: "office", Kind: "openvpn", MFA: true}))
	tcl.out.W = saved
	line, ok := strings.CutPrefix(strings.TrimSpace(buf.String()), "ERROR ")
	if !ok {
		t.Fatalf("tunnel serve wrote %q", buf.String())
	}
	e := toErr(tunnelErr(line, "dynamic", "web1", "127.0.0.1:0"))
	if e.Code != "VPN_RECONNECT_REQUIRED" || e.Exit != out.ExitPolicy || !e.Final {
		t.Fatalf("tunnel start: %+v", e)
	}
	if d := detailsOf(t, e.Details); d["vpn"] != "office" || d["kind"] != "openvpn" || d["sign_in"] != "person" {
		t.Errorf("details %v", e.Details)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	approvalHint(tcl, e)
	if strings.Contains(e.Hint, "add the flag") || out.ApprovalFlag(e) != "" {
		t.Errorf("an AI agent is told to add a flag: %q", e.Hint)
	}
}
