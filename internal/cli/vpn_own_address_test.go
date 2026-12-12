package cli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/store"
)

// The proxy a route serves connects only to a destination that is not this
// computer. These tests run the two real daemons that serve one (`tunnel serve`
// for `-D`, `vpn serve` for a session), with the dialers of the routes put
// behind a stand-in, and speak SOCKS5 to the port each one announces: a test
// fails when the guard is taken out of either command. No lookup leaves this
// computer (the gate's lookup is a table), and no connection is made (the
// stand-in dials pipes).

// lockedBuf is the output of a daemon that a test reads while it runs.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// routeRig is the stand-in behind a route: the addresses it was asked to dial,
// and what a name resolves to.
type routeRig struct {
	mu     sync.Mutex
	dialed []string
	names  map[string][]string
	looked []string
}

func (r *routeRig) dial(_ context.Context, _, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dialed = append(r.dialed, addr)
	r.mu.Unlock()
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	return a, nil
}

func (r *routeRig) lookup(_ context.Context, host string) ([]net.IP, error) {
	r.mu.Lock()
	r.looked = append(r.looked, host)
	r.mu.Unlock()
	var out []net.IP
	for _, a := range r.names[host] {
		out = append(out, net.ParseIP(a))
	}
	if out == nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func (r *routeRig) dials() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dialed...)
}

// resolvingCloser is the closer of a tailnet: it offers its own lookup.
type resolvingCloser struct{ rig *routeRig }

func (resolvingCloser) Close() error { return nil }
func (c resolvingCloser) LookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	return c.rig.lookup(ctx, host)
}

type plainCloser struct{}

func (plainCloser) Close() error { return nil }

// startDaemon runs one of komando's background commands in this process, with
// the ticket its parent would have sent, and returns the address it announces
// with READY and a stop. The command line is the same words the ticket was made for.
func startDaemon(t *testing.T, cmd ...string) (addr string, stop func()) {
	t.Helper()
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _ = root.ExecuteContextC(ctx) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the daemon did not stop")
		}
		tcl.out.W, tcl.stdin, tcl.args = savedW, savedIn, savedArgs
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, l := range strings.Split(buf.String(), "\n") {
			if a, ok := strings.CutPrefix(l, "READY "); ok {
				return strings.TrimSpace(a), stop
			}
			if strings.HasPrefix(l, "ERROR") {
				stop()
				t.Fatalf("%v: %s", cmd, l)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	t.Fatalf("%v never announced its port: %q", cmd, buf.String())
	return "", nil
}

// socksTo connects to the proxy at addr and asks for a destination, as a
// browser does: an address type, the address, a port. It returns the reply code.
func socksTo(t *testing.T, addr string, request []byte) byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	r := bufio.NewReader(c)
	if _, err := io.ReadFull(r, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	c.Write(append([]byte{5, 1, 0}, request...))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(r, rep); err != nil {
		t.Fatal(err)
	}
	return rep[1]
}

func socksIP4(a, b, c, d byte, port uint16) []byte {
	return []byte{1, a, b, c, d, byte(port >> 8), byte(port)}
}
func socksName(n string, port uint16) []byte {
	return append(append([]byte{3, byte(len(n))}, n...), byte(port>>8), byte(port))
}
func socksIP6(ip string, port uint16) []byte {
	return append([]byte{4}, append(net.ParseIP(ip).To16(), byte(port>>8), byte(port))...)
}

// proxyCase is one route: what the stand-in says of it, and what a client may reach.
type proxyCase struct {
	name string
	vpn  *store.Vpn
	// refused: destinations the proxy must refuse; reached: the ones it dials
	// (as the address it dialed); looked: names it may have looked up
	refused []proxyAsk
	reached []proxyAsk
	// missing: names nobody answers, which are unreachable and not refused (reply 4)
	missing []proxyAsk
}

type proxyAsk struct {
	what    string
	request []byte
	dialed  string // the literal address the route is dialed at
}

var routeCases = []proxyCase{
	{name: "system", vpn: &store.Vpn{Name: "office", Kind: "system"},
		refused: []proxyAsk{
			{what: "127.0.0.1", request: socksIP4(127, 0, 0, 1, 80)}, {what: "127.8.8.8", request: socksIP4(127, 8, 8, 8, 80)},
			{what: "0.0.0.0", request: socksIP4(0, 0, 0, 0, 80)}, {what: "[::1]", request: socksIP6("::1", 80)},
			{what: "[::ffff:127.0.0.1]", request: socksIP6("::ffff:127.0.0.1", 80)}, {what: "an address of this computer", request: socksIP4(192, 168, 1, 10, 80)},
			{what: "localhost", request: socksName("localhost", 80)}, {what: "x.localhost", request: socksName("x.localhost", 80)},
			{what: "a name that resolves to 127.0.0.1", request: socksName("loop.example.com", 80)},
			{what: "a name with one local answer", request: socksName("mixed.example.com", 80)},
			{what: "a link-local address", request: socksIP4(169, 254, 169, 254, 80)},
			{what: "NAT64 of 127.0.0.1", request: socksIP6("64:ff9b::7f00:1", 80)},
		},
		reached: []proxyAsk{
			{what: "an ordinary address", request: socksIP4(203, 0, 113, 9, 80), dialed: "203.0.113.9:80"},
			{what: "an ordinary name", request: socksName("app.example.com", 443), dialed: "203.0.113.7:443"},
			{what: "digits and hex letters that are no number", request: socksName("3d.de", 443), dialed: "203.0.113.8:443"},
			{what: "a name like this computer's short name", request: socksName("dev", 22), dialed: "203.0.113.10:22"},
		},
		missing: []proxyAsk{{what: "a name nobody answers", request: socksName("nosuch.example.com", 80)}}},
	{name: "a proxy on this computer", vpn: &store.Vpn{Name: "office", Kind: "socks", Address: "127.0.0.1:1080"},
		refused: []proxyAsk{
			{what: "127.0.0.1", request: socksIP4(127, 0, 0, 1, 80)}, {what: "[::1]", request: socksIP6("::1", 80)},
			{what: "localhost", request: socksName("localhost", 80)}, {what: "an address of this computer", request: socksIP4(192, 168, 1, 10, 80)},
		},
		reached: []proxyAsk{
			{what: "an ordinary address", request: socksIP4(203, 0, 113, 9, 80), dialed: "203.0.113.9:80"},
			{what: "a name, which the proxy resolves", request: socksName("app.example.com", 443), dialed: "app.example.com:443"},
		}},
	{name: "a route with a network of its own", vpn: &store.Vpn{Name: "office", Kind: "ikev2"},
		reached: []proxyAsk{{what: "127.0.0.1 (the far side's)", request: socksIP4(127, 0, 0, 1, 80), dialed: "127.0.0.1:80"}}},
}

func routeEnv(t *testing.T) *routeRig {
	t.Helper()
	invHome(t)
	gateStubInterfaces(t)
	rig := &routeRig{names: map[string][]string{
		"app.example.com": {"203.0.113.7"}, "loop.example.com": {"127.0.0.1"}, "mixed.example.com": {"203.0.113.7", "127.0.0.1"},
		"3d.de": {"203.0.113.8"}, "dev": {"203.0.113.10"},
	}}
	savedLookup, savedRoute, savedDirect := gateLookup, openRoute, openRouteDirect
	gateLookup = rig.lookup
	t.Cleanup(func() { gateLookup, openRoute, openRouteDirect = savedLookup, savedRoute, savedDirect })
	return rig
}

func checkRoute(t *testing.T, c proxyCase, rig *routeRig, addr string) {
	t.Helper()
	for _, a := range c.refused {
		if code := socksTo(t, addr, a.request); code != 2 {
			t.Errorf("%s: %s: reply %d, want 2 (not allowed)", c.name, a.what, code)
		}
	}
	if got := rig.dials(); len(got) != 0 {
		t.Fatalf("%s: a refused destination was dialed: %v", c.name, got)
	}
	for _, a := range c.missing {
		if code := socksTo(t, addr, a.request); code != 4 {
			t.Errorf("%s: %s: reply %d, want 4 (host unreachable)", c.name, a.what, code)
		}
	}
	for _, a := range c.reached {
		before := len(rig.dials())
		if code := socksTo(t, addr, a.request); code != 0 {
			t.Errorf("%s: %s: reply %d, want 0", c.name, a.what, code)
			continue
		}
		if got := rig.dials(); len(got) != before+1 || got[before] != a.dialed {
			t.Errorf("%s: %s: dialed %v, want %s", c.name, a.what, got, a.dialed)
		}
	}
	if c.vpn.Kind == "socks" && len(rig.looked) != 0 {
		t.Errorf("%s: a proxy's destination was looked up here: %v", c.name, rig.looked)
	}
}

// `tunnel serve`, the proxy of `-D` over a VPN.
func TestTunnelProxyRefusesThisComputer(t *testing.T) {
	for _, c := range routeCases {
		t.Run(c.name, func(t *testing.T) {
			rig := routeEnv(t)
			if err := store.Update(store.Save(), func(s *store.State) error { s.Vpns["office"] = c.vpn; return nil }); err != nil {
				t.Fatal(err)
			}
			if err := store.UpdateRuntime(store.Save(), func(s *store.State) error {
				s.Tunnels["t-1"] = &store.Tunnel{ID: "t-1", Via: "office", Kind: "dynamic", Spec: "127.0.0.1:0"}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			openRoute = func(context.Context, *store.Vpn, time.Duration) (netx.Dialer, io.Closer, error) {
				return rig.dial, plainCloser{}, nil
			}
			addr, stop := startDaemon(t, "tunnel", "serve", "t-1")
			defer stop()
			checkRoute(t, c, rig, addr)
		})
	}
}

// `vpn serve`, the proxy of a session, for the kinds it serves in-process.
func TestVpnServeProxyRefusesThisComputer(t *testing.T) {
	for _, c := range routeCases {
		t.Run(c.name, func(t *testing.T) {
			rig := routeEnv(t)
			if err := store.Update(store.Save(), func(s *store.State) error { s.Vpns["office"] = c.vpn; return nil }); err != nil {
				t.Fatal(err)
			}
			openRouteDirect = func(context.Context, *store.Vpn, time.Duration) (netx.Dialer, io.Closer, error) {
				return rig.dial, plainCloser{}, nil
			}
			addr, stop := startDaemon(t, "vpn", "serve", "office")
			defer stop()
			checkRoute(t, c, rig, addr)
		})
	}
}

// A tailnet resolves a name with its own lookup, which the guard asks the
// route's closer for; the address it answers is judged and dialed, never the
// name.
func TestVpnServeTailnetProxyRefusesThisComputer(t *testing.T) {
	rig := routeEnv(t)
	rig.names = map[string][]string{"node.tailnet.ts.net": {"100.64.0.5"}, "evil.example.com": {"127.0.0.1"}, "pub.example.com": {"203.0.113.7"}}
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Vpns["office"] = &store.Vpn{Name: "office", Kind: "tailscale"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// the gate's own lookup must not be asked: the tailnet's closer answers
	gateLookup = func(_ context.Context, host string) ([]net.IP, error) {
		t.Errorf("the system lookup was asked for %s", host)
		return nil, io.EOF
	}
	openRouteDirect = func(context.Context, *store.Vpn, time.Duration) (netx.Dialer, io.Closer, error) {
		return rig.dial, resolvingCloser{rig}, nil
	}
	addr, stop := startDaemon(t, "vpn", "serve", "office")
	defer stop()
	for what, request := range map[string][]byte{
		"127.0.0.1": socksIP4(127, 0, 0, 1, 80), "localhost": socksName("localhost", 80),
		"a name outside the tailnet that is 127.0.0.1": socksName("evil.example.com", 80), "an address of this computer": socksIP4(192, 168, 1, 10, 80),
	} {
		if code := socksTo(t, addr, request); code != 2 {
			t.Errorf("%s: reply %d, want 2", what, code)
		}
	}
	if got := rig.dials(); len(got) != 0 {
		t.Fatalf("a refused destination was dialed: %v", got)
	}
	for request, want := range map[string]string{"node.tailnet.ts.net": "100.64.0.5:22", "pub.example.com": "203.0.113.7:22"} {
		if code := socksTo(t, addr, socksName(request, 22)); code != 0 {
			t.Errorf("%s: reply %d", request, code)
		}
		if got := rig.dials(); got[len(got)-1] != want {
			t.Errorf("%s: dialed %v, want %s", request, got, want)
		}
	}
	if code := socksTo(t, addr, socksIP4(100, 64, 0, 9, 22)); code != 0 {
		t.Errorf("a tailnet address: reply %d", code)
	}
}

// `tunnel serve` over a tailnet whose session was started by a komando with no
// guard stops that session and says so, so that a new one starts with it.
func TestTunnelServeRestartsAnOldTailnetSession(t *testing.T) {
	rig := routeEnv(t)
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Skip("no sleep program:", err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _, _ = child.Process.Wait() })
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Vpns["office"] = &store.Vpn{Name: "office", Kind: "tailscale"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateRuntime(store.Save(), func(s *store.State) error {
		s.Tunnels["t-1"] = &store.Tunnel{ID: "t-1", Via: "office", Kind: "dynamic", Spec: "127.0.0.1:0"}
		s.Sessions["office"] = &store.VpnSession{Vpn: "office", PID: child.Process.Pid, ProcStart: netx.ProcessStart(child.Process.Pid), StartedAt: time.Now(), LastUsed: time.Now()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	opened := false
	openRoute = func(context.Context, *store.Vpn, time.Duration) (netx.Dialer, io.Closer, error) {
		st, _ := store.Load()
		opened = st.Sessions["office"] == nil // a new session would start here
		return rig.dial, plainCloser{}, nil
	}
	_, stop := startDaemon(t, "tunnel", "serve", "t-1")
	defer stop()
	if !opened {
		t.Error("the old session was still there when the route was opened")
	}
	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Error("the old session's process was not stopped")
	}
}

// A session records the version of the proxy guard its process runs.
func TestNewSessionIsStamped(t *testing.T) {
	if s := newVpnSession("office", "office.log"); s.Guard != netx.GuardVersion || netx.GuardVersion < 1 || s.Vpn != "office" || s.LogFile != "office.log" {
		t.Errorf("%+v", s)
	}
}
