package netx

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/types/dnstype"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// This computer, for these tests, is loopback and 192.168.1.50, as the program's
// own check is told to answer; the real
// check is the ssh-gate's and has its tests there. Nothing here makes a lookup
// off this computer or a connection: the lookups and the dialers are stand-ins.
func fakeHere(t *testing.T) {
	t.Helper()
	saved := HereIP
	HereIP = func(ip net.IP) bool {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.Equal(net.ParseIP("192.168.1.50"))
	}
	t.Cleanup(func() { HereIP = saved })
}

type rig struct {
	mu      sync.Mutex
	answers map[string][][]net.IP // per name, one list per lookup (the last repeats)
	lookups map[string]int
	dialed  []string
	dead    map[string]bool // addresses that never answer
}

func newRig() *rig {
	return &rig{answers: map[string][][]net.IP{}, lookups: map[string]int{}, dead: map[string]bool{}}
}

func ips(s ...string) []net.IP {
	var out []net.IP
	for _, x := range s {
		out = append(out, net.ParseIP(x))
	}
	return out
}

func (r *rig) lookup(_ context.Context, host string) ([]net.IP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	lists, ok := r.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	n := r.lookups[host]
	r.lookups[host]++
	return lists[min(n, len(lists)-1)], nil
}

func (r *rig) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dialed = append(r.dialed, addr)
	dead := r.dead[addr]
	r.mu.Unlock()
	if dead {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c, _ := net.Pipe()
	return c, nil
}

func (r *rig) ask(d Dialer, addr string) error {
	c, err := d(context.Background(), "tcp", addr)
	if c != nil {
		c.Close()
	}
	return err
}

func denied(err error) bool {
	var oe *out.Error
	return errors.As(err, &oe) && oe.Code == OwnAddressDenied
}

// A destination that is this computer, as written or as a name resolves, is
// refused with the reason it is; one that is not is let through, and an address
// is never looked up.
func TestNotHere(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["app.example.com"] = [][]net.IP{ips("203.0.113.7", "2001:db8::7")}
	r.answers["3d.de"] = [][]net.IP{ips("203.0.113.8")}
	r.answers["dev"] = [][]net.IP{ips("203.0.113.10")}
	r.answers["1e.example"] = [][]net.IP{ips("203.0.113.11")}
	r.answers["loop.example.com"] = [][]net.IP{ips("127.5.5.5")}
	r.answers["mixed.example.com"] = [][]net.IP{ips("203.0.113.7", "127.0.0.1")}
	r.answers["mixed2.example.com"] = [][]net.IP{ips("::1", "203.0.113.7")}
	r.answers["me.example.com"] = [][]net.IP{ips("192.168.1.50")}
	r.answers["empty.example.com"] = [][]net.IP{nil}
	ctx := context.Background()
	for _, c := range []struct {
		network, addr string
		want          []string
		why           Why
	}{
		{"tcp", "203.0.113.9:80", []string{"203.0.113.9:80"}, 0},
		{"tcp6", "[2001:db8::5]:22", []string{"[2001:db8::5]:22"}, 0},
		{"tcp", "app.example.com:443", []string{"203.0.113.7:443", "[2001:db8::7]:443"}, 0},
		{"tcp", "3d.de:443", []string{"203.0.113.8:443"}, 0}, // digits and hex letters, not a number: looked up
		{"tcp", "dev:22", []string{"203.0.113.10:22"}, 0},    // like this computer's short name: looked up
		{"tcp", "1e.example:22", []string{"203.0.113.11:22"}, 0},
		{"tcp", "127.0.0.1:80", nil, WhyHere},
		{"tcp", "localhost:80", nil, WhyHere},
		{"tcp", "x.localhost:80", nil, WhyHere},
		{"tcp", "192.168.1.50:80", nil, WhyHere},
		{"tcp", "loop.example.com:80", nil, WhyHere},
		{"tcp", "mixed.example.com:80", nil, WhyHere},
		{"tcp", "mixed2.example.com:80", nil, WhyHere},
		{"tcp", "me.example.com:80", nil, WhyHere},
		{"tcp", "[fe80::1%en0]:80", nil, WhyZone},
		{"unix", "/run/agent.sock", nil, WhySocket},
		{"unix", "203.0.113.5:22", nil, WhySocket},
		{"tcp", "203.0.113.5", nil, WhySocket},
		{"ip4", "203.0.113.5:22", nil, WhySocket},
		{"tcp", "127.1:80", nil, WhyHere},
		{"tcp", "0x7f000001:80", nil, WhyHere},
		{"tcp", "2130706433:80", nil, WhyHere},
		{"tcp", "nosuch.example.com:80", nil, WhyUnresolved},
		{"tcp", "empty.example.com:80", nil, WhyUnresolved},
	} {
		got, ref := NotHere(ctx, c.network, c.addr, r.lookup, WrittenHere)
		switch {
		case c.want == nil && (ref == nil || ref.Why != c.why):
			t.Errorf("%s %s: %v %v, want refused (%d)", c.network, c.addr, got, ref, c.why)
		case c.want != nil && (ref != nil || strings.Join(got, " ") != strings.Join(c.want, " ")):
			t.Errorf("%s %s: %v %v, want %v", c.network, c.addr, got, ref, c.want)
		}
	}
	for _, name := range []string{"203.0.113.9", "127.0.0.1", "localhost", "[2001:db8::5]", "127.1", "0x7f000001", "2130706433"} {
		if r.lookups[name] != 0 {
			t.Errorf("%s was looked up", name)
		}
	}
	// with no way to judge, nothing is let through
	HereIP = nil
	if _, ref := NotHere(ctx, "tcp", "203.0.113.9:80", r.lookup, WrittenHere); ref == nil {
		t.Error("no check, and a destination was let through")
	}
}

// A name is looked up once: what is checked is what is dialed, whatever a
// second lookup would answer.
func TestGuardDialsTheCheckedAddress(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["rebind.example.com"] = [][]net.IP{ips("203.0.113.7"), ips("127.0.0.1")}
	d := GuardRoute(&store.Vpn{Kind: "system"}, r.dial, r.lookup)
	if err := r.ask(d, "rebind.example.com:8443"); err != nil {
		t.Fatal(err)
	}
	if r.lookups["rebind.example.com"] != 1 || len(r.dialed) != 1 || r.dialed[0] != "203.0.113.7:8443" {
		t.Errorf("lookups %d, dialed %v", r.lookups["rebind.example.com"], r.dialed)
	}
	if err := r.ask(d, "rebind.example.com:8443"); !denied(err) { // the next connection is checked again
		t.Errorf("second connection: %v", err)
	}
}

// Every checked address gets its share of the time left: a first answer that
// never answers does not take the whole connect timeout.
func TestDialSharedGivesEachAddressItsShare(t *testing.T) {
	r := newRig()
	r.dead["[2001:db8::1]:443"] = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	t0 := time.Now()
	c, err := DialShared(ctx, r.dial, "tcp", []string{"[2001:db8::1]:443", "203.0.113.1:443"})
	if err != nil {
		t.Fatalf("the second address never got its turn: %v", err)
	}
	c.Close()
	if d := time.Since(t0); d > 1500*time.Millisecond {
		t.Errorf("a dead first address took %s of 2s", d)
	}
	if strings.Join(r.dialed, " ") != "[2001:db8::1]:443 203.0.113.1:443" {
		t.Errorf("dialed %v", r.dialed)
	}
	// all dead: an error, with every address tried
	r = newRig()
	r.dead["[2001:db8::1]:443"], r.dead["203.0.113.1:443"] = true, true
	ctx2, cancel2 := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel2()
	if c, err := DialShared(ctx2, r.dial, "tcp", []string{"[2001:db8::1]:443", "203.0.113.1:443"}); err == nil || len(r.dialed) != 2 {
		if c != nil {
			c.Close()
		}
		t.Errorf("all dead: %v %v", err, r.dialed)
	}
}

// Each kind is guarded by what it is: a table of the decisions, a route that
// dials from this computer in full, a proxy on this computer as written, and a
// kind nobody decided is guarded.
func TestGuardByKind(t *testing.T) {
	fakeHere(t)
	want := map[string]Dials{
		"system": DialsHere, "tailscale": DialsTailnet, "socks": DialsProxy, "proxy": DialsProxy,
		"wireguard": DialsFar, "l2tp": DialsFar, "ipsec": DialsFar, "ikev2": DialsFar, "anyconnect": DialsFar,
		"openvpn": DialsFar, "globalprotect": DialsFar, "fortinet": DialsFar, "pulse": DialsFar, "f5": DialsFar,
	}
	for kind, k := range Kinds {
		if w, ok := want[kind]; !ok || k.Dials != w {
			t.Errorf("%s: Dials %d, table says %v (%v): decide it here when a kind is added", kind, k.Dials, w, ok)
		}
	}
	r := newRig()
	r.answers["app.example.com"] = [][]net.IP{ips("203.0.113.7")}
	r.answers["loop.example.com"] = [][]net.IP{ips("127.0.0.1")}
	look := func(ctx context.Context, h string) ([]net.IP, error) { return r.lookup(ctx, h) }
	saved := SystemLookup
	SystemLookup = look
	t.Cleanup(func() { SystemLookup = saved })

	own, far := OwnAddressDenied, FarOwnAddressDenied
	code := func(err error) string {
		if oe := (*out.Error)(nil); errors.As(err, &oe) {
			return oe.Code
		}
		return ""
	}
	for _, c := range []struct {
		name  string
		v     *store.Vpn
		d     func(Dialer) Dialer
		here  string // the refusal of 127.0.0.1 (none: "")
		named string // the refusal of a name that resolves to 127.0.0.1
	}{
		{"system", &store.Vpn{Kind: "system"}, nil, own, own},
		{"a kind nobody decided", &store.Vpn{Kind: "future"}, nil, own, own},
		{"wireguard with its stack's lookup", &store.Vpn{Kind: "wireguard"}, func(d Dialer) Dialer { return GuardRoute(&store.Vpn{Kind: "wireguard"}, d, look) }, far, far},
		{"wireguard without one (a session's dialer)", &store.Vpn{Kind: "wireguard"}, nil, "", ""},
		{"socks on this computer", &store.Vpn{Kind: "socks", Address: "127.0.0.1:1080"}, nil, own, ""},
		{"socks by name on this computer", &store.Vpn{Kind: "socks", Address: "localhost:1080"}, nil, own, ""},
		{"socks elsewhere", &store.Vpn{Kind: "socks", Address: "203.0.113.50:1080"}, nil, far, ""},
		{"proxy on this computer", &store.Vpn{Kind: "proxy", Address: "http://127.0.0.1:3128"}, nil, own, ""},
		{"proxy elsewhere", &store.Vpn{Kind: "proxy", Address: "http://proxy.example.com:3128"}, nil, far, ""},
		{"tailscale with its own lookup", &store.Vpn{Kind: "tailscale"}, func(d Dialer) Dialer { return GuardRoute(&store.Vpn{Kind: "tailscale"}, d, look) }, own, own},
		{"tailscale without one (a session's dialer)", &store.Vpn{Kind: "tailscale"}, nil, "", ""},
	} {
		r.dialed, r.lookups = nil, map[string]int{}
		d := GuardRoute(c.v, r.dial, nil)
		if c.d != nil {
			d = c.d(r.dial)
		}
		if got := code(r.ask(d, "127.0.0.1:80")); got != c.here {
			t.Errorf("%s: 127.0.0.1 refused with %q, want %q", c.name, got, c.here)
		}
		if got := code(r.ask(d, "loop.example.com:80")); got != c.named {
			t.Errorf("%s: a name that resolves to 127.0.0.1 refused with %q, want %q", c.name, got, c.named)
		}
		if err := r.ask(d, "app.example.com:80"); err != nil {
			t.Errorf("%s: an ordinary destination: %v", c.name, err)
		}
		if c.v.Kind == "socks" || c.v.Kind == "proxy" {
			if len(r.lookups) != 0 {
				t.Errorf("%s: a proxy's destination was looked up here: %v", c.name, r.lookups)
			}
		}
	}
}

// The one destination let through is the VPN's check address, as an address
// and a port, written as an address.
func TestSameAddress(t *testing.T) {
	for _, c := range []struct {
		dest, saved string
		same        bool
	}{
		{"10.0.0.1:443", "10.0.0.1:443", true},
		{"10.0.0.1:0443", "10.0.0.1:443", true},
		{"[::1]:8443", "[0:0:0:0:0:0:0:1]:8443", true},
		{"[::ffff:10.0.0.1]:443", "10.0.0.1:443", true},
		{"10.0.0.1:444", "10.0.0.1:443", false},
		{"10.0.0.2:443", "10.0.0.1:443", false},
		{"intranet.example:443", "intranet.example:443", false}, // a name is never the same
		{"10.0.0.1:443", "intranet.example:443", false},
		{"10.0.0.1:443", "", false},
		{"10.0.0.1:443", "10.0.0.1", false},
		{"10.0.0.1", "10.0.0.1:443", false},
	} {
		if got := sameAddress(c.dest, c.saved); got != c.same {
			t.Errorf("sameAddress(%q, %q) = %v", c.dest, c.saved, got)
		}
	}
	fakeHere(t)
	r := newRig()
	d := GuardRoute(&store.Vpn{Kind: "system", Check: "127.0.0.1:8443"}, r.dial, r.lookup)
	if err := r.ask(d, "127.0.0.1:8443"); err != nil {
		t.Errorf("the check address: %v", err)
	}
	for _, dest := range []string{"127.0.0.1:8444", "127.0.0.2:8443", "localhost:8443"} {
		if err := r.ask(d, dest); !denied(err) {
			t.Errorf("%s: %v", dest, err)
		}
	}
}

// The refusal says what it is, in words, and has one code.
func TestOwnDeniedWords(t *testing.T) {
	for why, want := range map[Why]string{
		WhyHere:       `the proxy does not connect to this computer's own addresses, and "x" is one`,
		WhyZone:       `the proxy does not connect to a network interface of this computer, and "x" names one`,
		WhySocket:     `the proxy connects only to a host and a port, not to "x"`,
		WhyUnresolved: `the proxy cannot tell whether "x" is this computer, so it does not connect`,
	} {
		var oe *out.Error
		if err := ownDenied(&Refusal{Why: why, Host: "x"}); !errors.As(err, &oe) || oe.Code != "OWN_ADDRESS_DENIED" || oe.Message != want || oe.Exit != out.ExitRemote {
			t.Errorf("%d: %+v", why, oe)
		}
	}
}

// dnsResponse is a raw DNS response for name with the answers a test gives.
func dnsResponse(t *testing.T, name string, answers func(b *dnsmessage.Builder, n dnsmessage.Name)) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	answers(&b, n)
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func a4(b *dnsmessage.Builder, owner dnsmessage.Name, ip [4]byte) {
	_ = b.AResource(dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET}, dnsmessage.AResource{A: ip})
}

// The answers of a tailnet's DNS: the addresses of the A and AAAA records that
// belong to the name or to an alias of it, in any order; another name's records
// in the same answer are not the name's.
func TestDNSAddresses(t *testing.T) {
	raw := dnsResponse(t, "node.example.ts.net.", func(b *dnsmessage.Builder, n dnsmessage.Name) {
		other := dnsmessage.MustNewName("other.example.")
		alias := dnsmessage.MustNewName("real.example.ts.net.")
		a4(b, alias, [4]byte{100, 64, 0, 7}) // listed before the alias that points to it
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}, dnsmessage.CNAMEResource{CNAME: alias})
		a4(b, n, [4]byte{100, 64, 0, 5})
		_ = b.AAAAResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}, dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}})
		a4(b, other, [4]byte{127, 0, 0, 1}) // not the name's
	})
	got, err := dnsAddresses(raw, "Node.Example.ts.net.")
	if err != nil || len(got) != 3 || !got[0].Equal(net.ParseIP("100.64.0.7")) || !got[1].Equal(net.ParseIP("100.64.0.5")) || !got[2].Equal(net.ParseIP("::1")) {
		t.Errorf("%v %v", got, err)
	}
	if _, err := dnsAddresses([]byte{1, 2, 3}, "x."); err == nil {
		t.Error("a broken response")
	}
}

// A name outside the tailnet resolves even when the tailnet has no name
// servers to ask: the node's DNS is tried first, then the system's, and the
// guard judges whichever answered.
func TestTailnetLookupFallsBackToTheSystem(t *testing.T) {
	fakeHere(t)
	tailnetAnswer := dnsResponse(t, "node.example.ts.net.", func(b *dnsmessage.Builder, n dnsmessage.Name) { a4(b, n, [4]byte{100, 64, 0, 5}) })
	empty := dnsResponse(t, "pub.example.com.", func(*dnsmessage.Builder, dnsmessage.Name) {})
	var asked []string
	system := newRig()
	system.answers["pub.example.com"] = [][]net.IP{ips("203.0.113.7")}
	system.answers["evil.example.com"] = [][]net.IP{ips("127.0.0.1")}
	query := func(_ context.Context, name, typ string) ([]byte, []*dnstype.Resolver, error) {
		asked = append(asked, typ+" "+name)
		switch name {
		case "node.example.ts.net.":
			if typ != "A" {
				return empty, nil, nil
			}
			return tailnetAnswer, nil, nil
		case "pub.example.com.":
			return empty, nil, nil // an answer with no address
		}
		return nil, nil, errors.New("no upstream name servers") // a tailnet with none
	}
	look := func(ctx context.Context, host string) ([]net.IP, error) {
		return tailnetLookup(ctx, host, query, system.lookup)
	}
	for name, want := range map[string]string{"node.example.ts.net": "100.64.0.5", "pub.example.com": "203.0.113.7"} {
		got, err := look(context.Background(), name)
		if err != nil || len(got) != 1 || got[0].String() != want {
			t.Errorf("%s: %v %v, want %s", name, got, err, want)
		}
	}
	if system.lookups["node.example.ts.net"] != 0 {
		t.Error("a tailnet name was looked up by the system")
	}
	// the answer of whichever resolver is judged, and the literal is dialed
	r := newRig()
	d := GuardRoute(&store.Vpn{Kind: "tailscale"}, r.dial, look)
	if err := r.ask(d, "evil.example.com:80"); !denied(err) {
		t.Errorf("a name outside the tailnet that is this computer: %v", err)
	}
	if err := r.ask(d, "pub.example.com:80"); err != nil || len(r.dialed) != 1 || r.dialed[0] != "203.0.113.7:80" {
		t.Errorf("an outside name: %v %v", err, r.dialed)
	}
	if _, err := look(context.Background(), "nosuch.example.com"); err == nil {
		t.Error("a name nobody answers")
	}
}

// A name that is not there is an error of the lookup, not a refusal.
func TestUnresolvedNameIsNotARefusal(t *testing.T) {
	fakeHere(t)
	r := newRig()
	d := GuardRoute(&store.Vpn{Kind: "system"}, r.dial, r.lookup)
	err := r.ask(d, "nosuch.example.com:80")
	var dns *net.DNSError
	if err == nil || denied(err) || !errors.As(err, &dns) {
		t.Errorf("%v", err)
	}
	r.answers["empty.example.com"] = [][]net.IP{nil}
	if err := r.ask(d, "empty.example.com:80"); err == nil || denied(err) || !errors.As(err, &dns) {
		t.Errorf("a name with no address: %v", err)
	}
}

// How a host is judged as written, with no lookup.
func TestWrittenHere(t *testing.T) {
	fakeHere(t)
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST.": true, "app.localhost": true, "127.0.0.1": true, "[::1]": false, "::1": true,
		"192.168.1.50": true, "203.0.113.9": false, "127.1": true, "0x7f000001": true, "0X7F.1": true, "2130706433": true,
		"0177.0.0.1": true, "10.0.0.08": true,
		"3d.de": false, "dev": false, "1e.example": false, "a1b2c3.example": false, "example.com": false, "0xg.example": false, "localhost.example.com": false,
	} {
		if got := WrittenHere(host); got != want {
			t.Errorf("WrittenHere(%q) = %v, want %v", host, got, want)
		}
	}
}

// A session whose proxy lacks the guard a tunnel needs is refused with
// VPN_RECONNECT_REQUIRED and never stopped: a tailnet's from a komando with no
// guard at all for any tunnel, one of a kind with its own network from before
// the far-end guard for a client of a route's proxy only. A session with the
// guard, a session whose process ended, and no session at all are no refusal.
func TestSessionTooOld(t *testing.T) {
	tsHome(t)
	start := func(name string, guard int) (*exec.Cmd, string) {
		c := exec.Command("sleep", "60")
		if err := c.Start(); err != nil {
			t.Skip("no sleep program:", err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
		s := &store.VpnSession{Vpn: name, PID: c.Process.Pid, ProcStart: ProcessStart(c.Process.Pid), StartedAt: time.Now(), LastUsed: time.Now(), Guard: guard}
		if err := store.UpdateRuntime(store.Save(), func(st *store.State) error { st.Sessions[name] = s; return nil }); err != nil {
			t.Fatal(err)
		}
		return c, record(t, name)
	}
	cases := []struct {
		name, kind string
		guard      int
		client     bool
		refused    bool
	}{
		{"tn-0", "tailscale", 0, false, true},
		{"tn-0c", "tailscale", 0, true, true},
		{"tn-1", "tailscale", 1, true, false},
		{"tn-2", "tailscale", GuardVersion, true, false},
		{"ovpn-0", "openvpn", 0, true, true},
		{"ovpn-1", "openvpn", 1, true, true},
		{"ovpn-1f", "openvpn", 1, false, false},
		{"ovpn-2", "openvpn", GuardVersion, true, false},
		{"wg-1", "wireguard", 1, true, true},
		{"socks-0", "socks", 0, true, false},
	}
	for _, c := range cases {
		p, before := start(c.name, c.guard)
		err := SessionTooOld(&store.Vpn{Name: c.name, Kind: c.kind}, c.client)
		if got := toErrCode(err) == "VPN_RECONNECT_REQUIRED"; got != c.refused || (!c.refused && err != nil) {
			t.Errorf("%s (client %v): %v", c.name, c.client, err)
		}
		if record(t, c.name) != before || !Alive(p.Process.Pid) {
			t.Errorf("%s: the session was touched", c.name)
		}
	}
	if err := SessionTooOld(&store.Vpn{Name: "nobody", Kind: "openvpn"}, true); err != nil {
		t.Errorf("no session: %v", err)
	}
	// a session whose process ended is no session: a new one starts, with the guard
	ended, _ := start("ended", 1)
	_ = ended.Process.Kill()
	_, _ = ended.Process.Wait()
	if err := SessionTooOld(&store.Vpn{Name: "ended", Kind: "openvpn"}, true); err != nil {
		t.Errorf("an ended session: %v", err)
	}
}

// record is the runtime record of VPN name's session as JSON.
func record(t *testing.T, name string) string {
	t.Helper()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(st.Sessions[name])
	return string(b)
}

// The refusal names the VPN, the commands that reconnect it, and who signs in
// when it starts again.
func TestReconnectRequiredWords(t *testing.T) {
	for _, c := range []struct {
		v      *store.Vpn
		signIn string
	}{
		{&store.Vpn{Name: "office", Kind: "openvpn", MFA: true}, "person"},
		{&store.Vpn{Name: "office", Kind: "fortinet", User: "ops"}, "person"},
		{&store.Vpn{Name: "office", Kind: "fortinet", User: "ops", KeyRef: "credential:office"}, "saved"},
		{&store.Vpn{Name: "office", Kind: "wireguard"}, "saved"},
	} {
		e, ok := ReconnectRequired(c.v).(*out.Error)
		if !ok || e.Code != "VPN_RECONNECT_REQUIRED" || e.Exit != out.ExitPolicy {
			t.Fatalf("%v", e)
		}
		d, _ := e.Details.(map[string]string)
		if d["vpn"] != "office" || d["kind"] != c.v.Kind || d["sign_in"] != c.signIn {
			t.Errorf("%+v: details %v, want sign_in %s", c.v, d, c.signIn)
		}
		for _, w := range []string{"`komando vpn " + c.v.Kind + " stop office`", "`komando vpn " + c.v.Kind + " start office`"} {
			if !strings.Contains(e.Hint, w) {
				t.Errorf("hint %q lacks %s", e.Hint, w)
			}
		}
		if !strings.Contains(e.Message, "office") || !strings.Contains(e.Message, "keeps running") {
			t.Errorf("message %q", e.Message)
		}
	}
}

// The closer of a route Open made from a session says that session's guard;
// a route without a session is this process's and is never too old.
func TestRouteTooOld(t *testing.T) {
	v := &store.Vpn{Name: "office", Kind: "openvpn"}
	for guard, refused := range map[int]bool{0: true, 1: true, GuardVersion: false} {
		_, closer, err := sessionDialer(store.Preview(), v, &store.VpnSession{Vpn: "office", Guard: guard}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got := RouteTooOld(v, closer, true) != nil; got != refused {
			t.Errorf("guard %d: refused %v, want %v", guard, got, refused)
		}
		if err := RouteTooOld(v, closer, false); err != nil {
			t.Errorf("guard %d, a forward: %v", guard, err)
		}
		closer.Close()
	}
	if err := RouteTooOld(v, nopCloser{}, true); err != nil {
		t.Errorf("a route without a session: %v", err)
	}
}

// A SOCKS or HTTP proxy on this computer is judged as written, with no lookup,
// so this computer's own name (the full one, the short one, and .local) is
// refused there; where names are looked up the same name is judged by its answer.
func TestProxyOnThisComputerRefusesItsOwnName(t *testing.T) {
	fakeHere(t)
	saved := ownHostName
	ownHostName = func() (string, error) { return "MacStudio.local", nil }
	t.Cleanup(func() { ownHostName = saved })
	r := newRig()
	r.answers["macstudio"] = [][]net.IP{ips("203.0.113.50")}
	r.answers["other.local"] = [][]net.IP{ips("203.0.113.51")}
	proxy := GuardRoute(&store.Vpn{Kind: "socks", Address: "127.0.0.1:1080"}, r.dial, nil)
	for _, name := range []string{"MacStudio.local", "macstudio.local.", "macstudio"} {
		if err := r.ask(proxy, name+":80"); !denied(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := r.ask(proxy, "other.local:80"); err != nil {
		t.Errorf("another .local name: %v", err)
	}
	if len(r.lookups) != 0 {
		t.Errorf("looked up %v", r.lookups)
	}
	full := GuardRoute(&store.Vpn{Kind: "system"}, r.dial, r.lookup)
	if err := r.ask(full, "macstudio:80"); err != nil || r.dialed[len(r.dialed)-1] != "203.0.113.50:80" {
		t.Errorf("a name looked up is judged by its answer: %v %v", err, r.dialed)
	}
}

// The words of a refusal name the destination, and the program's own lookup
// answers for an address without asking anyone.
func TestRefusalWordsAndSystemLookup(t *testing.T) {
	msg := (&Refusal{Why: WhyHere, Host: "evil.example"}).Error()
	if !strings.Contains(msg, "not allowed") || !strings.Contains(msg, "evil.example") {
		t.Errorf("%q", msg)
	}
	got, err := SystemLookup(context.Background(), "127.0.0.1")
	if err != nil || len(got) != 1 || !got[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("%v %v", got, err)
	}
	// an unresolved refusal with no lookup error behind it is a refusal, not a lookup failure
	if err := ownDenied(&Refusal{Why: WhyUnresolved, Host: "x.example"}); err == nil || strings.Contains(err.Error(), "cannot resolve") {
		t.Errorf("%v", err)
	}
}

// Whether the address of a socks or proxy VPN is on this computer: an address is
// judged as written and never looked up; a name by what it resolves to, once;
// a name nobody answers is no proxy on this computer.
func TestProxyIsHereByWhatItResolvesTo(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["203.0.113.9"] = [][]net.IP{ips("127.0.0.1")} // never asked: an address is not looked up
	r.answers["proxy.corp.example"] = [][]net.IP{ips("203.0.113.7")}
	r.answers["mine.corp.example"] = [][]net.IP{ips("203.0.113.7", "192.168.1.50")}
	r.answers["third.corp.example"] = [][]net.IP{ips("127.0.0.1")}
	saved := SystemLookup
	SystemLookup = r.lookup
	t.Cleanup(func() { SystemLookup = saved })
	for addr, want := range map[string]bool{
		"127.0.0.1:1080":                 true,
		"203.0.113.9:1080":               false,
		"socks5://203.0.113.9:1080":      false,
		"proxy.corp.example:1080":        false,
		"mine.corp.example:1080":         true,
		"http://third.corp.example:3128": true,
		"nobody.corp.example:1080":       false,
	} {
		if got := proxyIsHere(&store.Vpn{Kind: "socks", Address: addr}); got != want {
			t.Errorf("proxyIsHere(%q) = %v, want %v", addr, got, want)
		}
	}
	if r.lookups["203.0.113.9"] != 0 {
		t.Error("an address was looked up")
	}
}

// A store that cannot be read is no answer: the tunnel is refused, and
// nothing is stopped.
func TestSessionTooOldWithAnUnreadableStore(t *testing.T) {
	f := t.TempDir() + "/not-a-folder"
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMANDO_HOME", f)
	t.Setenv("KOMANDO_KEYCHAIN", "off")
	if err := SessionTooOld(&store.Vpn{Name: "tn", Kind: "tailscale"}, true); err == nil {
		t.Error("no store, and the tunnel went ahead")
	}
}
