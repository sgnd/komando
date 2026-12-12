package netx

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// This computer, for these tests, is loopback, 192.168.1.50 and a name that
// ends in .localhost, as the program's own check is told to answer; the real
// check is the ssh-gate's and has its tests there. Nothing here makes a lookup
// off this computer or a connection: the lookups and the dialers are stand-ins.
func fakeHere(t *testing.T) {
	t.Helper()
	savedIP, savedWritten := HereIP, HereWritten
	HereIP = func(ip net.IP) bool {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.Equal(net.ParseIP("192.168.1.50"))
	}
	HereWritten = func(h string) bool {
		return h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.Contains(h, "%") || net.ParseIP(h) != nil && HereIP(net.ParseIP(h))
	}
	t.Cleanup(func() { HereIP, HereWritten = savedIP, savedWritten })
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
		{"tcp", "nosuch.example.com:80", nil, WhyUnresolved},
		{"tcp", "empty.example.com:80", nil, WhyUnresolved},
	} {
		got, ref := NotHere(ctx, c.network, c.addr, r.lookup)
		switch {
		case c.want == nil && (ref == nil || ref.Why != c.why):
			t.Errorf("%s %s: %v %v, want refused (%d)", c.network, c.addr, got, ref, c.why)
		case c.want != nil && (ref != nil || strings.Join(got, " ") != strings.Join(c.want, " ")):
			t.Errorf("%s %s: %v %v, want %v", c.network, c.addr, got, ref, c.want)
		}
	}
	for _, name := range []string{"203.0.113.9", "127.0.0.1", "localhost", "[2001:db8::5]"} {
		if r.lookups[name] != 0 {
			t.Errorf("%s was looked up", name)
		}
	}
	// with no way to judge, nothing is let through
	HereIP = nil
	if _, ref := NotHere(ctx, "tcp", "203.0.113.9:80", r.lookup); ref == nil {
		t.Error("no check, and a destination was let through")
	}
}

// A name is looked up once: what is checked is what is dialed, whatever a
// second lookup would answer.
func TestGuardDialsTheCheckedAddress(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["rebind.example.com"] = [][]net.IP{ips("203.0.113.7"), ips("127.0.0.1")}
	d := GuardOwnAddresses(&store.Vpn{Kind: "system"}, r.dial, r.lookup)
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

	for _, c := range []struct {
		name  string
		v     *store.Vpn
		d     func(Dialer) Dialer
		here  bool // 127.0.0.1 refused
		named bool // a name that resolves to 127.0.0.1 refused
	}{
		{"system", &store.Vpn{Kind: "system"}, nil, true, true},
		{"a kind nobody decided", &store.Vpn{Kind: "future"}, nil, true, true},
		{"wireguard", &store.Vpn{Kind: "wireguard"}, nil, false, false},
		{"socks on this computer", &store.Vpn{Kind: "socks", Address: "127.0.0.1:1080"}, nil, true, false},
		{"socks by name on this computer", &store.Vpn{Kind: "socks", Address: "localhost:1080"}, nil, true, false},
		{"socks elsewhere", &store.Vpn{Kind: "socks", Address: "203.0.113.50:1080"}, nil, false, false},
		{"proxy on this computer", &store.Vpn{Kind: "proxy", Address: "http://127.0.0.1:3128"}, nil, true, false},
		{"proxy elsewhere", &store.Vpn{Kind: "proxy", Address: "http://proxy.example.com:3128"}, nil, false, false},
		{"tailscale with its own lookup", &store.Vpn{Kind: "tailscale"}, func(d Dialer) Dialer { return GuardOwnAddresses(&store.Vpn{Kind: "tailscale"}, d, look) }, true, true},
		{"tailscale without one (a session's dialer)", &store.Vpn{Kind: "tailscale"}, nil, false, false},
	} {
		r.dialed, r.lookups = nil, map[string]int{}
		d := GuardOwnAddresses(c.v, r.dial, nil)
		if c.d != nil {
			d = c.d(r.dial)
		}
		if got := denied(r.ask(d, "127.0.0.1:80")); got != c.here {
			t.Errorf("%s: 127.0.0.1 denied %v, want %v", c.name, got, c.here)
		}
		if got := denied(r.ask(d, "loop.example.com:80")); got != c.named {
			t.Errorf("%s: a name that resolves to 127.0.0.1 denied %v, want %v", c.name, got, c.named)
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
	d := GuardOwnAddresses(&store.Vpn{Kind: "system", Check: "127.0.0.1:8443"}, r.dial, r.lookup)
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

// The answers of a tailnet's DNS: the addresses of the A and AAAA records,
// whatever else the response holds.
func TestDNSAddresses(t *testing.T) {
	name := dnsmessage.MustNewName("node.example.ts.net.")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, dnsmessage.CNAMEResource{CNAME: name})
	_ = b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, dnsmessage.AResource{A: [4]byte{100, 64, 0, 5}})
	_ = b.AAAAResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}})
	raw, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	got, err := dnsAddresses(raw)
	if err != nil || len(got) != 2 || !got[0].Equal(net.ParseIP("100.64.0.5")) || !got[1].Equal(net.ParseIP("::1")) {
		t.Errorf("%v %v", got, err)
	}
	if _, err := dnsAddresses([]byte{1, 2, 3}); err == nil {
		t.Error("a broken response")
	}
}
