package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// Every in-process stack offers its own lookup, so GuardRoute judges its
// far end; without it the route would go unjudged (the case of a session's
// dialer, whose own process judges).
var (
	_ Resolver = wgCloser{}
	_ Resolver = tunCloser{}
)

func farRefused(err error) bool {
	var oe *out.Error
	return errors.As(err, &oe) && oe.Code == FarOwnAddressDenied
}

// The far end's own addresses, on any computer, and what stays reachable.
func TestSelfIP(t *testing.T) {
	for _, c := range []struct {
		addr string
		self bool
	}{
		{"127.0.0.1", true}, {"127.255.255.254", true}, {"::1", true}, {"::ffff:127.0.0.1", true},
		{"::127.0.0.1", true}, {"64:ff9b::7f00:1", true}, {"::ffff:0:7f00:1", true},
		{"0.0.0.0", true}, {"0.1.2.3", true}, {"::", true},
		{"169.254.169.254", true}, {"169.254.0.1", true}, {"fe80::1", true}, {"64:ff9b::a9fe:a9fe", true},
		{"fd00:ec2::254", true}, {"fd20:ce::254", true}, {"100.100.100.200", true}, {"168.63.129.16", true}, {"192.0.0.192", true},
		{"224.0.0.1", true}, {"255.255.255.255", true}, {"ff02::1", true},
		{"2002:7f00:1::1", true}, {"2001::1", true}, {"64:ff9b:1::1", true},
		{"10.0.0.5", false}, {"172.16.0.1", false}, {"192.168.1.50", false}, {"203.0.113.7", false},
		{"2001:db8::5", false}, {"fd12::1", false}, {"::ffff:10.0.0.5", false}, {"64:ff9b::a00:5", false},
	} {
		if got := SelfIP(net.ParseIP(c.addr)); got != c.self {
			t.Errorf("%s: SelfIP %v, want %v", c.addr, got, c.self)
		}
	}
	for _, ip := range []net.IP{nil, {1, 2, 3}} {
		if v4 := CarriedIPv4(ip); v4 != nil || opaqueIP(ip) {
			t.Errorf("%v: carries %v, opaque %v", []byte(ip), v4, opaqueIP(ip))
		}
	}
}

// GuardFar refuses the far end's own addresses as written and by every answer
// of a lookup made where the connection is made, and dials only the addresses
// it judged. This computer's addresses are no concern of it: there they are
// the far side's.
func TestGuardFar(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["loop.example.com"] = [][]net.IP{ips("127.0.0.1")}
	r.answers["v6.example.com"] = [][]net.IP{ips("::1")}
	r.answers["mapped.example.com"] = [][]net.IP{ips("::ffff:127.0.0.1")}
	r.answers["any.example.com"] = [][]net.IP{ips("0.0.0.0")}
	r.answers["ll.example.com"] = [][]net.IP{ips("fe80::1")}
	r.answers["meta.example.com"] = [][]net.IP{ips("169.254.169.254")}
	r.answers["two.example.com"] = [][]net.IP{ips("203.0.113.7", "127.0.0.1")}
	r.answers["app.example.com"] = [][]net.IP{ips("203.0.113.7", "2001:db8::7")}
	r.answers["flip.example.com"] = [][]net.IP{ips("203.0.113.9"), ips("127.0.0.1")}
	d := GuardFar(r.dial, r.lookup, "127.0.0.1:8443")

	for _, addr := range []string{
		"127.0.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80", "0.0.0.0:80", "127.1:80", "0x7f000001:80",
		"localhost:80", "a.LOCALHOST.:80", "169.254.169.254:80", "[fe80::1%25eth0]:80", "[fe80::1%eth0]:80",
		"loop.example.com:80", "v6.example.com:80", "mapped.example.com:80", "any.example.com:80",
		"ll.example.com:80", "meta.example.com:80", "two.example.com:80", "/tmp/sock",
	} {
		r.dialed = nil
		if err := r.ask(d, addr); !farRefused(err) || len(r.dialed) != 0 {
			t.Errorf("%s: %v, dialled %v", addr, err, r.dialed)
		}
	}
	r.dialed = nil
	for _, addr := range []string{"10.0.0.5:22", "192.168.1.50:80", "127.0.0.1:8443", "app.example.com:80"} {
		if err := r.ask(d, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if want := "10.0.0.5:22 192.168.1.50:80 127.0.0.1:8443 203.0.113.7:80"; strings.Join(r.dialed, " ") != want {
		t.Errorf("dialled %v, want %s (the saved check, the first answer by address)", r.dialed, want)
	}

	r.dialed, r.lookups = nil, map[string]int{}
	if err := r.ask(d, "flip.example.com:80"); err != nil {
		t.Fatal(err)
	}
	if err := r.ask(d, "flip.example.com:80"); !farRefused(err) {
		t.Errorf("the second answer, 127.0.0.1: %v", err)
	}
	if len(r.dialed) != 1 || r.dialed[0] != "203.0.113.9:80" {
		t.Errorf("a name whose answer changes: dialled %v", r.dialed)
	}

	// a lookup that cannot be made at the far end refuses the name; one that
	// says the name is not there is no refusal; nothing is dialled either way
	none := func(context.Context, string) ([]net.IP, error) {
		return nil, fmt.Errorf("%w: exit 127", ErrNoFarLookup)
	}
	r.dialed = nil
	if err := r.ask(GuardFar(r.dial, none, ""), "app.example.com:80"); !farRefused(err) {
		t.Errorf("no lookup at the far end: %v", err)
	}
	var dns *net.DNSError
	if err := r.ask(d, "gone.example.com:80"); farRefused(err) || !errors.As(err, &dns) {
		t.Errorf("a name that is not there: %v", err)
	}
	if len(r.dialed) != 0 {
		t.Errorf("dialled %v", r.dialed)
	}

	// without a lookup (an outer proxy resolves): as written only
	r.dialed, r.lookups = nil, map[string]int{}
	w := GuardFar(r.dial, nil, "")
	if err := r.ask(w, "127.0.0.1:80"); !farRefused(err) {
		t.Errorf("as written, 127.0.0.1: %v", err)
	}
	if err := r.ask(w, "loop.example.com:80"); err != nil || len(r.lookups) != 0 || len(r.dialed) != 1 || r.dialed[0] != "loop.example.com:80" {
		t.Errorf("as written, a name goes on as it is: %v, looked up %v, dialled %v", err, r.lookups, r.dialed)
	}
}

// The refusal has one code and its words never repeat the destination (a page
// chose it).
func TestFarDeniedWords(t *testing.T) {
	for _, why := range []Why{WhyHere, WhyZone, WhySocket} {
		var oe *out.Error
		err := farDenied(&Refusal{Why: why, Host: "dest.example.com"})
		if !errors.As(err, &oe) || oe.Code != "FAR_OWN_ADDRESS_DENIED" || oe.Exit != out.ExitRemote || strings.Contains(oe.Message+oe.Hint, "dest.example.com") {
			t.Errorf("%d: %+v", why, oe)
		}
	}
	err := farDenied(&Refusal{Why: WhyUnresolved, Host: "dest.example.com", Err: fmt.Errorf("%w: exit 127", ErrNoFarLookup)})
	if !farRefused(err) || strings.Contains(err.Error(), "dest.example.com") {
		t.Errorf("no lookup: %v", err)
	}
	if err := farDenied(&Refusal{Why: WhyUnresolved, Err: errors.New("i/o timeout")}); farRefused(err) {
		t.Errorf("a far end that did not answer is no refusal: %v", err)
	}
}

// GuardRoute judges the far end of a kind with its own stack when the stack's
// lookup is there, and of a socks or proxy VPN elsewhere as written.
func TestGuardRouteFarEnd(t *testing.T) {
	fakeHere(t)
	r := newRig()
	r.answers["loop.example.com"] = [][]net.IP{ips("127.0.0.1")}
	r.answers["lan.example.com"] = [][]net.IP{ips("192.168.1.50")}
	look := func(ctx context.Context, h string) ([]net.IP, error) { return r.lookup(ctx, h) }
	for kind, k := range Kinds {
		if k.Dials != DialsFar {
			continue
		}
		v := &store.Vpn{Kind: kind}
		d := GuardRoute(v, r.dial, look)
		if err := r.ask(d, "127.0.0.1:80"); !farRefused(err) {
			t.Errorf("%s: 127.0.0.1: %v", kind, err)
		}
		if err := r.ask(d, "loop.example.com:80"); !farRefused(err) {
			t.Errorf("%s: a name the stack resolves to 127.0.0.1: %v", kind, err)
		}
		// an address of this computer is the far side's there
		if err := r.ask(d, "lan.example.com:80"); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
