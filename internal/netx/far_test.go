package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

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
	d := GuardFar(r.dial, Far{Lookup: r.lookup, Saved: func(a string) bool { return a == "127.0.0.1:8443" }})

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
	for _, addr := range []string{"10.0.0.5:22", "192.168.1.50:80", "app.example.com:80"} {
		if err := r.ask(d, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if want := "10.0.0.5:22 192.168.1.50:80 203.0.113.7:80"; strings.Join(r.dialed, " ") != want {
		t.Errorf("dialled %v, want %s (the first answer by address)", r.dialed, want)
	}
	// a saved destination on the far end's loopback stays closed to a client
	if err := r.ask(d, "127.0.0.1:8443"); !farRefused(err) {
		t.Errorf("a saved 127.0.0.1:8443: %v", err)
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
	if err := r.ask(GuardFar(r.dial, Far{Lookup: none}), "app.example.com:80"); !farRefused(err) {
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
	w := GuardFar(r.dial, Far{})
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

// The far end's own other addresses (Far.Own), in every form that carries
// them, are refused as written and by a name's answers; the person's saved
// destination is let through; without them, only SelfIP is judged.
func TestGuardFarOwnAddresses(t *testing.T) {
	r := newRig()
	r.answers["panel.example.com"] = [][]net.IP{ips("172.17.0.1")}
	own := func(ip net.IP) bool { return ip.Equal(net.ParseIP("10.0.0.5")) || ip.Equal(net.ParseIP("172.17.0.1")) }
	r.answers["saved.example.com"] = [][]net.IP{ips("127.0.0.1")}
	saved := []string{"10.0.0.5:3000", "127.0.0.1:3000", "saved.example.com:3000"}
	d := GuardFar(r.dial, Far{Lookup: r.lookup, Own: own, Saved: func(a string) bool {
		for _, s := range saved {
			if SameDestination(a, s) {
				return true
			}
		}
		return false
	}})
	for _, addr := range []string{"127.0.0.1:3000", "saved.example.com:3000"} {
		if err := r.ask(d, addr); !farRefused(err) {
			t.Errorf("a saved destination on the far end's loopback, %s: %v", addr, err)
		}
	}
	for _, addr := range []string{"10.0.0.5:80", "[::ffff:10.0.0.5]:80", "[64:ff9b::a00:5]:80", "172.17.0.1:2375", "panel.example.com:80", "127.0.0.1:80"} {
		r.dialed = nil
		if err := r.ask(d, addr); !farRefused(err) || len(r.dialed) != 0 {
			t.Errorf("%s: %v, dialled %v", addr, err, r.dialed)
		}
	}
	r.dialed = nil
	for _, addr := range []string{"10.0.0.6:80", "10.0.0.5:3000"} {
		if err := r.ask(d, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if err := r.ask(GuardFar(r.dial, Far{Lookup: r.lookup}), "10.0.0.5:80"); err != nil {
		t.Errorf("the far end's addresses not known: %v", err)
	}
}

// A forward's dialer (GuardTarget) of a kind with its own network goes where
// the person saved; a client's (GuardRoute) is judged.
func TestGuardTargetLeavesTheFarEndToThePerson(t *testing.T) {
	fakeHere(t)
	r := newRig()
	look := func(ctx context.Context, h string) ([]net.IP, error) { return r.lookup(ctx, h) }
	v := &store.Vpn{Kind: "wireguard"}
	for _, addr := range []string{"169.254.10.5:80", "127.0.0.1:8080"} {
		if err := r.ask(GuardTarget(v, r.dial, look), addr); err != nil {
			t.Errorf("a forward to %s: %v", addr, err)
		}
		if err := r.ask(GuardRoute(v, r.dial, look), addr); !farRefused(err) {
			t.Errorf("a client to %s: %v", addr, err)
		}
	}
}

func TestSameDestination(t *testing.T) {
	for _, c := range []struct {
		dest, saved string
		same        bool
	}{
		{"10.0.0.5:80", "10.0.0.5:80", true},
		{"[::ffff:10.0.0.5]:80", "10.0.0.5:80", true},
		{"Panel.Example.com.:80", "panel.example.com:80", true},
		{"panel.example.com:81", "panel.example.com:80", false},
		{"panel.example.com:80", "10.0.0.5:80", false},
		{"10.0.0.5:80", "panel.example.com:80", false},
		{"other.example.com:80", "panel.example.com:80", false},
		{":80", ":80", false},
	} {
		if got := SameDestination(c.dest, c.saved); got != c.same {
			t.Errorf("%s vs %s: %v", c.dest, c.saved, got)
		}
	}
}

// Answers keeps an answer for its time and no longer, never an error, shares
// one lookup among callers at once, and keeps at most Max names.
func TestAnswers(t *testing.T) {
	now := time.Unix(1000, 0)
	a := &Answers{TTL: 30 * time.Second, Max: 2, now: func() time.Time { return now }}
	calls := 0
	look := func(ip string, err error) func() ([]net.IP, error) {
		return func() ([]net.IP, error) { calls++; return ips(ip), err }
	}
	ctx := context.Background()
	got, _ := a.Lookup(ctx, "a.example", look("203.0.113.1", nil))
	got2, _ := a.Lookup(ctx, "A.example.", look("203.0.113.2", nil))
	if calls != 1 || !got2[0].Equal(got[0]) {
		t.Errorf("a fresh answer: %d lookups, %v", calls, got2)
	}
	now = now.Add(31 * time.Second)
	if got, _ := a.Lookup(ctx, "a.example", look("127.0.0.1", nil)); calls != 2 || !got[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("an old answer was used: %v", got)
	}
	_, _ = a.Lookup(ctx, "b.example", look("", errors.New("down")))
	_, _ = a.Lookup(ctx, "b.example", look("203.0.113.3", nil))
	if calls != 4 {
		t.Errorf("an error was kept: %d lookups", calls)
	}
	_, _ = a.Lookup(ctx, "c.example", look("203.0.113.4", nil))
	if len(a.kept) > 2 {
		t.Errorf("%d names kept, at most 2", len(a.kept))
	}
	// another name's lookup keeps what is kept: up to Max names at once
	k := &Answers{TTL: time.Minute, Max: 2, now: func() time.Time { return now }}
	calls = 0
	_, _ = k.Lookup(ctx, "x.example", look("203.0.113.5", nil))
	_, _ = k.Lookup(ctx, "y.example", look("203.0.113.6", nil))
	_, _ = k.Lookup(ctx, "x.example", look("203.0.113.5", nil))
	_, _ = k.Lookup(ctx, "y.example", look("203.0.113.6", nil))
	if calls != 2 || len(k.kept) != 2 {
		t.Errorf("two names under a Max of 2: %d lookups, %d kept; want 2 and 2", calls, len(k.kept))
	}

	shared := &Answers{TTL: time.Minute, Max: 8}
	release := make(chan struct{})
	var n sync.WaitGroup
	var mu sync.Mutex
	count := 0
	for range 5 {
		n.Add(1)
		go func() {
			defer n.Done()
			_, _ = shared.Lookup(ctx, "s.example", func() ([]net.IP, error) {
				mu.Lock()
				count++
				mu.Unlock()
				<-release
				return ips("203.0.113.9"), nil
			})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	n.Wait()
	if count != 1 {
		t.Errorf("five lookups at once of one name: %d made", count)
	}
}

// A session's dialer logs in with the forward's login when the session takes
// it (guard 2), and its closer gives a client's dialer with the plain login; a
// session an older komando started is logged in to as it always was.
func TestSessionDialerLogins(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	users := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 2)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, b[1])); err != nil {
					return
				}
				c.Write([]byte{5, 2})
				h := make([]byte, 2)
				if _, err := io.ReadFull(c, h); err != nil {
					return
				}
				u := make([]byte, h[1])
				io.ReadFull(c, u)
				users <- string(u)
				c.Write([]byte{1, 1}) // refused: only the name is wanted
			}(c)
		}
	}()
	for _, c := range []struct {
		guard          int
		forward, plain string
	}{{GuardVersion, "u" + ForwardLogin, "u"}, {1, "u", "u"}} {
		s := &store.VpnSession{Vpn: "office", Socks: ln.Addr().String(), SocksUser: "u", SocksPass: "p", Guard: c.guard}
		d, closer, err := sessionDialer(store.Preview(), &store.Vpn{Name: "office", Kind: "openvpn"}, s, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = d(context.Background(), "tcp", "10.0.0.5:80")
		cd, ok := closer.(ClientDialer)
		if !ok {
			t.Fatal("a session's closer offers no client dialer")
		}
		_, _ = cd.ClientDialer()(context.Background(), "tcp", "10.0.0.5:80")
		closer.Close()
		if f, p := <-users, <-users; f != c.forward || p != c.plain {
			t.Errorf("guard %d: logged in as %q and %q, want %q and %q", c.guard, f, p, c.forward, c.plain)
		}
	}
}
