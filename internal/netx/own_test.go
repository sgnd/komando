package netx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// the interface addresses of the computer these tests pretend to run on
var fakeOwn = []netip.Addr{netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("fd00::50"), netip.MustParseAddr("10.9.8.7")}

// ownRig is a guard with a table for a resolver, a fixed list of own
// addresses and a dialer that records the address it is given and connects
// to nothing: no test makes a call off this computer.
type ownRig struct {
	g       *ownGuard
	answers map[string][][]netip.Addr // per name, one list per lookup (the last one repeats)
	lookups map[string]int
	dialed  []string
	failing map[string]bool // dial addresses that fail
}

func newRig(saved string) *ownRig {
	r := &ownRig{answers: map[string][][]netip.Addr{}, lookups: map[string]int{}, failing: map[string]bool{}}
	r.g = &ownGuard{saved: saved,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			lists, ok := r.answers[host]
			if !ok {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			n := r.lookups[host]
			r.lookups[host]++
			return lists[min(n, len(lists)-1)], nil
		},
		own: func() ([]netip.Addr, error) { return fakeOwn, nil },
		dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			r.dialed = append(r.dialed, addr)
			if r.failing[addr] {
				return nil, errors.New("refused")
			}
			c, _ := net.Pipe()
			return c, nil
		}}
	return r
}

func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func (r *ownRig) dial(addr string) error {
	c, err := r.g.Dial(context.Background(), "tcp", addr)
	if c != nil {
		c.Close()
	}
	return err
}

func isDenied(err error) bool {
	var oe *out.Error
	return errors.As(err, &oe) && oe.Code == OwnAddressDenied
}

// Every spelling of this computer is refused, as an address and as a name, and
// nothing is dialed.
func TestOwnGuardRefusesEverySpellingOfThisComputer(t *testing.T) {
	r := newRig("")
	for name, answer := range map[string][]string{
		"x.localhost": {"127.0.0.1"}, "localhost": {"::1", "127.0.0.1"}, "LOCALHOST.": {"127.0.0.1"},
		"127.1": {"127.0.0.1"}, "0x7f.1": {"127.0.0.1"}, "2130706433": {"127.0.0.1"}, "0177.0.0.1": {"127.0.0.1"},
		"loop.example.com": {"127.5.5.5"}, "zero.example.com": {"0.0.0.0"}, "this.example.com": {"0.1.2.3"},
		"v6.example.com": {"::"}, "mapped.example.com": {"::ffff:127.0.0.1"}, "mappedzero.example.com": {"::ffff:0.0.0.0"},
		"me.example.com": {"192.168.1.50"}, "me6.example.com": {"fd00::50"}, "mapped-me.example.com": {"::ffff:192.168.1.50"},
		"zone.example.com": {"fd00::50%en0"},
	} {
		r.answers[name] = [][]netip.Addr{ips(answer...)}
	}
	r.answers["127.0.0.1"] = nil // an address is never looked up
	for _, dest := range []string{
		"127.0.0.1:80", "127.255.255.254:80", "0.0.0.0:80", "0.9.9.9:80", "[::1]:80", "[0:0:0:0:0:0:0:1]:80", "[::]:80",
		"[::ffff:127.0.0.1]:80", "[::ffff:7f00:1]:80", "[::ffff:0.0.0.0]:80",
		"192.168.1.50:80", "10.9.8.7:80", "[fd00::50]:80", "[::ffff:192.168.1.50]:80", "[fd00::50%en0]:80",
	} {
		if err := r.dial(dest); !isDenied(err) {
			t.Errorf("%s: %v", dest, err)
		}
	}
	for name := range r.answers {
		if name == "127.0.0.1" {
			continue
		}
		if err := r.dial(name + ":8080"); !isDenied(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(r.dialed) != 0 {
		t.Errorf("a refused destination was dialed: %v", r.dialed)
	}
}

// One local answer among several refuses the name: the checked list is the
// whole list.
func TestOwnGuardRefusesANameWithOneLocalAnswer(t *testing.T) {
	r := newRig("")
	for _, order := range [][]string{{"93.184.216.34", "127.0.0.1"}, {"127.0.0.1", "93.184.216.34"}, {"93.184.216.34", "::1", "2606:2800::1"}} {
		r.answers["mixed.example.com"] = [][]netip.Addr{ips(order...)}
		if err := r.dial("mixed.example.com:443"); !isDenied(err) {
			t.Errorf("%v: %v", order, err)
		}
	}
	if len(r.dialed) != 0 {
		t.Errorf("dialed %v", r.dialed)
	}
}

// A name that answers differently the second time is looked up once and its
// first answer is the one dialed: no second lookup can move the connection
// to this computer after the check.
func TestOwnGuardDialsTheCheckedAddress(t *testing.T) {
	r := newRig("")
	r.answers["rebind.example.com"] = [][]netip.Addr{ips("93.184.216.34"), ips("127.0.0.1")}
	if err := r.dial("rebind.example.com:8443"); err != nil {
		t.Fatal(err)
	}
	if r.lookups["rebind.example.com"] != 1 || len(r.dialed) != 1 || r.dialed[0] != "93.184.216.34:8443" {
		t.Errorf("lookups %d, dialed %v", r.lookups["rebind.example.com"], r.dialed)
	}
	// the second connection looks up again, and is checked again
	if err := r.dial("rebind.example.com:8443"); !isDenied(err) {
		t.Errorf("second connection: %v", err)
	}
}

// An ordinary destination works: by name, by address, and with several answers
// it tries each checked one in order.
func TestOwnGuardLetsAnOrdinaryDestinationThrough(t *testing.T) {
	r := newRig("")
	r.answers["app.example.com"] = [][]netip.Addr{ips("93.184.216.34", "2606:2800:220:1::1")}
	r.answers["lan.example.com"] = [][]netip.Addr{ips("192.168.1.51")} // the same network, not this computer
	for _, dest := range []string{"app.example.com:443", "8.8.8.8:53", "[2606:4700::1111]:443", "lan.example.com:22", "10.0.0.5:5432"} {
		if err := r.dial(dest); err != nil {
			t.Errorf("%s: %v", dest, err)
		}
	}
	want := []string{"93.184.216.34:443", "8.8.8.8:53", "[2606:4700::1111]:443", "192.168.1.51:22", "10.0.0.5:5432"}
	if strings.Join(r.dialed, " ") != strings.Join(want, " ") {
		t.Errorf("dialed %v, want %v", r.dialed, want)
	}
	r.dialed = nil
	r.failing["93.184.216.34:443"] = true
	if err := r.dial("app.example.com:443"); err != nil || strings.Join(r.dialed, " ") != "93.184.216.34:443 [2606:2800:220:1::1]:443" {
		t.Errorf("fallback to the next answer: %v %v", err, r.dialed)
	}
	r.failing["[2606:2800:220:1::1]:443"] = true
	if err := r.dial("app.example.com:443"); err == nil || isDenied(err) {
		t.Errorf("every answer failed: %v", err)
	}
}

// The route's saved target is the one destination that may be this computer:
// written as saved, on the saved port, and nothing else.
func TestOwnGuardAllowsTheSavedTargetOnly(t *testing.T) {
	r := newRig("127.0.0.1:8443")
	r.answers["x.localhost"] = [][]netip.Addr{ips("127.0.0.1")}
	if err := r.dial("127.0.0.1:8443"); err != nil {
		t.Errorf("the saved target: %v", err)
	}
	for _, dest := range []string{"127.0.0.1:8444", "127.0.0.2:8443", "[::1]:8443", "x.localhost:8443", "192.168.1.50:8443", "0.0.0.0:8443"} {
		if err := r.dial(dest); !isDenied(err) {
			t.Errorf("%s with 127.0.0.1:8443 saved: %v", dest, err)
		}
	}
	if len(r.dialed) != 1 || r.dialed[0] != "127.0.0.1:8443" {
		t.Errorf("dialed %v", r.dialed)
	}
	// a saved name is the name, not what it resolves to
	r = newRig("Dev.Localhost.:3000")
	r.answers["dev.localhost"] = [][]netip.Addr{ips("127.0.0.1")}
	r.answers["x.localhost"] = [][]netip.Addr{ips("127.0.0.1")}
	if err := r.dial("dev.localhost:3000"); err != nil {
		t.Errorf("a saved name: %v", err)
	}
	if err := r.dial("x.localhost:3000"); !isDenied(err) {
		t.Errorf("another name for the same address: %v", err)
	}
	if err := r.dial("127.0.0.1:3000"); !isDenied(err) {
		t.Errorf("the address of a saved name: %v", err)
	}
	// an unreadable saved target allows nothing
	for _, saved := range []string{"nonsense", "127.0.0.1", ":80", "127.0.0.1:http"} {
		r = newRig(saved)
		if err := r.dial("127.0.0.1:80"); !isDenied(err) {
			t.Errorf("saved %q: %v", saved, err)
		}
	}
}

// When this computer's addresses cannot be listed nothing is dialed, and a
// lookup that fails says so as it is.
func TestOwnGuardFailsClosed(t *testing.T) {
	r := newRig("")
	r.answers["app.example.com"] = [][]netip.Addr{ips("93.184.216.34")}
	r.g.own = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if err := r.dial("app.example.com:443"); !isDenied(err) || len(r.dialed) != 0 {
		t.Errorf("no list of own addresses: %v %v", err, r.dialed)
	}
	r = newRig("")
	err := r.dial("nosuch.example.com:443")
	var dns *net.DNSError
	if !errors.As(err, &dns) || isDenied(err) {
		t.Errorf("no answer: %v", err)
	}
	r.answers["empty.example.com"] = [][]netip.Addr{nil}
	if err := r.dial("empty.example.com:443"); err == nil || isDenied(err) || len(r.dialed) != 0 {
		t.Errorf("an empty answer: %v %v", err, r.dialed)
	}
	if err := r.dial("no-port"); err == nil {
		t.Error("a destination with no port")
	}
}

// The refusal says what it is in plain words and does not hand the
// destination out as a command.
func TestOwnAddressDeniedMessage(t *testing.T) {
	r := newRig("")
	r.answers["x.localhost"] = [][]netip.Addr{ips("127.0.0.1")}
	err := r.dial("x.localhost:80")
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Exit != out.ExitRemote || oe.Code != "OWN_ADDRESS_DENIED" ||
		oe.Message != `the proxy does not connect to this computer's own addresses, and "x.localhost" is one` {
		t.Fatalf("%+v", oe)
	}
}

// Only the kind whose dialer is this computer's own network is guarded; the
// others come back as they are, and the real lists work on this computer.
func TestGuardOwnAddressesByKind(t *testing.T) {
	base := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("base") }
	for kind, k := range Kinds {
		d := GuardOwnAddresses(&store.Vpn{Name: "v", Kind: kind}, base)
		_, err := d(context.Background(), "tcp", "127.0.0.1:1")
		if got := isDenied(err); got != k.Local {
			t.Errorf("%s: denied %v, want %v (%v)", kind, got, k.Local, err)
		}
	}
	if !Kinds["system"].Local || Kinds["wireguard"].Local {
		t.Error("system dials from this computer, wireguard does not")
	}
	own, err := ownAddrs()
	if err != nil {
		t.Skip("no interface list here:", err)
	}
	for _, a := range own {
		if a != plain(a) {
			t.Errorf("%v is not in its plain form", a)
		}
	}
	if !isOwn(netip.MustParseAddr("::ffff:127.0.0.1"), own) || isOwn(netip.MustParseAddr("93.184.216.34"), nil) {
		t.Error("isOwn")
	}
}
