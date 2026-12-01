package cli

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
)

// A target the gate cannot find in the inventory is refused for reads as
// for changes, whatever the name resolves to: the gate fails closed (C640).
// A server in the inventory at another address still runs.
func TestGateUnresolvedTargetRefused(t *testing.T) {
	invHome(t)
	gateInventory(t)
	t.Chdir(t.TempDir())
	saved := gateLookup
	t.Cleanup(func() { gateLookup = saved })
	gateLookup = func(_ context.Context, host string) ([]net.IP, error) {
		switch strings.ToLower(strings.TrimSuffix(host, ".")) {
		case "web.example":
			return []net.IP{net.ParseIP("203.0.113.5")}, nil
		case "loop.example":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	const R = "SSH_GATE_REFUSED"
	for line, want := range map[string]string{
		"host ssh exec nosuch.example --read-only -- uptime":     R, // does not resolve
		"host ssh exec web.example --read-only -- uptime":        R, // resolves, not to this computer
		"host ssh exec NoSuch.Example. --read-only -- uptime":    R, // mixed case, trailing dot
		"host ssh exec Web.Example. --read-only -- uptime":       R,
		"host ssh exec 'fe80::1%en0' --read-only -- uptime":      R, // an IPv6 zone that is no loopback
		"fs cat nosuch.example /etc/hostname":                    R,
		"cache get nosuchconn a":                                 R,
		"cluster get nosuchconn pods":                            R,
		"host ssh exec web,nosuch.example --read-only -- uptime": R, // one unknown part is enough
		"host ssh exec loop.example --read-only -- uptime":       R, // resolves to this computer: as before
		"host ssh exec localhost --read-only -- uptime":          R,
		"host ssh exec LocalHost. --read-only -- uptime":         R,
		"host ssh exec 127.0.0.1 --read-only -- uptime":          R,
		"host ssh exec '::1' --read-only -- uptime":              R,
		"host ssh exec '[::1]:22' --read-only -- uptime":         R,
		"host ssh exec 'fe80::1%lo0' --read-only -- uptime":      R,
		"host ssh exec web --read-only -- uptime":                "", // in the inventory, elsewhere
		"host ssh exec Web --read-only -- uptime":                "",
		"fs cat web /etc/hostname":                               "",
	} {
		for _, readOnly := range []bool{true, false} {
			if got := gateAnswer(t, line, readOnly); got != want {
				t.Errorf("%q (read-only key %v): %q, want %q", line, readOnly, got, want)
			}
		}
	}
	words, err := gateWords("host ssh exec nosuch.example --read-only -- uptime")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, e := gateCheck(words, gateKey{readOnly: true}); e == nil || !strings.Contains(e.Message, `the gate cannot tell where "nosuch.example" is`) {
		t.Errorf("host ssh exec nosuch.example: %+v", e)
	}
}

// TestSSHGateNetwork pins where a key may connect, one rule per case: an
// IPv6 address that carries or leads to an IPv4 address of this computer
// (mapped, IPv4-compatible, SIIT, NAT64, local NAT64, 6to4, Teredo) is
// this computer, as are its link, its cloud's metadata services and its
// own LAN address in any of those forms; a server elsewhere is not.
func TestSSHGateNetwork(t *testing.T) {
	gateStubInterfaces(t) // this computer's LAN address is 192.168.1.10 (gateOwn)
	gateStubDNS(t, nil)
	cases := []struct {
		rule, addr string
		here       bool
	}{
		{"IPv4-mapped loopback", "::ffff:127.0.0.1", true},
		{"NAT64 loopback", "64:ff9b::7f00:1", true},
		{"IPv4-compatible loopback", "::127.0.0.1", true},
		{"SIIT loopback", "::ffff:0:127.0.0.1", true},
		{"6to4 of loopback", "2002:7f00:1::", true},
		{"local NAT64 of loopback", "64:ff9b:1::7f00:1", true},
		{"Teredo", "2001:0:7f00:1::", true},
		{"IPv4-mapped unspecified", "::ffff:0.0.0.0", true},
		{"NAT64 metadata service", "64:ff9b::a9fe:a9fe", true},
		{"IPv4-mapped metadata service", "::ffff:169.254.169.254", true},
		{"SIIT metadata service", "::ffff:0:a9fe:a9fe", true},
		{"NAT64 Alibaba metadata service", "64:ff9b::6464:64c8", true},
		{"AWS IPv6 metadata service", "fd00:ec2::254", true},
		{"IPv6 link-local", "fe80::1", true},
		{"NAT64 of this computer's LAN address", "64:ff9b::c0a8:10a", true},
		{"IPv4-mapped LAN address of this computer", "::ffff:192.168.1.10", true},
		{"SIIT LAN address of this computer", "::ffff:0:c0a8:10a", true},
		{"NAT64 private server elsewhere", "64:ff9b::a00:5", false},
		{"IPv4-mapped private server elsewhere", "::ffff:10.0.0.5", false},
		{"IPv4 server elsewhere", "203.0.113.5", false},
		{"IPv6 server elsewhere", "2001:db8::5", false},
	}
	for _, c := range cases {
		here, err := gateLocalAddr(c.addr)
		if here != c.here || err != nil {
			t.Errorf("%s (%s): here %v, %v, want here %v", c.rule, c.addr, here, err, c.here)
		}
		_, derr := gateDialAddrs(context.Background(), "tcp", net.JoinHostPort(c.addr, "22"))
		if (derr != nil) != c.here {
			t.Errorf("%s (%s): dial refused %v (%v), want refused %v", c.rule, c.addr, derr != nil, derr, c.here)
		}
	}
	// a malformed address carries no IPv4 address and leads to none
	for _, ip := range []net.IP{nil, {1, 2, 3}} {
		if v4 := gateCarriedIPv4(ip); v4 != nil || gateOpaqueIP(ip) {
			t.Errorf("%v: carries %v, opaque %v", []byte(ip), v4, gateOpaqueIP(ip))
		}
	}
	// a broadcast address is found also when the system gives an IPv4
	// network a 16-byte mask
	lan := gateIface{addrs: []*net.IPNet{{IP: net.ParseIP("192.168.5.10"), Mask: net.CIDRMask(120, 128)}}}
	if !lan.broadcasts(net.ParseIP("192.168.5.255")) || lan.broadcasts(net.ParseIP("192.168.5.7")) {
		t.Error("the broadcast address of an IPv4 network with a 16-byte mask")
	}
}

// TestSSHGateURLHosts pins the other hosts a conn URL names, one rule per
// case: the user part is no host, and of the query only host and hostaddr
// name one.
func TestSSHGateURLHosts(t *testing.T) {
	for _, c := range []struct {
		rule, url string
		want      []string
	}{
		{"the user part is no host", "postgres://u@10.0.0.6/x", []string{"10.0.0.6"}},
		{"a password with @ is no host", "postgres://u:p@ss@10.0.0.6/x", []string{"10.0.0.6"}},
		{"a URL without a user part", "postgres://db.example.com/x", []string{"db.example.com"}},
		{"other query keys name no host", "postgres://u@db.example.com/x?application_name=localhost&sslmode=require", []string{"db.example.com"}},
		{"host in the query, any case", "postgres://u@db.example.com/x?HOST=127.0.0.1", []string{"db.example.com", "127.0.0.1"}},
		{"hostaddr in the query", "postgres://u@db.example.com/x?hostaddr=10.0.0.9", []string{"db.example.com", "10.0.0.9"}},
	} {
		if got := gateURLHosts(c.url); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.rule, got, c.want)
		}
	}
}
