package cli

import (
	"context"
	"errors"
	"net"
	"testing"
)

// A conn reached through a VPN is dialed through the VPN's dialer. For a gate
// key that dialer is wrapped: an address or a name that is this computer is
// refused before the VPN is asked, and a name that only the VPN can resolve
// goes through.
func TestGateDialThroughVPNRefusesThisComputer(t *testing.T) {
	var dialed []string
	vpn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c, _ := net.Pipe()
		return c, nil
	}
	d := gateDialThroughVPN(vpn)
	for _, addr := range []string{"127.0.0.1:5432", "localhost:5432", "[::1]:5432", "0.0.0.0:5432", "[fe80::1%en0]:5432"} {
		if _, err := d(context.Background(), "tcp", addr); err == nil {
			t.Errorf("%s: dialed through the VPN", addr)
		}
	}
	if _, err := d(context.Background(), "unix", "/var/run/postgresql/.s.PGSQL.5432"); err == nil {
		t.Error("a socket on this computer was dialed")
	}
	// a network that is no tcp or udp is refused even when the address reads as host:port
	if _, err := d(context.Background(), "unix", "db.internal:5432"); err == nil {
		t.Error("a unix network was dialed through the VPN")
	}
	if len(dialed) != 0 {
		t.Errorf("the VPN was asked for %v", dialed)
	}
	if c, err := d(context.Background(), "udp", "10.8.0.5:53"); err != nil {
		t.Errorf("udp through the VPN: %v", err)
	} else {
		c.Close()
		dialed = dialed[:0]
	}
	for _, addr := range []string{"db.internal:5432", "10.8.0.5:5432"} {
		c, err := d(context.Background(), "tcp", addr)
		if err != nil {
			t.Errorf("%s: %v", addr, err)
			continue
		}
		c.Close()
	}
	if len(dialed) != 2 {
		t.Errorf("the VPN was asked for %v", dialed)
	}
}

// The lookup the gate uses outside the tests resolves an address written as
// one, with no name server asked.
func TestGateLookupDefaultResolvesAnAddress(t *testing.T) {
	ips, err := systemGateLookup(context.Background(), "127.0.0.1")
	if err != nil || len(ips) != 1 || !ips[0].IsLoopback() {
		t.Fatalf("systemGateLookup(127.0.0.1) = %v, %v", ips, err)
	}
}

// A failed read of the interfaces or of one interface's addresses is an
// error, never an empty list: an empty list would say "no address is this
// computer's" and let a key through.
func TestGateInterfacesFailClosed(t *testing.T) {
	boom := errors.New("route socket: permission denied")
	one := func() ([]net.Interface, error) { return []net.Interface{{Name: "x0"}}, nil }
	noAddr := func(net.Interface) ([]net.Addr, error) { return nil, nil }
	if got, err := systemGateInterfaces(func() ([]net.Interface, error) { return nil, boom }, noAddr); err == nil || got != nil {
		t.Errorf("a failed interface list: %v, %v", got, err)
	}
	if got, err := systemGateInterfaces(one, func(net.Interface) ([]net.Addr, error) { return nil, boom }); err == nil || got != nil {
		t.Errorf("a failed address list: %v, %v", got, err)
	}
	got, err := systemGateInterfaces(one, func(net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(8, 32)}, &net.IPAddr{IP: net.ParseIP("::1")}}, nil
	})
	if err != nil || len(got) != 1 || len(got[0].addrs) != 2 {
		t.Errorf("one interface with two addresses: %v, %v", got, err)
	}
}
