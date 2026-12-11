package cli

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/store"
)

// socksAsk sends a SOCKS5 CONNECT for the request bytes (address type, address
// and port) to a proxy served by socks5Auth over cm, and returns the reply code.
func socksAsk(t *testing.T, cm *connMgr, request []byte) byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go func() { socks5Auth(server, cm, log.New(io.Discard, "", 0), "", "", nil); server.Close() }()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	client.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(client, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	client.Write(append([]byte{5, 1, 0}, request...))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(client, rep); err != nil {
		t.Fatal(err)
	}
	return rep[1]
}

// The proxy of a route that dials from this computer refuses a destination that
// is this computer, names the refusal "not allowed" to the client and dials
// nothing; an ordinary destination goes through, and a kind that dials from a
// network of its own is not asked. The dialer is a stand-in: no connection is
// made, and the only lookup is localhost, from this computer's own hosts file.
func TestSocksProxyRefusesThisComputersOwnAddresses(t *testing.T) {
	var mu sync.Mutex
	var dialed []string
	base := func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		c, _ := net.Pipe()
		return c, nil
	}
	proxy := func(kind string) *connMgr {
		return &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, vpnDial: netx.GuardOwnAddresses(&store.Vpn{Name: "v", Kind: kind}, base)}
	}
	ip4 := func(a, b, c, d byte, port byte) []byte { return []byte{1, a, b, c, d, 0, port} }
	name := func(n string, port byte) []byte { return append(append([]byte{3, byte(len(n))}, n...), 0, port) }
	loop6 := append([]byte{4}, append(net.ParseIP("::1"), 0, 80)...)

	for what, request := range map[string][]byte{
		"127.0.0.1": ip4(127, 0, 0, 1, 80), "127.9.9.9": ip4(127, 9, 9, 9, 80), "0.0.0.0": ip4(0, 0, 0, 0, 80),
		"[::1]": loop6, "localhost": name("localhost", 80), "x.localhost": name("x.localhost", 80),
	} {
		if code := socksAsk(t, proxy("system"), request); code != 2 {
			t.Errorf("%s through a system VPN: reply %d, want 2 (not allowed)", what, code)
		}
	}
	if len(dialed) != 0 {
		t.Fatalf("a refused destination was dialed: %v", dialed)
	}
	if code := socksAsk(t, proxy("system"), ip4(93, 184, 216, 34, 80)); code != 0 || len(dialed) != 1 || dialed[0] != "93.184.216.34:80" {
		t.Errorf("an ordinary destination: reply %d, dialed %v", code, dialed)
	}
	// a VPN that runs its own network is asked nothing: 127.0.0.1 there is its own
	dialed = nil
	if code := socksAsk(t, proxy("wireguard"), ip4(127, 0, 0, 1, 80)); code != 0 || len(dialed) != 1 {
		t.Errorf("a WireGuard route: reply %d, dialed %v", code, dialed)
	}
}
