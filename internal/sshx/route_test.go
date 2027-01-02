package sshx

import (
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
)

// socksVPN is a SOCKS5 server on this computer that stands in for a VPN;
// asked returns the addresses it was asked to connect to.
func socksVPN(t *testing.T) (v *store.Vpn, asked func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var addrs []string
	serve := func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 262)
		if _, err := io.ReadFull(c, b[:2]); err != nil { // version, number of methods
			return
		}
		if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
			return
		}
		c.Write([]byte{5, 0})                                          // no login
		if _, err := io.ReadFull(c, b[:10]); err != nil || b[3] != 1 { // CONNECT to an IPv4 address
			return
		}
		to := net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(int(b[8])<<8|int(b[9])))
		mu.Lock()
		addrs = append(addrs, to)
		mu.Unlock()
		far, err := net.Dial("tcp", to)
		if err != nil {
			return
		}
		defer far.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { io.Copy(far, c); far.Close() }()
		io.Copy(c, far)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return &store.Vpn{Name: "office", Kind: "socks", Address: ln.Addr().String()},
		func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(addrs) }
}

func hopNames(hops []*store.Host) string {
	var n []string
	for _, h := range hops {
		n = append(n, h.Name)
	}
	return strings.Join(n, ",")
}

// A server behind two jump hosts is reached through both, in order, with
// and without a VPN in front; the VPN carries the first hop only. The path
// reads the same written out on the server or nested in the jump hosts.
func TestDialThroughTwoJumpHosts(t *testing.T) {
	for _, c := range []struct {
		name, edge, inner, app string // each server's --via
		vpn                    bool
	}{
		{"written out", "", "", "edge,inner", false},
		{"nested", "", "edge", "inner", false},
		{"VPN, written out", "", "", "office,edge,inner", true},
		{"VPN, nested", "office", "edge", "inner", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dialHome(t)
			key := clientKey(t)
			server := func(name, via string) *store.Host {
				a, p := testSSHD(t, newSigner(t))
				return &store.Host{Name: name, Address: a, Port: p, User: "u", Identity: key, Via: via}
			}
			edge, inner, app := server("edge", c.edge), server("inner", c.inner), server("app", c.app)
			st := newState(edge, inner, app)
			vpn, asked := socksVPN(t)
			st.Vpns["office"] = vpn
			if err := CheckRoute(st, app); err != nil {
				t.Fatal(err)
			}
			v, hops, err := Route(st, app)
			if err != nil || hopNames(hops) != "edge,inner,app" || (v != nil) != c.vpn {
				t.Fatalf("route: VPN %v, %s, %v", v, hopNames(hops), err)
			}
			cl, err := Dial(context.Background(), st, app, Options{ConnectTimeout: 10 * time.Second, HostKeyPolicy: "accept-new"})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			if n := len(cl.chain.clients); n != 2 {
				t.Errorf("%d jump hosts, want 2", n)
			}
			var want []string
			if c.vpn {
				want = []string{net.JoinHostPort(edge.Address, strconv.Itoa(edge.Port))}
			}
			if got := asked(); !slices.Equal(got, want) {
				t.Errorf("through the VPN: %v, want %v", got, want)
			}
		})
	}
}

// What stops a path inside a jump host's own --via is found without a
// connection.
func TestCheckRouteFollowsTheJumpHosts(t *testing.T) {
	st := newState(
		&store.Host{Name: "plain", Address: "10.0.0.1"},
		&store.Host{Name: "behind", Address: "10.0.0.2", Via: "office"},
		&store.Host{Name: "proxied", Address: "10.0.0.3", ProxyCommand: "nc %h %p"},
		&store.Host{Name: "win", Address: "10.0.0.4", Transport: store.TransportWinRM})
	st.Vpns["office"] = &store.Vpn{Name: "office", Kind: "socks", Address: "127.0.0.1:1"}
	for via, want := range map[string]string{
		"plain,behind": "VIA_ORDER", "plain,proxied": "PROXY_NOT_FIRST", "office,proxied": "PROXY_NOT_FIRST",
		"win": "NOT_SUPPORTED", "behind,plain": "", "proxied,plain": "", "office,plain": "",
	} {
		err := CheckRoute(st, &store.Host{Name: "app", Address: "10.0.0.9", Via: via})
		if want == "" {
			if err != nil {
				t.Errorf("--via %s: %v", via, err)
			}
			continue
		}
		if err == nil || asOutErr(t, err).Code != want {
			t.Errorf("--via %s: %v, want %s", via, err, want)
		}
	}
}

// A VPN that is down hides a server with a public address: the hint names
// that address and the edit that takes the VPN off the path. A private
// address gets the VPN's own hint only.
func TestVPNDownNamesAPublicAddress(t *testing.T) {
	dialHome(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nothing := ln.Addr().String()
	ln.Close()
	key := clientKey(t)
	st := newState(
		&store.Host{Name: "web", Address: "203.0.113.5", User: "u", Identity: key, Via: "office"},
		&store.Host{Name: "edge", Address: "203.0.113.6", User: "u", Identity: key},
		&store.Host{Name: "app", Address: "10.0.0.9", User: "u", Identity: key, Via: "office,edge"},
		&store.Host{Name: "inside", Address: "10.0.0.5", User: "u", Identity: key, Via: "office"},
		&store.Host{Name: "tail", Address: "100.64.0.5", User: "u", Identity: key, Via: "office"})
	st.Vpns["office"] = &store.Vpn{Name: "office", Kind: "socks", Address: nothing}
	for name, want := range map[string]string{
		"web":    "web has a public address (203.0.113.5): if it also answers without the VPN, take office off the --via path with `komando host ssh edit web --unset via`",
		"app":    "edge has a public address (203.0.113.6): if it also answers without the VPN, take office off the --via path with `komando host ssh edit app --via edge`",
		"inside": "", "tail": "",
	} {
		_, err := Dial(context.Background(), st, st.Hosts[name], Options{ConnectTimeout: 5 * time.Second, HostKeyPolicy: "accept-new"})
		e := asOutErr(t, err)
		if e.Code != "VPN_DOWN" || !strings.Contains(e.Hint, "start the SOCKS proxy") {
			t.Fatalf("%s: %+v", name, e)
		}
		if want == "" && strings.Contains(e.Hint, "public address") || !strings.Contains(e.Hint, want) {
			t.Errorf("%s: hint %q", name, e.Hint)
		}
	}
}
