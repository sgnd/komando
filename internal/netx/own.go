package netx

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// A proxy that komando serves for a route (a tunnel with -D, `vpn serve`)
// connects to the destination a client names. When the route's dialer is this
// computer's own network stack (a VPN of kind system), a name or an address
// that means this computer would open a connection from this computer to its
// own services, with the route as the way in. GuardOwnAddresses closes that.

// OwnAddressDenied is the error code of a destination that is, or resolves to,
// an address of the computer komando runs on.
const OwnAddressDenied = "OWN_ADDRESS_DENIED" // the catalog is made from the literals at the Errf calls below

// ownGuard checks a destination before its dialer is used.
type ownGuard struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error) // every address of a name
	own    func() ([]netip.Addr, error)                                 // every address of this computer's interfaces
	saved  string                                                       // host:port of the route's saved target, the one destination that may be this computer
	dial   Dialer
}

// ownDenied is the refusal of a destination that is this computer's. The error
// catalog takes the message of the first literal code in the source, so this is
// the one that comes first.
func ownDenied(host string) error {
	return out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED",
		"reach a service on this computer directly, not through the VPN; its own address is allowed only when it is the VPN's saved target (`komando vpn system edit TARGET --check HOST:PORT`)",
		"the proxy does not connect to this computer's own addresses, and %q is one", host)
}

// GuardOwnAddresses returns d, the dialer Open gave for v, so that it refuses
// a destination that is or resolves to an address of this computer, but for
// the route's own saved target. A kind whose dialer leaves from a network of
// its own (WireGuard, the SSL and IPsec kinds, a proxy that is elsewhere) is
// returned as it is: there such an address is the far side's.
func GuardOwnAddresses(v *store.Vpn, d Dialer) Dialer {
	if !Kinds[v.Kind].Local {
		return d
	}
	g := &ownGuard{lookup: lookupAddrs, own: ownAddrs, saved: v.Check, dial: d}
	return g.Dial
}

func lookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ownAddrs are the addresses of every interface of this computer, in their
// plain form (a v4-mapped v6 address as its v4 address, no zone).
func ownAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		var ip net.IP
		switch x := a.(type) {
		case *net.IPNet:
			ip = x.IP
		case *net.IPAddr:
			ip = x.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, plain(addr))
		}
	}
	return out, nil
}

// plain is a in the one form that two spellings of an address share.
func plain(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// isOwn says whether a is this computer's: loopback (127.0.0.0/8, ::1), the
// unspecified address and the whole 0.0.0.0/8 block (which a connect reads as
// this host), or one of own.
func isOwn(a netip.Addr, own []netip.Addr) bool {
	a = plain(a)
	if a.IsLoopback() || a.IsUnspecified() || (a.Is4() && a.As4()[0] == 0) {
		return true
	}
	for _, o := range own {
		if a == o {
			return true
		}
	}
	return false
}

// Dial resolves the destination once, refuses it when any answer is this
// computer's, and dials one of the checked answers by its address, so no second
// lookup can give another answer between the check and the dial.
func (g *ownGuard) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	answers, err := g.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if !g.isSaved(host, port) {
		own, err := g.own()
		if err != nil {
			// without this computer's addresses nothing can be checked
			return nil, out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED", "run `komando doctor`: it checks this computer's network setup",
				"the proxy cannot tell this computer's own addresses (%v), so it connects to nothing", err)
		}
		for _, a := range answers {
			if isOwn(a, own) {
				return nil, ownDenied(host)
			}
		}
	}
	var last error
	for _, a := range answers {
		c, err := g.dial(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// resolve is the addresses a destination host means: an address as it is, a
// name by one lookup. A name with no answer is an error, not an empty list.
func (g *ownGuard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	answers, err := g.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 {
		return nil, &net.DNSError{Err: "no answer", Name: host, IsNotFound: true}
	}
	return answers, nil
}

// isSaved: the destination is written the way the route's saved target is
// (the same host text, the same port). A name that resolves to the saved
// address, or another port of it, is not the saved target.
func (g *ownGuard) isSaved(host, port string) bool {
	if g.saved == "" {
		return false
	}
	sh, sp, err := net.SplitHostPort(g.saved)
	if err != nil {
		return false
	}
	norm := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	a, e1 := strconv.Atoi(sp)
	b, e2 := strconv.Atoi(port)
	return norm(sh) == norm(host) && e1 == nil && e2 == nil && a == b
}
