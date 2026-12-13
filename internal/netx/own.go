package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// A proxy that komando serves for a route (a tunnel with -D, a VPN's own
// session) connects to the destination a client names. When the route reaches
// that destination from this computer's own network, a name or an address that
// means this computer would open a connection from this computer to its own
// services, with the route as the way in. This file is the one place that
// judges a destination for that, for the proxy and for the ssh-gate's dial.
//
// What an address of "this computer" is, is not decided here: the program says
// it once, in HereIP (the ssh-gate's own check), so there is one fact in one
// place. How a name is judged before it is looked up differs by caller (the gate
// refuses more of what it cannot tell than a proxy for ordinary users should),
// so each passes its own.

// HereIP says whether an address is this computer's: loopback, unspecified, one
// of its interface addresses, an address that reaches it too (NAT64, link-local,
// a cloud's metadata service). The program sets it; without it nothing is
// judged to be anywhere else (every destination is refused).
var HereIP func(ip net.IP) bool

// WrittenHere says whether a host as it is written is this computer, with no
// lookup: localhost and its subdomains, an address of this computer, or a name
// that ends in a number (a number in another form, 127.1 or 0x7f000001, which a
// resolver reads its own way and a browser never sends). A name made of digits
// and letters that does not end in a number (3d.de) and a name like this
// computer's short name are not: they are looked up, and judged by what they
// resolve to.
func WrittenHere(host string) bool {
	return writtenAs(host, func(ip net.IP) bool { return HereIP != nil && HereIP(ip) })
}

// writtenAs is WrittenHere and WrittenSelf: own judges an address.
func writtenAs(host string, own func(net.IP) bool) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return own(ip)
	}
	last := h[strings.LastIndex(h, ".")+1:]
	if rest, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(rest, "0123456789abcdef") == ""
	}
	return last != "" && strings.Trim(last, "0123456789") == ""
}

// OwnAddressDenied is the code of the refusal (the error catalog is made from the
// literals at the Errf calls in ownDenied).
const OwnAddressDenied = "OWN_ADDRESS_DENIED"

// Lookup resolves a name to its addresses, once.
type Lookup func(ctx context.Context, host string) ([]net.IP, error)

// SystemLookup is how this computer resolves a name; the program may swap it
// (tests, and the ssh-gate's own lookup).
var SystemLookup Lookup = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// Resolver is what a route's closer offers when the route's own network knows
// names (a tailnet): the lookup the route's dial would make.
type Resolver interface {
	LookupIPs(ctx context.Context, host string) ([]net.IP, error)
}

// Why a destination is refused.
type Why uint8

const (
	WhyHere       Why = iota // the destination is this computer
	WhySocket                // not a host and port (a socket path, no port, another network)
	WhyZone                  // an address with a zone: a link of this computer
	WhyUnresolved            // a name that does not resolve, or no way to judge
)

// Refusal is a destination NotHere does not let through.
type Refusal struct {
	Why  Why
	Host string
	Err  error // WhyUnresolved: what the lookup said
}

func (r *Refusal) Error() string { return "the destination is not allowed: " + r.Host }

// NotHere returns the addresses (host:port, as literals) to dial for addr, or
// the refusal. A name is looked up once, with lookup, and refused when any
// answer is this computer; the caller dials only the addresses returned, so no
// second lookup can answer differently between the check and the connection.
// written judges a host as written (WrittenHere, or the gate's own stricter rule).
func NotHere(ctx context.Context, network, addr string, lookup Lookup, written func(host string) bool) ([]string, *Refusal) {
	return NotAt(ctx, network, addr, lookup, written, HereIP)
}

// NotAt is NotHere for any place: own judges an answer (nil: there is no way
// to tell, and everything is refused), written a host as it is written, and
// lookup resolves a name where the connection will be made.
func NotAt(ctx context.Context, network, addr string, lookup Lookup, written func(host string) bool, own func(net.IP) bool) ([]string, *Refusal) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !strings.HasPrefix(network, "tcp") && !strings.HasPrefix(network, "udp") {
		return nil, &Refusal{Why: WhySocket, Host: addr}
	}
	if own == nil {
		return nil, &Refusal{Why: WhyUnresolved, Host: host, Err: errors.New("no way to tell this computer's addresses")}
	}
	switch {
	case strings.Contains(host, "%"):
		return nil, &Refusal{Why: WhyZone, Host: host}
	case written(host):
		return nil, &Refusal{Why: WhyHere, Host: host}
	case net.ParseIP(host) != nil:
		return []string{addr}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookup(lctx, host)
	if err == nil && len(ips) == 0 {
		err = &net.DNSError{Err: "no address", Name: host, IsNotFound: true}
	}
	if err != nil {
		return nil, &Refusal{Why: WhyUnresolved, Host: host, Err: err}
	}
	for _, ip := range ips {
		if own(ip) {
			return nil, &Refusal{Why: WhyHere, Host: host}
		}
	}
	res := make([]string, len(ips))
	for i, ip := range ips {
		res[i] = net.JoinHostPort(ip.String(), port)
	}
	return res, nil
}

// DialShared dials the addresses in order, each with its share of the time
// left among the addresses that are left: a dead one (an IPv6 black hole)
// leaves the next time to answer.
func DialShared(ctx context.Context, dial Dialer, network string, addrs []string) (net.Conn, error) {
	var errs []error
	for i, a := range addrs {
		c, err := dialShare(ctx, dial, network, a, len(addrs)-i)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func dialShare(ctx context.Context, dial Dialer, network, a string, left int) (net.Conn, error) {
	if end, ok := ctx.Deadline(); ok && left > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(end)/time.Duration(left))
		defer cancel() // a connection made is not tied to its dial's context
	}
	return dial(ctx, network, a)
}

// ownDenied is the error for a destination that is this computer's, said in
// words. The error catalog takes the message of the first literal code in the
// source, so the case that the proxy mostly gives comes first.
func ownDenied(r *Refusal) error {
	var dns *net.DNSError
	if r.Why == WhyUnresolved && errors.As(r.Err, &dns) {
		return fmt.Errorf("cannot resolve %s: %w", r.Host, r.Err) // a name that is not there is not a refusal
	}
	// exit 5: S-8.2 gives _DENIED exit 5, and exit 6 is a stop a person's yes clears; no yes clears this one
	const hint = "reach a service on this computer directly, not through a VPN's proxy; `komando vpn --help` lists the kinds of VPN"
	switch r.Why {
	case WhyHere:
		return out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED", hint,
			"the proxy does not connect to this computer's own addresses, and %q is one", r.Host)
	case WhyZone:
		return out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED", hint,
			"the proxy does not connect to a network interface of this computer, and %q names one", r.Host)
	case WhySocket:
		return out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED", hint,
			"the proxy connects only to a host and a port, not to %q", r.Host)
	}
	return out.Errf(out.ExitRemote, "OWN_ADDRESS_DENIED", hint,
		"the proxy cannot tell whether %q is this computer, so it does not connect", r.Host)
}

// GuardRoute returns d, the dialer Open gave for v, so that it connects only
// to a destination that is neither this computer nor, where the route has a
// far end of its own, that far end itself, as far as the route can tell:
//   - a route that reaches destinations from this computer's own network (a
//     system VPN, a tailnet for a name outside it) is checked in full, by the
//     addresses a name resolves to (HereIP holds every address SelfIP does);
//   - a route that an outer proxy dials for (a socks or proxy VPN) is checked
//     as written, since what it does with a name is its own: against this
//     computer when that proxy is on it, against the far end (SelfIP) when not;
//   - a route that runs its own network (WireGuard, the SSL and IPsec kinds)
//     is checked against its far end (GuardFar), by what its own lookup
//     answers: there an address of this computer is the far side's.
//
// lookup is the route's own way to resolve a name (a tailnet's, a stack's); nil
// is the system's. A tailnet or a stack without one (the dialer of a session,
// whose own process checks) is returned as it is. The one destination let
// through is the VPN's check address as an address and port, written as an
// address: the person saved it.
func GuardRoute(v *store.Vpn, d Dialer, lookup Lookup) Dialer {
	switch Kinds[v.Kind].Dials {
	case DialsFar:
		if lookup == nil {
			return d
		}
		return GuardFar(d, lookup, v.Check)
	case DialsProxy:
		if !proxyIsHere(v) {
			return GuardFar(d, nil, v.Check)
		}
		return guard(v, d, nil, true)
	case DialsTailnet:
		if lookup == nil {
			return d
		}
	}
	if lookup == nil {
		lookup = SystemLookup
	}
	return guard(v, d, lookup, false)
}

// GuardFar returns d so that it never connects a client to the far end's own
// addresses (SelfIP). lookup resolves a name where d connects (an SSH server's,
// a stack's); the name is looked up once, every answer judged, and only the
// judged addresses are dialled, never the name. With lookup nil the far end
// resolves names itself, so a destination is judged as written only. saved,
// an address and port the person saved for the route, is let through.
func GuardFar(d Dialer, lookup Lookup, saved string) Dialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if sameAddress(addr, saved) {
			return d(ctx, network, addr)
		}
		if lookup == nil {
			host, _, err := net.SplitHostPort(addr)
			switch {
			case err != nil || !strings.HasPrefix(network, "tcp"):
				return nil, farDenied(&Refusal{Why: WhySocket, Host: addr})
			case strings.Contains(host, "%"):
				return nil, farDenied(&Refusal{Why: WhyZone, Host: host})
			case WrittenSelf(host):
				return nil, farDenied(&Refusal{Why: WhyHere, Host: host})
			}
			return d(ctx, network, addr)
		}
		addrs, ref := NotAt(ctx, network, addr, lookup, WrittenSelf, SelfIP)
		if ref != nil {
			return nil, farDenied(ref)
		}
		return DialShared(ctx, d, network, addrs)
	}
}

// guard is the dialer: asWritten judges the destination without a lookup.
func guard(v *store.Vpn, d Dialer, lookup Lookup, asWritten bool) Dialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if sameAddress(addr, v.Check) {
			return d(ctx, network, addr)
		}
		if asWritten {
			host, _, err := net.SplitHostPort(addr)
			switch {
			case err != nil || !strings.HasPrefix(network, "tcp"):
				return nil, ownDenied(&Refusal{Why: WhySocket, Host: addr})
			case HereIP == nil:
				return nil, ownDenied(&Refusal{Why: WhyUnresolved, Host: host})
			case strings.Contains(host, "%"):
				return nil, ownDenied(&Refusal{Why: WhyZone, Host: host})
			case WrittenHere(host) || isOwnName(host):
				return nil, ownDenied(&Refusal{Why: WhyHere, Host: host})
			}
			return d(ctx, network, addr)
		}
		addrs, ref := NotHere(ctx, network, addr, lookup, WrittenHere)
		if ref != nil {
			return nil, ownDenied(ref)
		}
		return DialShared(ctx, d, network, addrs)
	}
}

// ownHostName is this computer's own name; tests answer for it.
var ownHostName = os.Hostname

// isOwnName: a host written as this computer's own name: the full one, the short
// one, or the short one with .local. No lookup is made where a proxy on this
// computer is judged as written, so what it would resolve to cannot be asked and
// a false refusal costs little; where names are looked up, such a name is judged
// by its answer instead.
func isOwnName(host string) bool {
	me, err := ownHostName()
	if err != nil || me == "" {
		return false
	}
	norm := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	h, me := norm(host), norm(me)
	short, _, _ := strings.Cut(me, ".")
	return h != "" && (h == me || h == short || h == short+".local")
}

// proxyIsHere: the address of a socks or proxy VPN is on this computer: as
// written, or by what its name resolves to (one lookup of the person's own
// setting, made when the proxy starts). With no way to judge, it is treated as
// here.
func proxyIsHere(v *store.Vpn) bool {
	host := v.Address
	if u, err := ProxyURL(v.Address); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(v.Address); err == nil {
		host = h
	}
	if HereIP == nil || WrittenHere(host) {
		return true
	}
	if net.ParseIP(host) != nil {
		return false // WrittenHere judged the address
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := SystemLookup(ctx, host)
	if err != nil {
		return false // a proxy that cannot be found is no proxy on this computer
	}
	for _, ip := range ips {
		if HereIP(ip) {
			return true
		}
	}
	return false
}

// sameAddress: dest and saved are both a literal address and port, and are
// the same address and the same port. A name is never the same: nothing but an
// address written as an address is let through.
func sameAddress(dest, saved string) bool {
	dh, dp, err1 := net.SplitHostPort(dest)
	sh, sp, err2 := net.SplitHostPort(saved)
	pa, e3 := strconv.Atoi(dp)
	pb, e4 := strconv.Atoi(sp)
	if err1 != nil || err2 != nil || e3 != nil || e4 != nil || pa != pb {
		return false
	}
	da, e1 := netip.ParseAddr(dh)
	sa, e2 := netip.ParseAddr(sh)
	return e1 == nil && e2 == nil && da.Unmap() == sa.Unmap()
}

// GuardVersion is the version of the proxy guard a session's process runs; a
// session records it (store.VpnSession.Guard) when it starts.
const GuardVersion = 1

// RestartUnguarded stops the background session of v when its kind connects from
// this computer (a tailnet) and the session was started by a komando with no
// guard in its proxy, so that Open starts a new one that has it. A proxy that
// asks for a session through such a one would otherwise keep it alive for as long
// as it is used. It reports whether it stopped one.
func RestartUnguarded(ctx context.Context, v *store.Vpn) bool {
	if Kinds[v.Kind].Dials != DialsTailnet {
		return false
	}
	st, err := store.Load()
	if err != nil {
		return false
	}
	unguarded := func(x *store.VpnSession) bool { return x.Guard < GuardVersion }
	s := st.Sessions[v.Name]
	if s == nil || !unguarded(s) || !SessionAlive(s) {
		return false
	}
	stopIfStale(writeFor(ctx), v.Name, s, unguarded)
	st, err = store.Load()
	return err == nil && st.Sessions[v.Name] == nil
}
