package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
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

// writtenAs is WrittenHere, and GuardFar's judgement as written: own judges
// an address.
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

// GuardTarget returns d, the dialer Open gave for v, so that it connects only
// to a destination that is not this computer, as far as the route can tell. It
// is the dialer for what the person saved (a forward's target, komando's own
// connections to a server or a conn); a client of a route's proxy gets
// GuardRoute, which judges the far end too.
//   - a route that reaches destinations from this computer's own network (a
//     system VPN, a tailnet for a name outside it) is checked in full, by the
//     addresses a name resolves to;
//   - a route that an outer proxy dials for (a socks or proxy VPN) is checked
//     as written when that proxy is on this computer, since what it does with a
//     destination is its own: no lookup is made here;
//   - a route that runs its own network (WireGuard, the SSL and IPsec kinds)
//     is returned as it is: there an address of this computer is the far side's.
//
// lookup is the route's own way to resolve a name (a tailnet's); nil is the
// system's. A tailnet without one (the dialer of a session, whose own process
// checks) is returned as it is. The one destination let through is the VPN's
// check address as an address and port, written as an address.
func GuardTarget(v *store.Vpn, d Dialer, lookup Lookup) Dialer {
	switch Kinds[v.Kind].Dials {
	case DialsFar:
		return d
	case DialsProxy:
		if !proxyIsHere(v) {
			return d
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

// GuardRoute is GuardTarget for a client of a route's proxy (a page in a
// browser tab): where the route has a far end of its own, the far end's own
// addresses are refused too (GuardFar).
//   - a route that runs its own network: by what its own lookup answers; a
//     stack without one (the dialer of a session, whose own process judges) is
//     returned as it is;
//   - a socks or proxy VPN on another computer: as written, since that proxy
//     resolves names itself.
//
// Every other route's far end is this computer: GuardTarget judges it, and
// HereIP holds every address SelfIP does. The VPN's check address is a saved
// destination (Far.Saved).
func GuardRoute(v *store.Vpn, d Dialer, lookup Lookup) Dialer {
	saved := func(addr string) bool { return sameAddress(addr, v.Check) }
	switch Kinds[v.Kind].Dials {
	case DialsFar:
		if lookup == nil {
			return d
		}
		return GuardFar(d, Far{Lookup: lookup, Saved: saved})
	case DialsProxy:
		if !proxyIsHere(v) {
			return GuardFar(d, Far{Saved: saved})
		}
	}
	return GuardTarget(v, d, lookup)
}

// Far is how GuardFar judges a far end.
type Far struct {
	// Lookup resolves a name where the dial connects (an SSH server's, a
	// stack's); nil: the far end resolves names itself, and a destination is
	// judged as written only.
	Lookup Lookup
	// Own says whether an address is one of the far end's own others (its
	// interfaces: a LAN, a public address, a bridge), beside SelfIP; nil: not
	// known, and only SelfIP is judged.
	Own func(net.IP) bool
	// Saved says whether a destination (host:port as asked) is one the person
	// saved for the route: it is judged against SelfIP only, not against Own.
	// Its loopback, own link and metadata stay closed to a client: those are
	// reached by a forward the person saves (-L), not by a saved address that
	// an AI agent can add without a flag.
	Saved func(addr string) bool
}

// GuardFar returns d so that it never connects a client to the far end's own
// addresses. A name is looked up once, every answer judged, and only the
// judged addresses are dialled, never the name.
func GuardFar(d Dialer, f Far) Dialer {
	own := SelfIP
	if f.Own != nil {
		own = func(ip net.IP) bool {
			v4 := CarriedIPv4(ip)
			return SelfIP(ip) || f.Own(ip) || v4 != nil && f.Own(v4)
		}
	}
	written := func(host string) bool { return writtenAs(host, own) }
	var self Dialer
	if f.Saved != nil {
		self = GuardFar(d, Far{Lookup: f.Lookup})
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if self != nil && f.Saved(addr) {
			return self(ctx, network, addr)
		}
		if f.Lookup == nil {
			host, _, err := net.SplitHostPort(addr)
			switch {
			case err != nil || !strings.HasPrefix(network, "tcp"):
				return nil, farDenied(&Refusal{Why: WhySocket, Host: addr})
			case strings.Contains(host, "%"):
				return nil, farDenied(&Refusal{Why: WhyZone, Host: host})
			case written(host):
				return nil, farDenied(&Refusal{Why: WhyHere, Host: host})
			}
			return d(ctx, network, addr)
		}
		addrs, ref := NotAt(ctx, network, addr, f.Lookup, written, own)
		if ref != nil {
			return nil, farDenied(ref)
		}
		return DialShared(ctx, d, network, addrs)
	}
}

// SameDestination: dest and saved name the same host and port: an address by
// its value (an IPv4-mapped one as IPv4), a name by its letters, whatever
// their case and a final dot.
func SameDestination(dest, saved string) bool {
	if sameAddress(dest, saved) {
		return true
	}
	dh, dp, err1 := net.SplitHostPort(dest)
	sh, sp, err2 := net.SplitHostPort(saved)
	if err1 != nil || err2 != nil || net.ParseIP(dh) != nil || net.ParseIP(sh) != nil {
		return false
	}
	pa, e1 := strconv.Atoi(dp)
	pb, e2 := strconv.Atoi(sp)
	norm := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	return e1 == nil && e2 == nil && pa == pb && dh != "" && norm(dh) == norm(sh)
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
// session records it (store.VpnSession.Guard) when it starts. 2: the proxy
// judges the far end for a client, and takes a forward's login (the session's
// user name plus ForwardLogin) for what the person saved.
const GuardVersion = 2

// ForwardLogin ends the SOCKS user name of a session's proxy for a dial of
// something the person saved (a forward's target, komando's own connection),
// judged as GuardTarget judges it; the plain user name is a client's
// (GuardRoute). Only a holder of the session's login chooses: a page cannot.
const ForwardLogin = "+forward"

// needGuard is the guard version a tunnel through a session of v needs: a
// tailnet's session from a komando with no guard at all (version 0) connects
// from this computer, for any tunnel; a session of a kind with its own network
// from a komando that does not judge the far end (before version 2) cannot
// carry a client of a route's proxy (client). 0: any session will do.
func needGuard(v *store.Vpn, client bool) int {
	switch Kinds[v.Kind].Dials {
	case DialsTailnet:
		return 1
	case DialsFar:
		if client {
			return 2
		}
	}
	return 0
}

// SessionTooOld is VPN_RECONNECT_REQUIRED when the background session of v runs
// and lacks the guard a tunnel through it needs (client: a client of a route's
// proxy). It stops nothing: the session keeps running for every program that
// uses it, and a person reconnects the VPN when nothing needs it. A session
// whose process ended is no session: Open starts a new one, which has the guard.
func SessionTooOld(v *store.Vpn, client bool) error {
	need := needGuard(v, client)
	if need == 0 {
		return nil
	}
	st, err := store.Load()
	if err != nil {
		return err
	}
	if s := st.Sessions[v.Name]; s != nil && s.Guard < need && SessionAlive(s) {
		return ReconnectRequired(v)
	}
	return nil
}

// RouteTooOld is SessionTooOld for the route Open gave: closer is a session's
// when Open used one, and says which guard that session runs. A route without
// a session runs in this process, with this komando's guard.
func RouteTooOld(v *store.Vpn, closer io.Closer, client bool) error {
	if s, ok := closer.(interface{ SessionGuard() int }); ok && s.SessionGuard() < needGuard(v, client) {
		return ReconnectRequired(v)
	}
	return nil
}

// ReconnectRequired is VPN_RECONNECT_REQUIRED: v's session was started by an
// older komando and cannot carry the tunnel asked for. Its details name the VPN
// and say who signs in when it is started again (sign_in: "person" or "saved").
// No flag lifts it: a person reconnects the VPN when nothing needs it.
func ReconnectRequired(v *store.Vpn) error {
	signIn := "saved"
	if needsPerson(v) {
		signIn = "person"
	}
	e := out.Errf(out.ExitPolicy, "VPN_RECONNECT_REQUIRED",
		"reconnect the VPN to use it: `komando vpn "+v.Kind+" stop "+v.Name+"`, then `komando vpn "+v.Kind+" start "+v.Name+"`; this ends the connections that use it now, so a person chooses when",
		"VPN %s has a session that an older komando started, which cannot carry this tunnel safely; the session keeps running, and the tunnel was not started", v.Name)
	e.Details = map[string]string{"vpn": v.Name, "kind": v.Kind, "sign_in": signIn}
	return e.NoFlag()
}

// needsPerson: starting v needs a person: a one-time code, a push approval or
// a browser sign-in (MFA), or a password that is not saved. A server may still
// ask a person something new at any start.
func needsPerson(v *store.Vpn) bool {
	return v.MFA || v.KeyRef == "" && v.User != ""
}
