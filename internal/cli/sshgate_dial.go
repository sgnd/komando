package cli

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
)

func init() {
	// what "this computer" is is the gate's own check, for the proxy of a route too
	netx.HereIP = func(ip net.IP) bool { return gateLocalIP(ip) }
	netx.HereWritten = func(host string) bool { return gateLocalAsWritten(host) }
	netx.SystemLookup = func(ctx context.Context, host string) ([]net.IP, error) { return gateLookup(ctx, host) }
}

// gateDialFor is how a run for a gate key connects from this computer
// (sshx's first step, a conn without --via), or nil for anyone else's
// run, which dials as before.
func gateDialFor(cl *call, timeout time.Duration) netx.Dialer {
	if !cl.gated() {
		return nil
	}
	return gateDial((&net.Dialer{Timeout: timeout}).DialContext)
}

// gateDial resolves a name once, refuses the whole name when the lookup
// fails or any answer is this computer, and dials only the addresses it
// judged, in their order: DNS cannot answer the gate's check one address
// and the connection another. The judging is netx.NotHere, which the
// proxy of a route uses too.
func gateDial(dial netx.Dialer) netx.Dialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		addrs, err := gateDialAddrs(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return netx.DialShared(ctx, dial, network, addrs)
	}
}

// gateDialAddrs are the addresses gateDial may connect to for addr.
func gateDialAddrs(ctx context.Context, network, addr string) ([]string, error) {
	addrs, ref := netx.NotHere(ctx, network, addr, gateLookup)
	if ref == nil {
		return addrs, nil
	}
	switch ref.Why {
	case netx.WhySocket:
		return nil, gateDialErr("the gate connects a key only to a host and port, never to a socket on this computer")
	case netx.WhyZone:
		return nil, gateDialErr("%s names a network interface; the gate connects a key only to an address without a zone", ref.Host)
	case netx.WhyUnresolved:
		return nil, gateDialErr("the gate cannot resolve %s; a key connects only to an address it can tell is not this computer", ref.Host)
	}
	return nil, gateDialErr("%s is this computer; the gate connects a key to servers, not to this computer", ref.Host)
}

func gateDialErr(format string, a ...any) error {
	return out.Errf(out.ExitPolicy, "SSH_GATE_REFUSED", "a person runs it in a terminal on the komando computer itself", format, a...)
}

// gateDialThroughVPN guards a dial that goes through a VPN for a gate key. A
// name is resolved inside the VPN, where this computer's lookup means nothing,
// so only what can be judged as written is refused: an address or a name that
// is this computer, a zone, a socket. The rest goes to the VPN's dialer.
func gateDialThroughVPN(dial netx.Dialer) netx.Dialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		switch {
		case err != nil || !strings.HasPrefix(network, "tcp") && !strings.HasPrefix(network, "udp"):
			return nil, gateDialErr("the gate connects a key only to a host and port, never to a socket on this computer")
		case strings.Contains(host, "%"):
			return nil, gateDialErr("%s names a network interface; the gate connects a key only to an address without a zone", host)
		case gateLocalAsWritten(host):
			return nil, gateDialErr("%s is this computer; the gate connects a key to servers, not to this computer", host)
		}
		if ip := net.ParseIP(host); ip != nil && gateLocalIP(ip) {
			return nil, gateDialErr("%s is this computer; the gate connects a key to servers, not to this computer", host)
		}
		return dial(ctx, network, addr)
	}
}
