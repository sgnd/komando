package netx

import (
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/sgnd/komando/internal/out"
)

// The far end of a route is where its connections leave from: the SSH server
// of a tunnel, the network of a VPN that runs its own stack. Its loopback, its
// own link and its cloud's metadata service hold what that computer keeps to
// itself (an admin page on localhost, the machine's credentials). A client of
// the route's proxy (a page in a browser tab) must not reach them, also not by
// a name that the far end resolves there. The person reaches such a service by
// a forward they save (`tunnel start -L`), which is not judged here.

// SelfIP says whether ip is, on any computer, that computer itself or its own
// link: loopback, unspecified, this network (0.0.0.0/8), multicast and
// broadcast, link-local, a cloud's metadata service, an IPv6 address that
// carries such an IPv4 address, or one whose IPv4 address cannot be read.
// HereIP is this set plus this computer's interface addresses.
func SelfIP(ip net.IP) bool {
	if v4 := CarriedIPv4(ip); v4 != nil && SelfIP(v4) {
		return true
	}
	return ip.IsLoopback() || ip.IsUnspecified() || nearIP(ip) || groupIP(ip) || opaqueIP(ip)
}

// CarriedIPv4 is the IPv4 address a translator connects to for ip: NAT64's
// well-known prefix (64:ff9b::/96) or SIIT (::ffff:0:0/96); nil for any other
// address. An IPv4-mapped address (::ffff:a.b.c.d) is read as IPv4 by net.IP.
func CarriedIPv4(ip net.IP) net.IP {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil
	}
	if p := [12]byte(ip16[:12]); p == [12]byte{0, 0x64, 0xff, 0x9b} || p == [12]byte{8: 0xff, 9: 0xff} {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	}
	return nil
}

// opaqueIP: ip leads to an IPv4 address that cannot be read from it: 6to4
// (2002::/16) and Teredo (2001::/32) go through a relay, and local NAT64
// (64:ff9b:1::/48) puts it where only its network's prefix length says.
func opaqueIP(ip net.IP) bool {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return false
	}
	return [2]byte(ip16[:2]) == [2]byte{0x20, 0x02} || [4]byte(ip16[:4]) == [4]byte{0x20, 0x01} ||
		[6]byte(ip16[:6]) == [6]byte{0, 0x64, 0xff, 0x9b, 0, 1}
}

// nearIP: ip answers only on the computer's own link (169.254.0.0/16,
// fe80::/10), or is a cloud's metadata service, which hands out that
// machine's own credentials.
func nearIP(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || awsNet.Contains(ip) || slices.ContainsFunc(metadataIPs, ip.Equal)
}

// awsNet is AWS's own IPv6 services on the instance (metadata at ::254, the
// EKS Pod Identity agent at ::23, "Set up the Amazon EKS Pod Identity Agent",
// and the rest of the range).
var awsNet = &net.IPNet{IP: net.ParseIP("fd00:ec2::"), Mask: net.CIDRMask(32, 128)}

// metadataIPs are the other cloud metadata services outside 169.254.0.0/16:
// Google over IPv6, Oracle over IPv6 (its own pages name only
// 169.254.169.254: refused as a precaution), Alibaba, Azure's wire server,
// Oracle's older one.
var metadataIPs = []net.IP{
	net.ParseIP("fd20:ce::254"), net.ParseIP("fd00:c1::a9fe:a9fe"),
	net.ParseIP("100.100.100.200"), net.ParseIP("168.63.129.16"), net.ParseIP("192.0.0.192"),
}

// groupIP: ip is no one server's: multicast and broadcast reach the computer
// too, 0.0.0.0/8 is this network, and an IPv4-compatible address
// (::127.0.0.1) is read as its IPv4 address by some systems.
func groupIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 0 || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast)
	}
	return ip.IsMulticast() || len(ip) == net.IPv6len && [12]byte(ip[:12]) == [12]byte{}
}

// WrittenSelf says whether a host as it is written is the far end itself, with
// no lookup: localhost and its subdomains, an address SelfIP judges, or a name
// that ends in a number (a number in another form, 127.1 or 0x7f000001).
func WrittenSelf(host string) bool { return writtenAs(host, SelfIP) }

// ErrNoFarLookup is what a far end's lookup says when that far end has no way
// to resolve a name for the proxy (an SSH server without getent): the name is
// refused, never dialled as it is.
var ErrNoFarLookup = errors.New("the far end has no way to resolve a name for the proxy")

// FarOwnAddressDenied is the code of the refusal (the error catalog is made
// from the literals at the Errf calls in farDenied).
const FarOwnAddressDenied = "FAR_OWN_ADDRESS_DENIED"

// farDenied is the error for a destination that is the far end's own. A page
// chose the destination, so the words do not repeat it.
func farDenied(r *Refusal) error {
	if r.Why == WhyUnresolved && !errors.Is(r.Err, ErrNoFarLookup) {
		// a name that is not there, or a far end that did not answer, is
		// not a refusal; nothing was dialled either way
		return fmt.Errorf("cannot resolve the name at the far end: %w", r.Err)
	}
	// exit 5: _DENIED, as OWN_ADDRESS_DENIED; no yes clears it
	const hint = "the far end's own services are reached through a forward you save: `komando host ssh tunnel start TARGET -L PORT:127.0.0.1:PORT`"
	switch r.Why {
	case WhyHere, WhyZone:
		return out.Errf(out.ExitRemote, "FAR_OWN_ADDRESS_DENIED", hint,
			"the proxy does not connect a client to the far end's own addresses (loopback, its own link, unspecified)")
	case WhySocket:
		return out.Errf(out.ExitRemote, "FAR_OWN_ADDRESS_DENIED", hint,
			"the proxy connects a client only to a host and a port")
	}
	return out.Errf(out.ExitRemote, "FAR_OWN_ADDRESS_DENIED", "give the proxy an address instead of a name, or install getent on the server (it comes with the C library's tools)",
		"the far end has no way to resolve a name for the proxy, so the proxy connects a client only to an address")
}
