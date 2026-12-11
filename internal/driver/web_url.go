package driver

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/sgnd/komando/internal/out"
)

// A saved site is a conn of kind web: the address of a web page, reached
// through the route its conn names. Its URL holds a scheme, a host, a port
// and, if the person saved it, the page to start on (a path, a query). It
// holds no user name and no password: the login a site uses is a vault item
// the site names, never a part of the address.
//
// Origin is the one reduced form of a site's address (scheme, host, port)
// that the rest of komando compares and records. Every caller reads it
// from here; no other code parses a site's address.

const (
	webHTTPS = 443
	webHTTP  = 80
)

// webURLInvalid is the stop for an address a site cannot hold. The text
// never repeats the address: it may hold a typed password.
func webURLInvalid(why string) error {
	return out.Errf(out.ExitUsage, "SITE_URL_INVALID",
		"give the page's address as https://HOST[:PORT][/PATH], with no user name or password in it, for example `komando site web add NAME https://app.example.com/`",
		"%s", why)
}

// parseWeb reads the URL of a site into the target: the host and port as
// Address, and Secure for https. The path and query stay in the conn's URL.
func parseWeb(u *url.URL, t Target) (Target, error) {
	if u.User != nil {
		return Target{}, webURLInvalid("a site address holds no user name or password")
	}
	if u.Opaque != "" || u.Host == "" {
		return Target{}, webURLInvalid("a site address needs a host")
	}
	host, port, err := webHostPort(u)
	if err != nil {
		return Target{}, err
	}
	t.Secure = strings.EqualFold(u.Scheme, "https")
	t.Address = joinWebHostPort(host, port)
	return t, nil
}

// webHostPort is the host of u in its one spelling and its port (the
// scheme's own when the address names none).
func webHostPort(u *url.URL) (host string, port int, err error) {
	port = webHTTP
	if strings.EqualFold(u.Scheme, "https") {
		port = webHTTPS
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", 0, webURLInvalid("a site address has a port that is not a number from 1 to 65535")
		}
	}
	if host, err = webHost(u.Hostname()); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// webHost is a host name in the one spelling two equal hosts share: lower
// case, IDNA (A-label) form, no trailing dot; an IP literal in its canonical
// form, the way a browser reads 127.1 or 0x7f.0.0.1. A host that cannot be
// read one way is refused, never guessed.
func webHost(h string) (string, error) {
	if h == "" || strings.ContainsAny(h, "%/\\@ \t") {
		return "", webURLInvalid("a site address has a host with a character komando cannot read")
	}
	if strings.Contains(h, ":") { // IPv6; url.Hostname took off the brackets
		a, err := netip.ParseAddr(h)
		if err != nil || a.Zone() != "" {
			return "", webURLInvalid("a site address has a host that is not a valid IPv6 address")
		}
		return a.String(), nil
	}
	// the name is mapped first, so that a full-width digit or dot reads as the
	// character a browser reads it as; then the numbers and the dots are judged
	// on what the mapping gave
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(h))
	if err != nil {
		return "", webURLInvalid("a site address has a host that is not a valid name")
	}
	ascii = strings.TrimSuffix(ascii, ".") // the root dot: the same host
	if ascii == "" || strings.HasPrefix(ascii, ".") || strings.HasSuffix(ascii, ".") || strings.Contains(ascii, "..") {
		return "", webURLInvalid("a site address has a host that is not a valid name")
	}
	if a, numeric, ok := webIPv4(ascii); numeric {
		if !ok {
			return "", webURLInvalid("a site address has a host that is not a valid IPv4 address")
		}
		return a, nil
	}
	return ascii, nil
}

// webIPv4 reads h as the WHATWG URL standard does: when its last label is a
// number (decimal, 0x hex or 0 octal) the whole host is an IPv4 address of one
// to four numbers, and numeric says so. ok is false when numeric text does not
// make an address (a fifth number, a part over 255): a name that ends in a
// number is no name, so the caller refuses it.
func webIPv4(h string) (addr string, numeric, ok bool) {
	labels := strings.Split(h, ".")
	if _, isNum := webNumber(labels[len(labels)-1]); !isNum {
		return "", false, false
	}
	if len(labels) > 4 {
		return "", true, false
	}
	var nums []uint64
	for _, l := range labels {
		n, isNum := webNumber(l)
		if !isNum {
			return "", true, false
		}
		nums = append(nums, n)
	}
	var v uint64
	for i, n := range nums[:len(nums)-1] {
		if n > 255 {
			return "", true, false
		}
		v += n << (8 * (3 - uint(i)))
	}
	rest := nums[len(nums)-1]
	if rest >= 1<<(8*uint(5-len(nums))) {
		return "", true, false
	}
	v += rest
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), true, true
}

// webNumber reads one label of an IPv4 host: 0x1F, 017 or 25.
func webNumber(l string) (uint64, bool) {
	if l == "" {
		return 0, false
	}
	base, digits := 10, l
	switch {
	case len(l) > 1 && (strings.HasPrefix(l, "0x") || strings.HasPrefix(l, "0X")):
		base, digits = 16, l[2:]
		if digits == "" {
			return 0, true // "0x" is zero in the standard
		}
	case len(l) > 1 && l[0] == '0':
		base, digits = 8, l[1:]
	}
	n, err := strconv.ParseUint(digits, base, 32)
	return n, err == nil
}

func joinWebHostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// Origin is a site's address reduced to scheme, host and port: the port is
// left out when it is the scheme's own, the host is in its one spelling, and
// nothing else (no path, no query, no user) is kept. It is empty for a target
// that is not a site.
func (t Target) Origin() string {
	if t.Kind.Name != "web" {
		return ""
	}
	scheme, port := "http", webHTTP
	if t.Secure {
		scheme, port = "https", webHTTPS
	}
	host, p, ok := splitWebAddress(t.Address)
	if !ok {
		return ""
	}
	if p == port {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + strconv.Itoa(p)
}

// splitWebAddress is joinWebHostPort the other way, host with its brackets.
func splitWebAddress(addr string) (host string, port int, ok bool) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, false
	}
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil {
		return "", 0, false
	}
	return addr[:i], p, true
}

// OriginOf is the origin of a site's address as typed or stored: the one
// function a site's add, edit, show and fill read. An address that is not a
// site's, or that cannot be read, is an error and never an empty origin.
func OriginOf(raw string) (string, error) {
	t, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if o := t.Origin(); o != "" {
		return o, nil
	}
	return "", webURLInvalid("a site address starts with https:// or http://")
}

// PublicName says whether host is a public DNS name: not an IP literal, not
// a loopback or link-local name, not a name with one label and not under a
// suffix that is for a private network (.lan, .local, .internal,
// .home.arpa). Such a host is reached only through a route: a site with
// none has no way to reach a host that means another thing in every office.
// A public name that resolves to a private address is not caught here (the
// host is not judged by what it resolves to).
func PublicName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "" || strings.Contains(h, ":") {
		return false
	}
	if _, numeric, _ := webIPv4(h); numeric {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if !strings.Contains(h, ".") {
		return false
	}
	for _, s := range []string{".localhost", ".lan", ".local", ".internal", ".home.arpa", ".localdomain"} {
		if strings.HasSuffix(h, s) {
			return false
		}
	}
	return true
}
