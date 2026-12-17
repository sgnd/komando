package sslvpn

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/sgnd/komando/internal/loginq"
)

// NeedsPersonError is ErrNeedsPerson with the kind of question nobody could
// answer: the caller's stop says it, in its own words.
type NeedsPersonError struct{ Kind loginq.Kind }

func (e *NeedsPersonError) Error() string        { return ErrNeedsPerson.Error() }
func (e *NeedsPersonError) Is(target error) bool { return target == ErrNeedsPerson }

// ask puts q to the person, naming the host that asks (the portal, or the
// gateway that asks now). With nobody to ask it is ErrNeedsPerson. The
// request that carries the answer may be held (heldAnswer).
func (o Options) ask(q loginq.Question) (string, error) {
	if o.Ask == nil {
		return "", &NeedsPersonError{Kind: q.Kind}
	}
	q.Server = o.askingHost()
	v, err := o.Ask(q)
	if err == nil {
		o.held.answered()
	}
	return v, err
}

// askingHost is the host that asks: a gateway's while it logs in, else the
// portal's.
func (o Options) askingHost() string {
	if o.asker != "" {
		return o.asker
	}
	return PortalHost(o.Portal)
}

// PortalHost is the host of a portal given as host, host:port or an https URL.
func PortalHost(portal string) string {
	if strings.Contains(portal, "://") {
		if u, err := url.Parse(portal); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(portal); err == nil {
		return h
	}
	return portal
}

// hostNameOK: h is an IP address, or a host name of at most 253 characters
// whose labels are 1 to 63 letters, digits, hyphens and underscores, a
// hyphen at neither end. A server names a gateway this way; the name is
// shown whole as the host an answer goes to.
func hostNameOK(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// reachRT marks reached when anything of a login reached the host: a
// request's body began to go out, or an answer came back (a redirect, a
// challenge, a refusal). A login that failed before either (a name that
// did not resolve, a dial or a TLS handshake that failed or never ended, a
// proxy that refused) sent the host nothing.
type reachRT struct {
	rt      http.RoundTripper
	reached *atomic.Bool
}

func (t *reachRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Body != http.NoBody {
		r := *req // a RoundTripper does not change the caller's request
		r.Body = &readMark{ReadCloser: req.Body, reached: t.reached}
		req = &r
	}
	resp, err := t.rt.RoundTrip(req)
	if resp != nil {
		t.reached.Store(true)
	}
	return resp, err
}

// Unwrap is the transport underneath (transport.HTTPTransport reads it).
func (t *reachRT) Unwrap() http.RoundTripper { return t.rt }

// CloseIdleConnections closes the idle connections of the transport
// underneath, as http.Client.CloseIdleConnections expects of a transport.
func (t *reachRT) CloseIdleConnections() {
	if c, ok := t.rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// readMark marks reached at the first read of a request's body: the
// transport reads it only on a connection that is made.
type readMark struct {
	io.ReadCloser
	reached *atomic.Bool
}

func (b *readMark) Read(p []byte) (int, error) {
	b.reached.Store(true)
	return b.ReadCloser.Read(p)
}

// SameUser: the user a sign-in names is the VPN's saved user, ignoring
// case. When the saved user holds an @ or a \ the whole names are
// compared; otherwise the signed-in name is cut to its bare name (after
// the last \, before the first @), so CORP\ana, ana@corp.example and ana
// are all ana. A sign-in that names no user is not the saved one.
func SameUser(saved, signed string) bool {
	saved, signed = strings.ToLower(saved), strings.ToLower(signed)
	if signed == "" {
		return false
	}
	if strings.ContainsAny(saved, "@\\") {
		return saved == signed
	}
	if i := strings.LastIndex(signed, "\\"); i >= 0 {
		signed = signed[i+1:]
	}
	if i := strings.Index(signed, "@"); i >= 0 {
		signed = signed[:i]
	}
	return saved == signed
}
