// Package sslvpn holds komando's own clients for corporate SSL VPNs:
// Cisco AnyConnect / ocserv, Fortinet, Palo Alto GlobalProtect, F5 BIG-IP
// and Pulse/Ivanti. Each logs in over HTTPS (Pulse: EAP inside IF-T/TLS),
// then carries IP packets over a TLS connection (AnyConnect also over
// DTLS); komando feeds them to a userspace network stack, so the
// computer's network is not changed and no openconnect is needed.
//
// The clients are written from the vendors' public behaviour and protocol
// write-ups; no code from openconnect (LGPL) or openfortivpn (GPL) is
// used. MFA and browser (SAML) logins stay with a person: a GlobalProtect
// browser sign-in is shown through Options.Browser.
package sslvpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/transport"
)

// Tunnel is a connected VPN: IP packets in and out.
type Tunnel interface {
	WritePacket([]byte) error
	Packets() <-chan []byte
	Done() <-chan struct{}
	Err() error
	Close() error
	Addresses() []netip.Addr
	DNS() []netip.Addr
	MTU() int
}

// Options are what a client needs to log in.
type Options struct {
	Portal   string // host, host:port or https URL
	User     string
	Password string
	// Ask asks a person for another answer (a one-time code, a realm, a
	// notice to accept); nil means nobody is there, so such a login fails
	// with ErrNeedsPerson.
	Ask loginq.Ask
	// Group is the group to sign in to when the server offers more than
	// one (AnyConnect's group list); "" asks a person.
	Group string
	// Browser shows a sign-in page to a person and returns the address the
	// sign-in ends on (GlobalProtect: globalprotectcallback:...); nil means
	// nobody is there, so a browser login fails.
	Browser func(ctx context.Context, p BrowserPage) (string, error)
	// Notice tells the person what the login is doing (nil: nobody to tell).
	Notice func(string)
	// Waiting tells the person the server holds the request that carries
	// their answer (an approval on their phone, for instance); nil: nobody
	// to tell. See HeldAnswerLimit.
	Waiting func()
	// Dial reaches the portal (nil: directly).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Insecure skips certificate checks only when the profile asked for it.
	CA []byte

	held  *heldAnswer // the login's answer that goes out next (withHeld)
	asker string      // the host that asks now, when not the portal (a gateway)
}

// BrowserPage is where a browser sign-in starts: an address to open, or a
// page (a form that posts itself to the sign-in service) to show. Server
// is the VPN's host the sign-in is for (the portal's, or a gateway's).
type BrowserPage struct{ URL, HTML, Server string }

// LoginError is a login the server refused or that needs a person.
// Expired: the server says the password has expired and asks for a new
// one, which komando does not answer.
type LoginError struct {
	Msg     string
	Expired bool
}

func (e *LoginError) Error() string { return e.Msg }

// ErrNeedsPerson: the login asks for something only a person can give.
var ErrNeedsPerson = errors.New("the VPN login needs a person (a one-time code or browser sign-in); run `komando vpn KIND start NAME`")

func portalURL(p string) (*url.URL, error) {
	if !strings.Contains(p, "://") {
		p = "https://" + p
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("the portal %q is not a URL with a host", p)
	}
	if u.Scheme != "https" {
		return nil, errors.New("the portal address starts with https://")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func tlsConfig(o Options, host string) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if len(o.CA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(o.CA) {
			return nil, errors.New("the CA file holds no certificate")
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

func httpClient(o Options, host string) (*http.Client, error) {
	tc, err := tlsConfig(o, host)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: tc, TLSHandshakeTimeout: 20 * time.Second, ForceAttemptHTTP2: false}
	if o.Dial != nil {
		tr.DialContext = o.Dial // the --via path is the way out
	} else {
		tr.Proxy = transport.Proxy() // a company proxy: HTTPS_PROXY and NO_PROXY
	}
	jar, _ := cookiejar.New(nil)
	// each request has its limit (limitRT): the one that carries a
	// person's answer may be held for a push approval
	c := transport.Client(&limitRT{rt: tr, held: o.held}, 0)
	c.Jar = jar
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 10 { // a portal's login may take ten redirects
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("the VPN's server redirects to plain http")
		}
		// a 307 or 308 sends the body again: a login form, a password or an
		// answer goes only to the host it was meant for
		if r := req.Response; r != nil && (r.StatusCode == http.StatusTemporaryRedirect || r.StatusCode == http.StatusPermanentRedirect) &&
			req.GetBody != nil && !strings.EqualFold(req.URL.Host, via[len(via)-1].URL.Host) {
			return fmt.Errorf("the VPN's server redirects the login to another server (%s), which does not get it", req.URL.Hostname())
		}
		return transport.KeepScheme(req, via)
	}
	return c, nil
}

// dialTLS opens the TLS connection that carries the tunnel.
func dialTLS(ctx context.Context, o Options, u *url.URL) (*tls.Conn, error) {
	return dialTLSWith(ctx, o, u, nil)
}

// dialTLSWith is dialTLS that also keeps, in keys, what an RFC 5705
// exporter needs for TLS 1.2 (see tlskeys.go).
func dialTLSWith(ctx context.Context, o Options, u *url.URL, keys *tlsKeys) (*tls.Conn, error) {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	tc, err := tlsConfig(o, host)
	if err != nil {
		return nil, err
	}
	dial, pick := o.Dial, transport.Func(nil)
	if dial == nil {
		dial, pick = (&net.Dialer{Timeout: 20 * time.Second}).DialContext, transport.Proxy()
	}
	raw, err := transport.Dial(ctx, pick, dial, u, net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if keys != nil {
		tc.KeyLogWriter = keys
		raw = &helloSniffer{Conn: raw, keys: keys}
	}
	c := tls.Client(raw, tc)
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// base holds what every tunnel shares.
type base struct {
	packets chan []byte
	done    chan struct{}
	addrs   []netip.Addr
	dns     []netip.Addr
	mtu     int
	closeFn func()

	// end can race: the read or keepalive goroutine and Close may end
	// the tunnel at the same moment
	once sync.Once
	mu   sync.Mutex
	err  error
}

// seconds reads a count of seconds a server sent, kept to 1..most: a
// huge number must not overflow a Duration and panic a ticker or make it
// spin.
func seconds(v string, most int) (time.Duration, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0, false
	}
	return time.Duration(min(n, most)) * time.Second, true
}

func newBase() base {
	return base{packets: make(chan []byte, 256), done: make(chan struct{}), mtu: 1400}
}

func (b *base) Packets() <-chan []byte { return b.packets }
func (b *base) Done() <-chan struct{}  { return b.done }
func (b *base) Err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}
func (b *base) Addresses() []netip.Addr { return b.addrs }
func (b *base) DNS() []netip.Addr       { return b.dns }
func (b *base) MTU() int                { return b.mtu }

func (b *base) end(err error) {
	b.once.Do(func() {
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
		close(b.done)
		if b.closeFn != nil {
			b.closeFn()
		}
	})
}

func (b *base) deliver(p []byte) {
	select {
	case b.packets <- p:
	default:
	}
}
