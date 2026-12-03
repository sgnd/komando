package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/postquantum"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/transport"
	"github.com/sgnd/komando/internal/vault"
)

// Opening a conn.

// access is what every conn command needs: the parsed URL, the password and
// a dialer that goes through the --via host (nil Dial = connect directly).
type access struct {
	Target   driver.Target
	Password string
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	ssh      *sshx.Client
	vpn      io.Closer
}

func (a *access) Close() {
	if a.ssh != nil {
		a.ssh.Close()
	}
	if a.vpn != nil {
		a.vpn.Close()
	}
}

func openAccess(cl *call, ctx context.Context, st *store.State, c *store.Conn) (*access, error) {
	t, err := driver.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	if err := guardConnFile(cl, c); err != nil {
		return nil, err
	}
	password, err := resolvePassword(cl, st, c)
	if err != nil {
		return nil, err
	}
	a := &access{Target: t, Password: password}
	// ?resolve=IP: connections to the URL's address go to that IP, from the
	// end of the --via path set up below; under `komando test` each
	// connection also reports its TLS key exchange
	defer func() {
		a.Dial = sniffDial(ctx, pinDial(a.Dial, t.Address, t.Resolve), t, sshOpts(cl, st).ConnectTimeout)
	}()
	if c.Via == "" {
		a.Dial = gateDialFor(cl, sshOpts(cl, st).ConnectTimeout)
		return a, nil
	}
	h, vpn, err := resolveVia(st, c.Via)
	if err != nil {
		return nil, err
	}
	if vpn != nil {
		d, closer, err := netx.Open(ctx, vpn, sshOpts(cl, st).ConnectTimeout)
		if err != nil {
			return nil, err
		}
		a.Dial, a.vpn = d, closer
		return a, nil
	}
	cctx, cancel := context.WithTimeout(ctx, sshOpts(cl, st).ConnectTimeout)
	defer cancel()
	if a.ssh, err = sshx.Dial(cctx, st, h, sshOpts(cl, st)); err != nil {
		return nil, err
	}
	a.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := a.ssh.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return sshx.WithDeadlines(c), nil
	}
	return a, nil
}

// sniffDial is dial wrapped so each connection reports its TLS key
// exchange to the call's postquantum.Seen (`komando test`). A nil dial
// (this computer, the client library's own dialer) becomes a plain one,
// except when the company proxy would carry the connection: a client sends
// its requests through that proxy only with its own dialer, so the key
// exchange stays unknown there.
func sniffDial(ctx context.Context, dial netx.Dialer, t driver.Target, timeout time.Duration) netx.Dialer {
	if !postquantum.Collecting(ctx) {
		return dial
	}
	if dial == nil {
		if p, err := transport.Proxy()(&http.Request{URL: &url.URL{Scheme: "https", Host: t.Address}}); err != nil || p != nil {
			return nil
		}
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return postquantum.Sniff(ctx, dial)
}

// resolvePassword is c's password: from the vault, or typed by a person
// for this command (login ask).
func resolvePassword(cl *call, st *store.State, c *store.Conn) (string, error) {
	if c.AskLogin() {
		return connLoginPassword(cl, st, c)
	}
	p, err := vault.Resolve(c.PasswordRef)
	if err == nil {
		return p, nil
	}
	hint := netx.SecretHint(c.PasswordRef) + ", or point the conn elsewhere: `" + entryCmd(entryWords(c), "edit", c.Name) + " --credential NAME`"
	if errors.Is(err, vault.ErrNotFound) {
		return "", out.Errf(out.ExitNotFound, "SECRET_NOT_FOUND", hint, "password reference %s: %v", c.PasswordRef, err)
	}
	return "", out.Errf(out.ExitNotFound, "SECRET_UNRESOLVED", hint, "password reference %s: %v", c.PasswordRef, err)
}
