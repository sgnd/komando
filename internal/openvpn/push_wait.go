package openvpn

import (
	"context"
	"crypto/tls"
	"time"
)

// PushWait is how long the first connection waits for the server's options
// after the login went out: a server holds them, and the login's result,
// while the person approves the login on a phone (a push). The server's own
// hand-window (60 seconds by default) may end it sooner. The login is not
// sent again while it waits: only PUSH_REQUEST, which asks for the options,
// is repeated. A variable for the tests.
var PushWait = 120 * time.Second

// handshakeLimit is how long the first connection may take up to the wait
// for the server's options (a variable for the tests).
var handshakeLimit = 60 * time.Second

// pullKey holds, in the first handshake's context, the context of Connect.
type pullKey struct{}

// handshakeCtx is the first handshake's context: limited to handshakeLimit,
// and carrying ctx, on which the wait for the options counts (pullFirst).
func handshakeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	hctx, cancel := context.WithTimeout(ctx, handshakeLimit)
	return context.WithValue(hctx, pullKey{}, ctx), cancel
}

// pullFirst waits for the first options: up to PushWait from now, on
// Connect's own context, not on the handshake's, which a held push would
// outlast.
func (c *Client) pullFirst(hctx context.Context, conn *tls.Conn) error {
	outer, ok := hctx.Value(pullKey{}).(context.Context)
	if !ok {
		outer = hctx
	}
	ctx, cancel := context.WithTimeout(outer, PushWait)
	defer cancel()
	return c.pull(ctx, conn)
}
