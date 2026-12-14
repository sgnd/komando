package openvpn

import (
	"context"
	"crypto/tls"
	"time"
)

// PushWait is how long the first connection waits for the server's options
// after the login went out, when a person may approve the login on a phone
// (PersonApproves): a server holds them, and the login's result, until the
// person does. The server's own hand-window (60 seconds by default) may end
// it sooner. The login is not sent again while it waits: only PUSH_REQUEST,
// which asks for the options, is repeated. Without a person the wait stays
// within the handshake's limit. A variable for the tests.
var PushWait = 120 * time.Second

// handshakeLimit is how long the first connection may take up to the wait
// for the server's options (a variable for the tests).
var handshakeLimit = 60 * time.Second

// pullKey holds, in the first handshake's context, the context of Connect;
// approveKey marks a Connect where a person may approve a push.
type (
	pullKey    struct{}
	approveKey struct{}
)

// PersonApproves is ctx for a Connect whose login a person may approve on a
// phone: its wait for the options gets PushWait.
func PersonApproves(ctx context.Context) context.Context {
	return context.WithValue(ctx, approveKey{}, true)
}

// handshakeCtx is the first handshake's context: limited to handshakeLimit,
// and carrying ctx, on which the wait for the options counts (pullFirst).
func handshakeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	hctx, cancel := context.WithTimeout(ctx, handshakeLimit)
	return context.WithValue(hctx, pullKey{}, ctx), cancel
}

// pullFirst waits for the first options. When a person may approve a push
// it waits up to PushWait from now, on Connect's own context, not on the
// handshake's, which a held push would outlast; otherwise within the
// handshake's limit.
func (c *Client) pullFirst(hctx context.Context, conn *tls.Conn) error {
	outer, ok := hctx.Value(pullKey{}).(context.Context)
	if approves, _ := hctx.Value(approveKey{}).(bool); !ok || !approves {
		return c.pull(hctx, conn)
	}
	ctx, cancel := context.WithTimeout(outer, PushWait)
	defer cancel()
	return c.pull(ctx, conn)
}
