package openvpn

import (
	"context"
	"testing"
	"time"
)

// A server that holds the login's result (a push approval on the person's
// phone) is waited for up to PushWait, counted from the wait for the
// options, past the limit of the rest of the handshake; the login goes out
// once. A hold past PushWait ends the connection, still with one login.
func TestAHeldPushIsWaitedForAndTheLoginGoesOnce(t *testing.T) {
	savedHS, savedPush := handshakeLimit, PushWait
	t.Cleanup(func() { handshakeLimit, PushWait = savedHS, savedPush })
	handshakeLimit, PushWait = 2*time.Second, 6*time.Second

	p := newPKI(t)
	s := newFakeServer(t, p)
	s.holdPush = 3 * time.Second // past handshakeLimit, within PushWait
	c := s.connect(t, s.config(p), Login{User: "someone", Password: "123456"})
	if c.Pushed().Cipher == "" {
		t.Fatal("no options after the held push")
	}
	if n := len(s.logins); n != 1 {
		t.Errorf("%d logins sent, want 1", n)
	}

	PushWait = time.Second
	s2 := newFakeServer(t, p)
	s2.holdPush = 4 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if c2, err := Connect(ctx, s2.config(p), Login{User: "someone", Password: "123456"}, nil); err == nil {
		c2.Close()
		t.Fatal("a push held past PushWait connected")
	}
	if n := len(s2.logins); n != 1 {
		t.Errorf("%d logins sent past the wait, want 1", n)
	}
}
