package openvpn

import (
	"context"
	"testing"
	"time"
)

// When a person may approve the login on a phone (PersonApproves), a server
// that holds the login's result is waited for up to PushWait, counted from
// the wait for the options, past the limit of the rest of the handshake;
// the login goes out once. A hold past PushWait ends the connection, still
// with one login. With nobody to approve, the handshake's limit holds.
func TestAHeldPushIsWaitedForAndTheLoginGoesOnce(t *testing.T) {
	savedHS, savedPush := handshakeLimit, PushWait
	t.Cleanup(func() { handshakeLimit, PushWait = savedHS, savedPush })
	handshakeLimit, PushWait = 2*time.Second, 6*time.Second
	p := newPKI(t)
	connect := func(hold time.Duration, approves bool) (int, error) {
		s := newFakeServer(t, p)
		s.holdPush = hold
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if approves {
			ctx = PersonApproves(ctx)
		}
		c, err := Connect(ctx, s.config(p), Login{User: "someone", Password: "123456"}, nil)
		if err == nil {
			if c.Pushed().Cipher == "" {
				t.Error("no options after the held push")
			}
			c.Close()
		}
		return len(s.logins), err
	}
	if logins, err := connect(3*time.Second, true); err != nil || logins != 1 { // past handshakeLimit, within PushWait
		t.Errorf("a person approves: %v, %d logins", err, logins)
	}
	if logins, err := connect(3*time.Second, false); err == nil || logins != 1 {
		t.Errorf("nobody approves: %v, %d logins", err, logins)
	}
	PushWait = time.Second
	if logins, err := connect(4*time.Second, true); err == nil || logins != 1 {
		t.Errorf("held past PushWait: %v, %d logins", err, logins)
	}
}
