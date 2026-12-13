package sslvpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sgnd/komando/internal/loginq"
)

// A server may hold the request that carries a person's answer until the
// person approves the login on a phone (a push). That request gets its own
// limit, HeldAnswerLimit, and is never sent again: not after its limit, not
// after a broken connection, as a second send is a second push on the
// person's phone. When the server has not replied loginq.WaitAfter after
// the answer went out, Options.Waiting is told once.

// HeldAnswerLimit is how long the server may hold the request that carries
// a person's answer (a variable for the tests).
var HeldAnswerLimit = 120 * time.Second

// requestLimit is how long every other request of a login may take, its
// body included (a variable for the tests).
var requestLimit = 60 * time.Second

// ErrAnswerHeld: the server held the request that carried a person's answer
// past HeldAnswerLimit, and it was not sent again.
var ErrAnswerHeld = errors.New("the VPN's server did not reply to the answer in time (an approval on the phone that was not given?), and the answer was not sent again")

// heldAnswer is one login's state of the answer that goes out next: whether
// the next request (or Pulse's next read) carries a person's answer.
type heldAnswer struct {
	mu      sync.Mutex
	pending bool
	waiting func() // Options.Waiting; nil: nobody to tell
}

// withHeld is o with the state of its held answers: one per login, shared
// by every request and question of it.
func (o Options) withHeld() Options {
	if o.held == nil {
		o.held = &heldAnswer{waiting: o.Waiting}
	}
	return o
}

// answered: the next request carries an answer.
func (h *heldAnswer) answered() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.pending = true
	h.mu.Unlock()
}

// take reports whether the request that starts now carries an answer, and
// then starts the wait that tells the person after loginq.WaitAfter. stop
// ends that wait when the server replied.
func (h *heldAnswer) take() (held bool, stop func()) {
	if h == nil {
		return false, func() {}
	}
	h.mu.Lock()
	held, h.pending = h.pending, false
	h.mu.Unlock()
	if !held || h.waiting == nil {
		return held, func() {}
	}
	t := time.AfterFunc(loginq.WaitAfter, h.waiting)
	return true, func() { t.Stop() }
}

// limitRT gives each request of a login its limit: requestLimit, or
// HeldAnswerLimit for the one that carries an answer. The limit holds until
// the body is closed, as http.Client's Timeout does.
type limitRT struct {
	rt   http.RoundTripper
	held *heldAnswer
}

func (t *limitRT) RoundTrip(req *http.Request) (*http.Response, error) {
	held, stop := t.held.take()
	limit := requestLimit
	if held {
		limit = HeldAnswerLimit
	}
	ctx, cancel := context.WithTimeout(req.Context(), limit)
	resp, err := t.rt.RoundTrip(req.WithContext(ctx))
	stop()
	if err != nil {
		timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) && req.Context().Err() == nil
		cancel()
		if held && timedOut {
			return nil, ErrAnswerHeld
		}
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// Unwrap is the transport underneath (transport.HTTPTransport reads it).
func (t *limitRT) Unwrap() http.RoundTripper { return t.rt }

// CloseIdleConnections closes the idle connections of the transport
// underneath, as http.Client.CloseIdleConnections expects of a transport.
func (t *limitRT) CloseIdleConnections() {
	if c, ok := t.rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// cancelOnClose ends a request's limit when its body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// readHeld reads the server's next login message. When the last message
// carried a person's answer the server may hold it (heldAnswer): the read
// then waits up to HeldAnswerLimit, and nothing is sent again.
func (s *pulseSession) readHeld() (iftMsg, error) {
	held, stop := s.o.held.take()
	if held {
		_ = s.f.c.SetReadDeadline(time.Now().Add(HeldAnswerLimit))
	}
	m, err := s.f.read()
	stop()
	if held {
		_ = s.f.c.SetReadDeadline(time.Time{})
	}
	if err != nil {
		if held && errors.Is(err, os.ErrDeadlineExceeded) {
			return iftMsg{}, ErrAnswerHeld
		}
		return iftMsg{}, fmt.Errorf("connection to the VPN lost: %w", err)
	}
	return m, nil
}
