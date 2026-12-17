package sslvpn

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
)

// shortHeldLimits makes the limits of a held answer short for one test.
func shortHeldLimits(t *testing.T, request, held, wait time.Duration) {
	t.Helper()
	r, h, w := requestLimit, HeldAnswerLimit, loginq.WaitAfter
	t.Cleanup(func() { requestLimit, HeldAnswerLimit, loginq.WaitAfter = r, h, w })
	requestLimit, HeldAnswerLimit, loginq.WaitAfter = request, held, wait
}

// holding wraps a stand-in server: a request whose body holds answer is
// counted and given to hold, which may delay it, never answer it, or break
// its connection; hold returns false when it answered the request itself.
func holding(inner http.Handler, answer string, sent *atomic.Int32, hold func(w http.ResponseWriter, r *http.Request) bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		if strings.Contains(string(b), answer) {
			sent.Add(1)
			if !hold(w, r) {
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
	return mux
}

// The request that carries a person's answer may be held for a push
// approval: past the limit of every other request, up to HeldAnswerLimit,
// with one "waiting" for the person after loginq.WaitAfter. It is sent
// once: also when the server never answers (the login ends with
// ErrAnswerHeld) and when the connection breaks. For each SSL kind whose
// stand-in asks two questions in a row.
func TestAHeldAnswerIsWaitedForAndNeverSentAgain(t *testing.T) {
	codes := []string{"111111", "222222"}
	for _, k := range multiSteps() {
		run := func(t *testing.T, hold func(w http.ResponseWriter, r *http.Request) bool) (int32, int32, error) {
			var posts int
			var sent, waited atomic.Int32
			o, _ := fakeGateway(t, holding(k.mux(codes, &posts), codes[0], &sent, hold), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
			o.User, o.Password = "e2e", "s3cret"
			n := 0
			o.Ask = func(loginq.Question) (string, error) { n++; return codes[min(n, 2)-1], nil }
			o.Waiting = func() { waited.Add(1) }
			_, err := k.login(context.Background(), o)
			time.Sleep(300 * time.Millisecond) // a resend would show by now
			return sent.Load(), waited.Load(), err
		}
		t.Run(k.name+"/held past the limit of a request", func(t *testing.T) {
			shortHeldLimits(t, 300*time.Millisecond, 5*time.Second, 100*time.Millisecond)
			sent, waited, err := run(t, func(http.ResponseWriter, *http.Request) bool { time.Sleep(time.Second); return true })
			if err != nil || sent != 1 || waited != 1 {
				t.Errorf("login %v, the answer sent %d times, waiting told %d times", err, sent, waited)
			}
		})
		t.Run(k.name+"/never answered", func(t *testing.T) {
			shortHeldLimits(t, 5*time.Second, 400*time.Millisecond, 100*time.Millisecond)
			sent, waited, err := run(t, func(_ http.ResponseWriter, r *http.Request) bool { <-r.Context().Done(); return false })
			if !errors.Is(err, ErrAnswerHeld) || sent != 1 || waited != 1 {
				t.Errorf("login %v, the answer sent %d times, waiting told %d times", err, sent, waited)
			}
		})
		t.Run(k.name+"/a broken connection", func(t *testing.T) {
			shortHeldLimits(t, 5*time.Second, 5*time.Second, time.Second)
			sent, _, err := run(t, func(w http.ResponseWriter, _ *http.Request) bool {
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					c.Close()
				}
				return false
			})
			if err == nil || sent != 1 {
				t.Errorf("login %v, the answer sent %d times", err, sent)
			}
		})
	}
}

// A request that carries no answer keeps its own limit: it is not held.
func TestARequestWithoutAnAnswerKeepsItsLimit(t *testing.T) {
	shortHeldLimits(t, 200*time.Millisecond, 5*time.Second, time.Second)
	codes := []string{"111111", "222222"}
	k := multiSteps()[0]
	var posts int
	var sent atomic.Int32
	slow := http.NewServeMux()
	inner := k.mux(codes, &posts)
	slow.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second); inner.ServeHTTP(w, r) })
	o, _ := fakeGateway(t, holding(slow, codes[0], &sent, func(http.ResponseWriter, *http.Request) bool { return true }), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
	o.User, o.Password = "e2e", "s3cret"
	o.Ask = func(loginq.Question) (string, error) { return codes[0], nil }
	_, err := k.login(context.Background(), o)
	if err == nil || errors.Is(err, ErrAnswerHeld) || sent.Load() != 0 {
		t.Errorf("a slow first request: %v, answers sent %d", err, sent.Load())
	}
}

// Pulse's answer goes on its own connection: the read after it waits up to
// HeldAnswerLimit, tells the person once after loginq.WaitAfter, and ends
// with ErrAnswerHeld when nothing comes; a read without an answer before
// it has no limit of its own.
func TestPulseReadAfterAnAnswerIsHeld(t *testing.T) {
	shortHeldLimits(t, time.Second, 400*time.Millisecond, 100*time.Millisecond)
	var mu sync.Mutex
	waited := 0
	o := Options{Waiting: func() { mu.Lock(); waited++; mu.Unlock() }}.withHeld()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	s := &pulseSession{f: &iftConn{c: client, br: bufio.NewReader(client)}, o: o}
	o.held.answered()
	if _, err := s.readHeld(); !errors.Is(err, ErrAnswerHeld) {
		t.Fatalf("nothing after an answer: %v", err)
	}
	mu.Lock()
	if waited != 1 {
		t.Errorf("waiting told %d times", waited)
	}
	mu.Unlock()
	// a read with no answer before it waits as long as it takes
	go func() {
		time.Sleep(600 * time.Millisecond)
		msg := make([]byte, 16)
		msg[11] = 16 // the length: the header alone
		server.Write(msg)
	}()
	if _, err := s.readHeld(); err != nil {
		t.Errorf("a read with no answer before it: %v", err)
	}
}

// A gateway's questions and its sign-in page name the gateway, not the
// portal: the app shows it as the host the answer goes to.
func TestGlobalProtectGatewayAsksAsItself(t *testing.T) {
	o := Options{Portal: "https://portal.example", Ask: func(q loginq.Question) (string, error) { return q.Server, nil }}
	if got, _ := o.ask(loginq.Question{Kind: loginq.Code}); got != "portal.example" {
		t.Errorf("the portal's question names %q", got)
	}
	o.asker = "gw.example"
	if got, _ := o.ask(loginq.Question{Kind: loginq.Code}); got != "gw.example" {
		t.Errorf("a gateway's question names %q", got)
	}
}

// A login's client closes its idle connections when asked: the wrappers of
// its transport (the request limit, the gateway's reach mark) pass the call
// on to the transport underneath.
func TestALoginClientClosesItsIdleConnections(t *testing.T) {
	wrap := map[string]func(http.RoundTripper) http.RoundTripper{
		"limitRT": func(rt http.RoundTripper) http.RoundTripper { return &limitRT{rt: rt} },
		"reachRT": func(rt http.RoundTripper) http.RoundTripper { return &reachRT{rt: rt, reached: new(atomic.Bool)} },
	}
	for name, w := range wrap {
		closed := make(chan struct{}, 1)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
		}
		srv.Start()
		c := &http.Client{Transport: w(&http.Transport{})}
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.CloseIdleConnections()
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Errorf("%s: the idle connection was not closed", name)
		}
		srv.Close()
	}
}
