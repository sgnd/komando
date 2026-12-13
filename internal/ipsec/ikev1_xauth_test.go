package ipsec

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
)

// xauthServer is a stand-in for the server's side of the XAUTH exchange: it
// sends a request into the client's transaction channel the way the
// server's message would arrive, and reads what the client answers on the
// wire, decrypted with the keys the two sides share.
type xauthServer struct {
	t    *testing.T
	a, b *ikeV1
	srv  *net.UDPConn
	mid  uint32
}

func newXauthServer(t *testing.T, o *Options) *xauthServer {
	t.Helper()
	a, b := v1Pair(t)
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	tr, err := newTransport(context.Background(), srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.end(errors.New("test over")) })
	a.t, a.o = tr, o
	return &xauthServer{t: t, a: a, b: b, srv: srv, mid: 0x4242}
}

// send delivers one message of the server to the client.
func (x *xauthServer) send(typ byte, id uint16, attrs []byte) {
	x.t.Helper()
	ps := []v1Payload{attrPayload(typ, id, attrs)}
	_, rest := encodeChain(ps)
	ps = append([]v1Payload{{typ: plHash, body: x.b.hash1(x.mid, rest)}}, ps...)
	first, body := encodeChain(ps)
	parsed, err := parseChain(first, body)
	if err != nil {
		x.t.Fatal(err)
	}
	x.mid++
	x.a.txn <- v1msg{exch: exTxn, mid: x.mid - 1, ps: parsed, enc: true}
}

// answer reads what the client sent and returns its attributes by type.
func (x *xauthServer) answer() map[uint16]string {
	x.t.Helper()
	x.srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := x.srv.ReadFromUDP(buf)
	if err != nil {
		x.t.Fatalf("the client sent nothing: %v", err)
	}
	m, err := x.b.parse(buf[:n])
	if err != nil || m == nil || !x.b.verify(*m, nil) {
		x.t.Fatalf("the client's answer: %v", err)
	}
	ap := find(m.ps, plAttr)
	if ap == nil || len(ap.body) < 4 {
		x.t.Fatal("the answer holds no attributes")
	}
	got := map[uint16]string{}
	for _, at := range parseAttrs(ap.body[4:]) {
		got[at.t] = string(at.v)
	}
	return got
}

func request(question string) []byte {
	req := attrTV(xauthType, 0)
	req = append(req, attrTLV(xauthUser, nil)...)
	req = append(req, attrTLV(xauthPass, nil)...)
	req = append(req, attrTLV(xauthCode, nil)...)
	if question != "" {
		req = append(req, attrTLV(xauthMsg, []byte(question))...)
	}
	return req
}

// A server that wants a one-time code after the password: the question
// reaches the person (Options.Prompt) with the server's own words, cleaned
// of control characters, and what they type is what the server gets back,
// next to the user name and the password.
func TestIKEv1XauthAsksThePersonTheServersQuestion(t *testing.T) {
	x := newXauthServer(t, &Options{User: "alice", Password: "pw-saved", Server: "vpn.example:500"})
	asked := make(chan loginq.Question, 1) // the login asks in its own goroutine
	x.a.o.Ask = func(q loginq.Question) (string, error) { asked <- q; return "482913", nil }
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { done <- x.a.xauth(ctx) }()

	x.send(cfgReq, 1, request("Enter the code\x1b[2J from your token"))
	got := x.answer()
	q := <-asked
	// the server's words, with the control characters already out; the kind and the
	// hiding come from the attribute that asks, not from the words
	if q.Kind != loginq.Code || q.Text != "Enter the code[2J from your token" || q.Label != "One-time code" || !q.Hidden || q.Server != "vpn.example:500" {
		t.Errorf("the person was asked %+v", q)
	}
	if got[xauthUser] != "alice" || got[xauthPass] != "pw-saved" || got[xauthCode] != "482913" {
		t.Errorf("the server got user %q, password %q, code %q", got[xauthUser], got[xauthPass], got[xauthCode])
	}
	x.send(cfgSet, 2, attrTV(xauthStatus, 1))
	if err := <-done; err != nil {
		t.Fatalf("the login ended with %v after the server said yes", err)
	}
}

// With nobody to ask, the question ends the login with ErrNeedsPerson: the
// caller turns that into a stop that says a person must log in.
func TestIKEv1XauthWithNobodyThereNeedsAPerson(t *testing.T) {
	x := newXauthServer(t, &Options{User: "alice", Password: "pw-saved"})
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { done <- x.a.xauth(ctx) }()
	x.send(cfgReq, 1, request(""))
	err := <-done
	var np *NeedsPersonError
	if !errors.Is(err, ErrNeedsPerson) || !errors.As(err, &np) || np.Kind != loginq.Code {
		t.Fatalf("want a NeedsPersonError of a code, got %v", err)
	}
}

// A person who gives up (Ctrl-C, no answer) ends the login with their
// error, and nothing is sent to the server for that question.
func TestIKEv1XauthPromptErrorEndsTheLogin(t *testing.T) {
	x := newXauthServer(t, &Options{User: "alice", Password: "pw-saved"})
	want := errors.New("the person did not answer")
	x.a.o.Ask = func(loginq.Question) (string, error) { return "", want }
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { done <- x.a.xauth(ctx) }()
	x.send(cfgReq, 1, request("code?"))
	if err := <-done; !errors.Is(err, want) || strings.Contains(err.Error(), "pw-saved") {
		t.Fatalf("got %v", err)
	}
	x.srv.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := x.srv.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Fatalf("%d bytes were sent after the person gave up", n)
	}
}
