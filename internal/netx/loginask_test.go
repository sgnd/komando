package netx

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/ipsec"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// The server's XAUTH question reaches a person only if the IPsec client is
// given the way to ask: it was never connected, so the person saw VPN_DOWN.
func TestIPsecOptionsCarryTheQuestionToAPerson(t *testing.T) {
	v := &store.Vpn{Name: "office", Kind: "ipsec", Server: "vpn.example:500", User: "alice"}
	t.Cleanup(func() { SessionSecret, Ask = "", nil })
	SessionSecret = "typed"

	Ask = nil
	o, err := ipsecOptions(v)
	if err != nil || o.Ask != nil {
		t.Fatalf("nobody is there: ask %v, %v", o.Ask != nil, err)
	}
	var got loginq.Question
	Ask = func(q loginq.Question) (string, error) { got = q; return "123456", nil }
	o, err = ipsecOptions(v)
	if err != nil || o.Ask == nil {
		t.Fatalf("a person is there: %v", err)
	}
	if code, _ := o.Ask(loginq.Question{Kind: loginq.Code, Label: "Token"}); code != "123456" || got.Label != "Token" {
		t.Errorf("the question did not reach Ask: %q %+v", code, got)
	}
}

// A question nobody can answer is VPN_LOGIN_REQUIRED, with the kind of
// question in komando's words and in details, never the server's text; it
// was VPN_DOWN with the log's text.
func TestLoginRequiredAskingSaysWhatTheServerAsked(t *testing.T) {
	v := &store.Vpn{Name: "office", Kind: "ipsec"}
	err := ipsecErr(v, &ipsec.NeedsPersonError{Kind: loginq.Code})
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "VPN_LOGIN_REQUIRED" || oe.Exit != out.ExitConnect {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(oe.Message, "its server asks a one-time code or an answer") || !strings.Contains(oe.Hint, "komando vpn ipsec start office") {
		t.Errorf("message %q hint %q", oe.Message, oe.Hint)
	}
	if d, ok := oe.Details.(map[string]string); !ok || d["reason"] != "prompt" || d["asks"] != "code" {
		t.Errorf("details %v", oe.Details)
	}
	if AskedFor(err) != loginq.Code {
		t.Errorf("AskedFor = %q", AskedFor(err))
	}
	if AskedFor(LoginRequired(v)) != "" || AskedFor(errors.New("x")) != "" {
		t.Error("another error was taken for a question")
	}
	// a kind that is not one of ours gives the plain stop, never the server's text
	if e := LoginRequiredAsking(v, "whatever the server said"); AskedFor(e) != "" || strings.Contains(e.Error(), "whatever") {
		t.Errorf("an unknown kind: %v", e)
	}
	// the plain ErrNeedsPerson (no kind known) is the plain stop
	if e := ipsecErr(v, ipsec.ErrNeedsPerson); AskedFor(e) != "" || toErrCode(e) != "VPN_LOGIN_REQUIRED" {
		t.Errorf("ErrNeedsPerson: %v", e)
	}
}

func toErrCode(err error) string {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

// An SSL VPN saved with a password whose server asks a code: a script's
// connect is VPN_LOGIN_REQUIRED that says which kind of question it was.
func TestSSLQuestionWithNobodyThereSaysWhatTheServerAsked(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "anyconnect"}
	err := sslErr(v, &sslvpn.NeedsPersonError{Kind: loginq.Code})
	if AskedFor(err) != loginq.Code || toErrCode(err) != "VPN_LOGIN_REQUIRED" {
		t.Errorf("got %v", err)
	}
	if e := sslErr(v, sslvpn.ErrNeedsPerson); AskedFor(e) != "" || toErrCode(e) != "VPN_LOGIN_REQUIRED" {
		t.Errorf("a plain ErrNeedsPerson: %v", e)
	}
}

// A browser sign-in that nobody is there to do (a script's start of a
// GlobalProtect VPN whose portal signs in through a browser) says so too:
// reason prompt, asks browser, never a plain stop.
func TestSSLBrowserSignInWithNobodyThereSaysSo(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "globalprotect"}
	err := sslErr(v, &sslvpn.NeedsPersonError{Kind: loginq.Browser})
	var oe *out.Error
	if AskedFor(err) != loginq.Browser || !errors.As(err, &oe) || oe.Code != "VPN_LOGIN_REQUIRED" {
		t.Fatalf("got %v", err)
	}
	if d, ok := oe.Details.(map[string]string); !ok || d["reason"] != "prompt" || d["asks"] != "browser" {
		t.Errorf("details %v", oe.Details)
	}
}

// One connection may take the larger of the timeout and 60 seconds.
func TestConnectLimit(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: time.Minute, 15 * time.Second: time.Minute, 2 * time.Minute: 2 * time.Minute} {
		if got := ConnectLimit(in); got != want {
			t.Errorf("ConnectLimit(%v) = %v, want %v", in, got, want)
		}
	}
}
