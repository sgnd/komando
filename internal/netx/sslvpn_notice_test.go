package netx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// The browser sign-in's notices go to the writer of the command that logs
// in (its call's stderr), never the process's, without the control
// characters a server may have put in them.
func TestSignInNoticeGoesToTheCall(t *testing.T) {
	var b bytes.Buffer
	signInNotice(&b)("open the page\x1b[2J at https://vpn.example\u202e")
	if got, want := b.String(), "komando: open the page[2J at https://vpn.example\n"; got != want {
		t.Errorf("notice: %q, want %q", got, want)
	}
	signInNotice(nil)("nobody reads this") // no writer: nothing, and no panic
}

// A held answer past its limit ends the start as a failed login with the
// fixed reason timeout, not as a VPN that is down.
func TestAHeldAnswerPastItsLimitIsALoginTimeout(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "anyconnect"}
	e := toOutErr(sslErr(v, fmt.Errorf("post: %w", sslvpn.ErrAnswerHeld)))
	if e == nil || e.Code != "VPN_LOGIN_FAILED" || e.Details.(map[string]string)["reason"] != "timeout" || !strings.Contains(e.Hint, "komando vpn anyconnect start corp") {
		t.Errorf("%+v", e)
	}
	// any other refusal stays a VPN that is down, not a login timeout
	if e := toOutErr(sslErr(v, &sslvpn.LoginError{Msg: "the VPN refused the login"})); e == nil || e.Code == "VPN_LOGIN_FAILED" {
		t.Errorf("a refusal: %+v", e)
	}
}

func toOutErr(err error) *out.Error {
	var e *out.Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// An OpenVPN connection waits PushWait more only when a person answers its
// login; with nobody, its limit is ConnectLimit as before.
func TestAnOpenVPNConnectionWaitsForAPushOnlyWithAPerson(t *testing.T) {
	saved := Ask
	t.Cleanup(func() { Ask = saved })
	Ask = nil
	if _, limit := ovpnApproves(context.Background(), 15*time.Second); limit != ConnectLimit(15*time.Second) {
		t.Errorf("nobody: %v", limit)
	}
	Ask = func(loginq.Question) (string, error) { return "", nil }
	if _, limit := ovpnApproves(context.Background(), 15*time.Second); limit != ConnectLimit(15*time.Second)+openvpn.PushWait {
		t.Errorf("a person: %v", limit)
	}
}

// The options a start's login gets: the start's question, its waiting and
// its browser reach the client; the browser's notices come with a browser
// only.
func TestLoginOptionsCarryWhatTheStartHas(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "anyconnect", Portal: "vpn.example", User: "ana"}
	waited, browsed := false, false
	var b bytes.Buffer
	o := loginOptions(v, "pw", func(loginq.Question) (string, error) { return "", nil }, func() { waited = true },
		func(context.Context, sslvpn.BrowserPage) (string, error) { browsed = true; return "", nil }, &b)
	if o.Waiting == nil || o.Ask == nil || o.Browser == nil || o.Notice == nil || o.Password != "pw" || o.User != "ana" {
		t.Fatalf("%+v", o)
	}
	o.Waiting()
	_, _ = o.Browser(context.Background(), sslvpn.BrowserPage{})
	o.Notice("sign in there")
	if !waited || !browsed || !strings.Contains(b.String(), "sign in there") {
		t.Errorf("waited %v, browsed %v, notices %q", waited, browsed, b.String())
	}
	if o := loginOptions(v, "", nil, nil, nil, &b); o.Waiting != nil || o.Browser != nil || o.Notice != nil || o.Ask != nil {
		t.Errorf("nobody there: %+v", o)
	}
}
