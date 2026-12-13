//go:build !windows

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// okAnswer is an address a GlobalProtect sign-in ends on, with a login.
const okAnswer = "globalprotectcallback:cas-as=1&un=budi@corp.id&token=a+b"

// standInApp makes a stream socketpair, opens komando's end of it as the
// app's channel of VPN corp, and gives the window that sends pages on it
// and the app's end (a stand-in for the desktop app).
func standInApp(t *testing.T) (*signInWindow, net.Conn, *bufio.Reader) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fds[1]), "app")
	app, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	saved := signInAppFD
	signInAppFD = fds[0]
	defer func() { signInAppFD = saved }()
	a, err := openSignInApp(&store.Vpn{Name: "corp", Kind: "globalprotect"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	return &signInWindow{cl: tcl, app: a}, app, bufio.NewReader(app)
}

// readPage reads one page the app was handed; it runs in the stand-in
// app's goroutine, so it reports a failure with Errorf.
func readPage(t *testing.T, r *bufio.Reader) signInPage {
	line, err := r.ReadString('\n')
	if err != nil {
		t.Errorf("no page: %v", err)
		return signInPage{}
	}
	var p signInPage
	if err := json.Unmarshal([]byte(line), &p); err != nil {
		t.Errorf("page %q: %v", line, err)
	}
	return p
}

func wantSignInCode(t *testing.T, err error, code, in string) {
	t.Helper()
	e := toErr(err)
	if e == nil || e.Code != code || !strings.Contains(e.Message, in) {
		t.Errorf("want %s with %q, got %v", code, in, err)
	}
}

// The page goes to the app as one JSON line (an address, or a portal's
// form as html with no address), and the line the app answers is the
// login. The portal and then a gateway are steps 1 and 2 of one sign-in;
// a third is refused without a page.
func TestSignInToAppHandsThePagesAndTakesTheAnswers(t *testing.T) {
	w, app, r := standInApp(t)
	pages := []sslvpn.BrowserPage{{URL: "https://portal.example/saml"}, {HTML: "<form method=post></form>"}}
	for i, p := range pages {
		done := make(chan signInPage)
		go func() {
			got := readPage(t, r)
			_, _ = app.Write([]byte(okAnswer + "\n"))
			done <- got
		}()
		got, err := w.show(context.Background(), p)
		if err != nil || got != okAnswer {
			t.Fatalf("step %d: %q, %v", i+1, got, err)
		}
		sent := <-done
		want := signInPage{SignIn: "vpn", VPN: "corp", Step: i + 1, URL: p.URL, HTML: p.HTML, AnswerPrefix: sslvpn.GPCallback}
		if sent != want {
			t.Errorf("step %d: sent %+v, want %+v", i+1, sent, want)
		}
	}
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://gw.example/saml"})
	var le *sslvpn.LoginError
	if !errors.As(err, &le) || !strings.Contains(le.Msg, "third sign-in") {
		t.Errorf("a third sign-in: %v", err)
	}
	_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("a third page was sent: %q", line)
	}
}

// Every answer that is not one GlobalProtect login on one line cancels the
// sign-in, and nothing of it is returned.
func TestSignInToAppRefusesABadAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		send  string
		close bool
		why   string
	}{
		"another address":        {send: "https://idp.example/done\n", why: "not a GlobalProtect login"},
		"the prefix alone":       {send: "globalprotectcallback:\n", why: "not a GlobalProtect login"},
		"a control character":    {send: okAnswer + "\x07\n", why: "control character"},
		"a paste mark":           {send: "\x1b[200~" + okAnswer + "\n", why: "control character"},
		"too long":               {send: okAnswer + strings.Repeat("a", signInAnswerMax) + "\n", why: "too long"},
		"part of a line, closed": {send: okAnswer, close: true, why: "closed the sign-in"},
		"nothing, closed":        {close: true, why: "closed the sign-in"},
	} {
		t.Run(name, func(t *testing.T) {
			w, app, r := standInApp(t)
			go func() {
				readPage(t, r)
				_, _ = app.Write([]byte(c.send))
				if c.close {
					app.Close()
				}
			}()
			got, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://portal.example/saml"})
			if got != "" {
				t.Errorf("answer taken: %q", got)
			}
			wantSignInCode(t, err, "VPN_SIGN_IN_FAILED", c.why)
		})
	}
}

// A line the app sends before the page cannot belong to it: the sign-in
// is cancelled and no page is sent.
func TestSignInToAppRefusesALineBeforeThePage(t *testing.T) {
	w, app, r := standInApp(t)
	_, _ = app.Write([]byte(okAnswer + "\n"))
	time.Sleep(50 * time.Millisecond)
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://portal.example/saml"})
	wantSignInCode(t, err, "VPN_SIGN_IN_FAILED", "before the sign-in page")
	_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("a page was sent: %q", line)
	}
}

// No answer in time, and an app that does not take the page, cancel.
func TestSignInToAppTimesOutAndCancelsWhenTheAppStopsReading(t *testing.T) {
	savedWait, savedWrite := signInWait, signInWriteWait
	signInWait, signInWriteWait = 300*time.Millisecond, 300*time.Millisecond
	defer func() { signInWait, signInWriteWait = savedWait, savedWrite }()

	w, _, r := standInApp(t)
	go readPage(t, r) // takes the page, never answers
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://portal.example/saml"})
	wantSignInCode(t, err, "VPN_SIGN_IN_FAILED", "not finished within")

	w, _, _ = standInApp(t) // never reads: a page larger than the socket's buffer stays unsent
	_, err = w.show(context.Background(), sslvpn.BrowserPage{HTML: strings.Repeat("x", 16<<20)})
	wantSignInCode(t, err, "VPN_SIGN_IN_FAILED", "did not take the sign-in page")
}

// --sign-in-to-app is refused before anything is sent or connected: for an
// AI agent (VPN_LOGIN_REQUIRED, reason agent), on a system without the app,
// for a GlobalProtect VPN that signs in through openconnect, and at a
// terminal. The desktop app's case passes.
func TestSignInToAppRefusals(t *testing.T) {
	savedGOOS, savedTerm := signInAppGOOS, tcl.terminal
	defer func() { signInAppGOOS, tcl.terminal = savedGOOS, savedTerm; setTestCaller(tcl, engine.Caller{}) }()
	builtin := &store.Vpn{Name: "corp", Kind: "globalprotect"}
	signInAppGOOS, tcl.terminal = "darwin", false
	setTestCaller(tcl, engine.Caller{Kind: engine.Script})
	if err := signInAppAllowed(tcl, builtin); err != nil {
		t.Fatalf("the app's case: %v", err)
	}
	setTestCaller(tcl, engine.Caller{Kind: engine.Agent, Agent: "Claude Code"})
	err := signInAppAllowed(tcl, builtin)
	if e := toErr(err); e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"agent"`) {
		t.Errorf("an agent: %v", err)
	}
	setTestCaller(tcl, engine.Caller{Kind: engine.Script})
	signInAppGOOS = "linux"
	wantSignInCode(t, signInAppAllowed(tcl, builtin), "USAGE", "desktop app on macOS")
	signInAppGOOS = "darwin"
	// GlobalProtect with a user runs through openconnect when it is on the
	// path and the built-in client is not chosen
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "openconnect"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("KOMANDO_EXPERIMENTAL_VPN", "")
	wantSignInCode(t, signInAppAllowed(tcl, &store.Vpn{Name: "oc", Kind: "globalprotect", User: "ana"}), "USAGE", "openconnect")
	tcl.terminal = true
	wantSignInCode(t, signInAppAllowed(tcl, builtin), "USAGE", "not for a terminal")
}

func detailsJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A question of the sign-in through the app (a password, a code, a choice)
// stops it with VPN_LOGIN_REQUIRED, reason prompt, without the server's
// text and without asking the app anything.
func TestSignInToAppStopsAtAPrompt(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "globalprotect"}
	for _, secret := range []bool{true, false} {
		got, err := appPromptStops(v)("Password for corp-secret-realm:", secret)
		e := toErr(err)
		if got != "" || e == nil || e.Code != "VPN_LOGIN_REQUIRED" || strings.Contains(e.Message, "corp-secret-realm") ||
			!strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"prompt"`) {
			t.Errorf("secret %v: %q, %+v", secret, got, e)
		}
	}
}

// An MFA VPN with nobody at a terminal stops at the gate (reason
// no_terminal); with the app's channel, the same start goes past the gate
// to its sign-in.
func TestSignInToAppPassesTheMFAGate(t *testing.T) {
	v := &store.Vpn{Name: "mfa-gate", Kind: "globalprotect", MFA: true, Portal: "127.0.0.1:1"}
	st := &store.State{}
	_, err := startSession(tcl, context.Background(), st, v, false)
	if e := toErr(err); e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"no_terminal"`) {
		t.Fatalf("without the app: %v", err)
	}
	w, _, _ := standInApp(t)
	tcl.signIn = w.app
	defer func() { tcl.signIn = nil }()
	_, err = startSession(tcl, context.Background(), st, v, false)
	if e := toErr(err); e != nil && e.Code == "VPN_LOGIN_REQUIRED" {
		t.Errorf("with the app the gate still stops: %v", err)
	}
}
