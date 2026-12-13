//go:build !windows

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
	"golang.org/x/sys/unix"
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
	netx.PrepareAppChannel([]string{"--sign-in-to-app"}, fds[0]) // as main does: the app passed it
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

// wantReason: err's details give reason, the fixed word an app reads.
func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	if e := toErr(err); e == nil || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"`+reason+`"`) {
		t.Errorf("want reason %s, got %v", reason, err)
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
		send        string
		close       bool
		why, reason string
	}{
		"another address":        {send: "https://idp.example/done\n", why: "not a GlobalProtect login", reason: "bad_answer"},
		"the prefix alone":       {send: "globalprotectcallback:\n", why: "not a GlobalProtect login", reason: "bad_answer"},
		"a control character":    {send: okAnswer + "\x07\n", why: "control character", reason: "bad_answer"},
		"a paste mark":           {send: "\x1b[200~" + okAnswer + "\n", why: "control character", reason: "bad_answer"},
		"too long":               {send: okAnswer + strings.Repeat("a", signInAnswerMax) + "\n", why: "too long", reason: "bad_answer"},
		"part of a line, closed": {send: okAnswer, close: true, why: "closed the sign-in", reason: "closed"},
		"nothing, closed":        {close: true, why: "closed the sign-in", reason: "closed"},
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
			wantSignInCode(t, err, "VPN_LOGIN_FAILED", c.why)
			wantReason(t, err, c.reason)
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
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "before the sign-in page")
	wantReason(t, err, "bad_answer")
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
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "not finished within")
	wantReason(t, err, "timeout")

	w, _, _ = standInApp(t) // never reads: a page larger than the socket's buffer stays unsent
	_, err = w.show(context.Background(), sslvpn.BrowserPage{HTML: strings.Repeat("x", 16<<20)})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "did not take the sign-in page")
	wantReason(t, err, "not_taken")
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
	tcl.terminal = false
	for _, kind := range []string{"anyconnect", "wireguard", "openvpn"} {
		wantSignInCode(t, signInAppAllowed(tcl, &store.Vpn{Name: "x", Kind: kind}), "USAGE", "for GlobalProtect VPNs")
	}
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
		got, err := appPromptStops(v)(loginq.Question{Kind: loginq.Password, Text: "Password for corp-secret-realm:", Hidden: secret})
		e := toErr(err)
		if got != "" || e == nil || e.Code != "VPN_LOGIN_REQUIRED" || strings.Contains(e.Message, "corp-secret-realm") ||
			!strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"prompt"`) || !strings.Contains(string(detailsJSON(t, e.Details)), `"asks":"password"`) {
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

// appEndFor makes a socketpair, passes komando's end as main would, and
// gives the app's end.
func appEndFor(t *testing.T) (net.Conn, *bufio.Reader) {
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
	t.Cleanup(func() { app.Close(); unix.Close(fds[0]) })
	saved := signInAppFD
	signInAppFD = fds[0]
	t.Cleanup(func() { signInAppFD = saved })
	netx.PrepareAppChannel([]string{"--sign-in-to-app"}, fds[0])
	return app, bufio.NewReader(app)
}

// The whole start: vpn globalprotect start --sign-in-to-app hands the
// login's browser page to the app over the socket and gives the login the
// app's answer; a question of the login ends the run with
// VPN_LOGIN_REQUIRED, reason prompt, without the server's text and with no
// page sent. The audit says the sign-in was the app's. For an agent the
// flag stops the run before the dry run's plan.
func TestSignInToAppThroughVpnStart(t *testing.T) {
	invHome(t)
	savedGOOS, savedLogin := signInAppGOOS, sslVPNLogin
	signInAppGOOS = "darwin"
	defer func() { signInAppGOOS, sslVPNLogin = savedGOOS, savedLogin }()
	mustRun(t, "vpn", "globalprotect", "add", "corp", "--portal", "vpn.corp.example", "--mfa")

	app, r := appEndFor(t)
	var gotAnswer string
	sslVPNLogin = func(ctx context.Context, v *store.Vpn, _ loginq.Ask,
		browser func(context.Context, sslvpn.BrowserPage) (string, error), _ io.Writer) (string, error) {
		back, err := browser(ctx, sslvpn.BrowserPage{URL: "https://idp.example/saml"})
		gotAnswer = back
		if err != nil {
			return "", err
		}
		return "", &sslvpn.LoginError{Msg: "stand-in portal: the login ends here"}
	}
	go func() {
		if p := readPage(t, r); p.URL != "https://idp.example/saml" || p.VPN != "corp" {
			t.Errorf("page %+v", p)
		}
		_, _ = app.Write([]byte(okAnswer + "\n"))
	}()
	_, e := invRun(t, "vpn", "globalprotect", "start", "corp", "--sign-in-to-app")
	if gotAnswer != okAnswer || e == nil {
		t.Fatalf("answer %q, error %+v", gotAnswer, e)
	}
	var rec map[string]any
	for _, r := range auditRecords(t) {
		if r["command"] == "vpn.globalprotect.start" {
			rec = r
		}
	}
	if rec == nil || rec["sign_in"] != "app" || strings.Contains(string(detailsJSON(t, rec)), "cas-as=1") {
		t.Errorf("audit %v", rec)
	}

	app, r = appEndFor(t)
	sslVPNLogin = func(ctx context.Context, v *store.Vpn, ask loginq.Ask,
		_ func(context.Context, sslvpn.BrowserPage) (string, error), _ io.Writer) (string, error) {
		return ask(loginq.Question{Kind: loginq.Password, Text: "Password for corp-secret-realm:", Hidden: true, Server: "vpn.corp.example"})
	}
	_, e = invRun(t, "vpn", "globalprotect", "start", "corp", "--sign-in-to-app")
	if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || strings.Contains(e.Message, "corp-secret-realm") ||
		!strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"prompt"`) || !strings.Contains(string(detailsJSON(t, e.Details)), `"asks":"password"`) {
		t.Errorf("a question: %+v", e)
	}
	_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("a page was sent for a question: %q", line)
	}

	t.Setenv("KOMANDO_AGENT", "test")
	_, e = invRun(t, "vpn", "globalprotect", "start", "corp", "--sign-in-to-app", "--dry-run")
	if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"agent"`) {
		t.Errorf("an agent's dry run: %+v", e)
	}
}

// version -o json lists sign_in_to_app only where it works (macOS).
func TestVersionFeaturesOnlyWhereTheyWork(t *testing.T) {
	saved := signInAppGOOS
	defer func() { signInAppGOOS = saved }()
	for goos, want := range map[string]int{"darwin": 1, "linux": 0, "windows": 0} {
		signInAppGOOS = goos
		if got := versionFeatures(); len(got) != want || got == nil {
			t.Errorf("%s: %v", goos, got)
		}
	}
}

// The user a sign-in names must be the VPN's saved user, by the same rule
// on every way of signing in; a VPN saved without a user compares nothing.
func TestSignInChecksTheSavedUser(t *testing.T) {
	for _, c := range []struct {
		saved, signed string
		same          bool
	}{
		{"ana", "ana", true}, {"ana", "ANA", true}, {"ana", "CORP\\ana", true}, {"ana", "ana@corp.example", true},
		{"ana", "budi", false}, {"ana", "", false}, {"ana", "corp\\budi", false},
		{"ana@corp.example", "ana@corp.example", true}, {"ana@corp.example", "ana@other.example", false},
		{"ana@corp.example", "ana", false}, {"CORP\\ana", "corp\\ana", true}, {"CORP\\ana", "ana", false},
	} {
		if got := sameVPNUser(c.saved, c.signed); got != c.same {
			t.Errorf("saved %q, signed %q: %v", c.saved, c.signed, got)
		}
	}
	other := "globalprotectcallback:cas-as=1&un=budi@corp.id&token=a+b" // budi signed in
	// through the app
	w, app, r := standInApp(t)
	w.v = &store.Vpn{Name: "corp", Kind: "globalprotect", User: "ana"}
	go func() { readPage(t, r); _, _ = app.Write([]byte(other + "\n")) }()
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://portal.example/saml"})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "another user than ana")
	wantReason(t, err, "wrong_user")
	// by a pasted address
	t.Setenv("SSH_CONNECTION", "10.0.0.9 50000 10.0.0.5 22")
	pw := &signInWindow{cl: tcl, v: w.v, goos: "linux", find: func() string { return "" }, open: func(context.Context, string) bool { return false }}
	_, _, err = signInWith(t, pw, sslvpn.BrowserPage{URL: "https://portal.example/saml"}, other)
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "another user than ana")
	pw.v = &store.Vpn{Name: "corp", Kind: "globalprotect", User: "budi"}
	if got, _, err := signInWith(t, pw, sslvpn.BrowserPage{URL: "https://portal.example/saml"}, other); err != nil || got != other {
		t.Errorf("the saved user: %q, %v", got, err)
	}
	pw.v = &store.Vpn{Name: "corp", Kind: "globalprotect"} // no saved user: nothing compared
	if got, _, err := signInWith(t, pw, sslvpn.BrowserPage{URL: "https://portal.example/saml"}, other); err != nil || got != other {
		t.Errorf("no saved user: %q, %v", got, err)
	}
}

// A sign-in page that is an address must be https: anything else is
// refused before the app is handed a page.
func TestSignInToAppRefusesAPageThatIsNotHTTPS(t *testing.T) {
	w, app, r := standInApp(t)
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "http://portal.example/saml"})
	if err == nil || !strings.Contains(err.Error(), "not an https address") {
		t.Errorf("got %v", err)
	}
	_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("a page was sent: %q", line)
	}
}

// An app that closed its end before the page cancels the sign-in as closed;
// Ctrl-C while the app has the page cancels it as stopped, not as a
// timeout.
func TestSignInToAppClosedOrStopped(t *testing.T) {
	w, app, _ := standInApp(t)
	app.Close()
	_, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://portal.example/saml"})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "closed the sign-in")
	wantReason(t, err, "closed")

	w, _, r := standInApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { readPage(t, r); cancel() }()
	_, err = w.show(ctx, sslvpn.BrowserPage{URL: "https://portal.example/saml"})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "stopped")
	wantReason(t, err, "stopped")
}

// The stop at a question names what was asked in komando's words: a hidden
// one as a password or a code, any other as a question.
func TestSignInToAppStopNamesWhatWasAsked(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "globalprotect"}
	for hidden, want := range map[bool]string{true: "a password or a code", false: "asks a question"} {
		_, err := appPromptStops(v)(loginq.Question{Kind: loginq.Text, Hidden: hidden})
		if e := toErr(err); e == nil || !strings.Contains(e.Message, want) {
			t.Errorf("hidden %v: %v", hidden, err)
		}
	}
}
