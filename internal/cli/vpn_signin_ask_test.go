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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// readMsg reads one message the app was handed, as its fields; it runs in
// the stand-in app's goroutine, so it reports a failure with Errorf.
func readMsg(t *testing.T, r *bufio.Reader) map[string]any {
	line, err := r.ReadString('\n')
	if err != nil {
		t.Errorf("no message: %v", err)
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Errorf("message %q: %v", line, err)
	}
	return m
}

// quiet: the app was handed nothing more.
func quiet(t *testing.T, app net.Conn, r *bufio.Reader) {
	t.Helper()
	_ = app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("the app was handed %q", line)
	}
	_ = app.SetReadDeadline(time.Time{})
}

// askApp puts q to the app, which answers with answer after reading the
// question; it gives what ask returned and the question the app saw.
func askApp(t *testing.T, a *signInApp, app net.Conn, r *bufio.Reader, q loginq.Question, answer string) (string, map[string]any, error) {
	t.Helper()
	seen := make(chan map[string]any, 1)
	go func() {
		m := readMsg(t, r)
		_, _ = io.WriteString(app, answer+"\n")
		seen <- m
	}()
	got, err := a.ask(q)
	return got, <-seen, err
}

// The app is asked each kind of question as the terminal is: komando's
// label (never the server's words), hidden at least as the kind needs, the
// server that asks, and the server's words cleaned of control and
// direction characters (a notice keeps its lines). The answer comes back as
// the login needs it: a choice as the server's own option, a notice as
// accept. Only a hidden answer is hidden in the command's output. Each
// question is the next round of its step.
func TestAppAnswersEachKindOfQuestion(t *testing.T) {
	w, app, r := standInApp(t)
	a := w.app
	var hidden []string
	a.hide = func(s string) { hidden = append(hidden, s) }
	const host = "vpn.corp.example"
	for i, c := range []struct {
		q          loginq.Question
		answer     string
		want       string
		kind, text string
		label      string
		hide       bool
		options    []string
	}{
		{q: loginq.Question{Kind: loginq.Password, Label: "Password for ana", Hidden: true, Server: host}, answer: "pw s3cret", want: "pw s3cret",
			kind: "password", label: "Password for ana", hide: true},
		{q: loginq.Question{Kind: loginq.Code, Text: "Enter\x1b[2J the\u202e code\x07", Server: host}, answer: "482913", want: "482913",
			kind: "code", text: "Enter[2J the code", label: loginq.KindLabel(loginq.Code)},
		{q: loginq.Question{Kind: loginq.Password, Text: "Vault passphrase:", Server: host}, answer: "x", want: "x",
			kind: "password", text: "Vault passphrase:", label: loginq.KindLabel(loginq.Password), hide: true},
		{q: loginq.Question{Kind: loginq.Text, Text: "Password:", Server: host}, answer: "ana", want: "ana",
			kind: "text", text: "Password:", label: loginq.KindLabel(loginq.Text)},
		{q: loginq.Question{Kind: loginq.Choice, Label: "Realm", Options: []string{"Staff\x1b[31m", "Admins"}, Server: host}, answer: "Staff[31m", want: "Staff\x1b[31m",
			kind: "choice", label: "Realm", options: []string{"Staff[31m", "Admins"}},
		{q: loginq.Question{Kind: loginq.Notice, Text: "Line one\r\nLine\x1b two", Server: host}, answer: "accept", want: loginq.Accept,
			kind: "notice", text: "Line one\nLine two", label: loginq.KindLabel(loginq.Notice)},
	} {
		got, m, err := askApp(t, a, app, r, c.q, c.answer)
		if err != nil || got != c.want {
			t.Fatalf("%d: %q, %v", i, got, err)
		}
		var opts []string
		list, _ := m["options"].([]any)
		for _, o := range list {
			opts = append(opts, o.(string))
		}
		if m["type"] != "question" || m["vpn"] != "corp" || m["step"] != 1.0 || m["round"] != float64(i+1) || m["kind"] != c.kind ||
			m["server"] != host || m["text"] != c.text || m["label"] != c.label || m["hidden"] != c.hide || !slices.Equal(opts, c.options) {
			t.Errorf("%d: the app saw %v", i, m)
		}
	}
	if strings.Join(hidden, ",") != "pw s3cret,x" {
		t.Errorf("hidden in the output: %q", hidden)
	}
	if strings.Join(a.asked, ",") != "password,code,password,text,choice,notice" {
		t.Errorf("asked %v", a.asked)
	}
}

// Every failure of a question ends the login with VPN_LOGIN_FAILED and a
// fixed reason, asks nothing again, and never shows the answer.
func TestAQuestionTheAppCannotAnswerEndsTheLogin(t *testing.T) {
	saved := appAnswerWait
	t.Cleanup(func() { appAnswerWait = saved })
	code := loginq.Question{Kind: loginq.Code, Server: "vpn.corp.example"}
	for _, c := range []struct {
		name   string
		q      loginq.Question
		app    func(app net.Conn, r *bufio.Reader) // the stand-in app's part; nil: it reads the question and answers line
		line   string
		reason string
		sent   bool // a question went out
	}{
		{name: "options alike once cleaned", q: loginq.Question{Kind: loginq.Choice, Options: []string{"a\x1b", "a"}}, reason: "bad_server_choice"},
		{name: "no options", q: loginq.Question{Kind: loginq.Choice}, reason: "bad_server_choice"},
		{name: "a kind komando does not show", q: loginq.Question{Kind: loginq.Browser}, reason: "bad_server_choice"},
		{name: "a declined notice", q: loginq.Question{Kind: loginq.Notice, Text: "Terms"}, line: "decline", reason: "declined", sent: true},
		{name: "a notice answered otherwise", q: loginq.Question{Kind: loginq.Notice}, line: "yes", reason: "bad_answer", sent: true},
		{name: "not one of the options", q: loginq.Question{Kind: loginq.Choice, Options: []string{"a", "b"}}, line: "c", reason: "bad_answer", sent: true},
		{name: "a control character", q: code, line: "48\x072913", reason: "bad_answer", sent: true},
		{name: "too long", q: code, line: strings.Repeat("7", loginq.AppAnswerMax+1), reason: "bad_answer", sent: true},
		// a long answer with no line end is refused as it grows, not read
		// to the channel's end
		{name: "too long and no line end", q: code, app: func(app net.Conn, r *bufio.Reader) {
			r.ReadString('\n')
			io.WriteString(app, strings.Repeat("7", 3*loginq.AppAnswerMax))
			time.Sleep(100 * time.Millisecond)
			app.Close()
		}, reason: "bad_answer", sent: true},
		{name: "a line before the question", q: code, app: func(app net.Conn, r *bufio.Reader) {}, reason: "bad_answer"},
		{name: "the app closes", q: code, app: func(app net.Conn, r *bufio.Reader) { r.ReadString('\n'); app.Close() }, reason: "closed", sent: true},
		{name: "half a line, then the end", q: code, app: func(app net.Conn, r *bufio.Reader) { r.ReadString('\n'); io.WriteString(app, "4829"); app.Close() }, reason: "closed", sent: true},
		{name: "no answer in time", q: code, app: func(app net.Conn, r *bufio.Reader) { r.ReadString('\n') }, reason: "timeout", sent: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			appAnswerWait = 300 * time.Millisecond
			w, app, r := standInApp(t)
			if c.name == "a line before the question" {
				_, _ = io.WriteString(app, "482913\n")
			}
			done := make(chan bool, 1)
			go func() {
				if c.app != nil {
					c.app(app, r)
					done <- true
					return
				}
				_ = app.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := r.ReadString('\n'); err != nil {
					done <- false
					return
				}
				_, _ = io.WriteString(app, c.line+"\n")
				done <- true
			}()
			got, err := w.app.ask(c.q)
			wantSignInCode(t, err, "VPN_LOGIN_FAILED", "the sign-in failed")
			wantReason(t, err, c.reason)
			if msg := toErr(err).Message; got != "" || strings.Contains(msg, "2913") || strings.Contains(msg, "7777") {
				t.Errorf("%q, %v", got, err)
			}
			if sent := <-done; sent != c.sent && c.app == nil {
				t.Errorf("a question sent: %v", sent)
			}
		})
	}
	t.Run("the command is stopped", func(t *testing.T) {
		appAnswerWait = time.Minute
		w, _, r := standInApp(t)
		ctx, cancel := context.WithCancel(context.Background())
		w.app.ctx = ctx
		go func() { r.ReadString('\n'); cancel() }()
		_, err := w.app.ask(code)
		wantReason(t, err, "stopped")
	})
}

// One server step asks at most loginq.AppRounds questions; a new server is
// the next step and starts its rounds again; a third server, a question
// too many and a third page end the login. A page and then a question of a
// gateway are two steps of one sign-in, on the same channel.
func TestQuestionRoundsAndStepsAreLimited(t *testing.T) {
	w, app, r := standInApp(t)
	a := w.app
	for i := range loginq.AppRounds {
		if _, m, err := askApp(t, a, app, r, loginq.Question{Kind: loginq.Code, Server: "portal.example"}, "1"); err != nil || m["round"] != float64(i+1) {
			t.Fatalf("round %d: %v %v", i+1, m, err)
		}
	}
	_, err := a.ask(loginq.Question{Kind: loginq.Code, Server: "portal.example"})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "too many questions")
	wantReason(t, err, "bad_answer")
	quiet(t, app, r)

	w, app, r = standInApp(t)
	a = w.app
	go func() { readPage(t, r); _, _ = io.WriteString(app, okAnswer+"\n") }()
	if _, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://idp.example/saml", Server: "portal.example"}); err != nil {
		t.Fatal(err)
	}
	_, m, err := askApp(t, a, app, r, loginq.Question{Kind: loginq.Code, Server: "gw.example"}, "1")
	if err != nil || m["step"] != 2.0 || m["round"] != 1.0 || m["server"] != "gw.example" {
		t.Errorf("a gateway's question after the portal's page: %v %v", m, err)
	}
	go func() {
		p := readPage(t, r)
		if p.Step != 2 || p.Server != "gw.example" {
			t.Errorf("the gateway's page: %+v", p)
		}
		_, _ = io.WriteString(app, okAnswer+"\n")
	}()
	if _, err := w.show(context.Background(), sslvpn.BrowserPage{URL: "https://idp.example/gw", Server: "gw.example"}); err != nil {
		t.Fatal(err)
	}
	_, err = a.ask(loginq.Question{Kind: loginq.Code, Server: "third.example"})
	wantSignInCode(t, err, "VPN_LOGIN_FAILED", "third server")
	quiet(t, app, r)
}

// After an answer the app is told once that the server holds it; a waiting
// that comes after the next question went out is dropped.
func TestTheAppIsToldTheServerHoldsTheAnswer(t *testing.T) {
	w, app, r := standInApp(t)
	a := w.app
	a.waiting() // nothing answered yet
	quiet(t, app, r)
	if _, _, err := askApp(t, a, app, r, loginq.Question{Kind: loginq.Code, Server: "vpn.corp.example"}, "1"); err != nil {
		t.Fatal(err)
	}
	a.waiting()
	a.waiting()
	if m := readMsg(t, r); m["type"] != "waiting" || m["vpn"] != "corp" || m["server"] != "vpn.corp.example" || len(m) != 3 {
		t.Errorf("waiting %v", m)
	}
	quiet(t, app, r)
}

// A question of the session server (OpenVPN, IPsec) comes to the app over
// the relay and its answer goes back to serve; the relay's "waiting" is
// passed on. The app closing during a question ends the start (closed).
func TestTheAppAnswersTheRelaysQuestions(t *testing.T) {
	w, app, r := standInApp(t)
	ar, aw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()
	rp := &relayPipes{Pipes: &loginq.Pipes{Answers: aw}, events: make(chan loginq.Event, 4)}
	q := loginq.Question{Kind: loginq.Code, Text: "Enter the code", Hidden: true, Server: "vpn.corp.example", Label: loginq.KindLabel(loginq.Code)}
	rp.events <- loginq.Event{Type: loginq.EventAsk, Question: &q}
	rp.events <- loginq.Event{Type: loginq.EventWait}
	rp.events <- loginq.Event{Type: loginq.EventReady, Addr: "127.0.0.1:1080"}
	seen := make(chan struct{})
	go func() {
		defer close(seen)
		if m := readMsg(t, r); m["kind"] != "code" || m["text"] != "Enter the code" || m["hidden"] != true {
			t.Errorf("question %v", m)
		}
		_, _ = io.WriteString(app, "482913\n")
		if m := readMsg(t, r); m["type"] != "waiting" {
			t.Errorf("then %v", m)
		}
	}()
	addr, _, err := awaitRelay(context.Background(), "corp", 5*time.Second, rp, &serveRelay{Ask: w.app.ask, Waiting: w.app.waiting})
	if err != nil || addr != "127.0.0.1:1080" {
		t.Fatalf("%q %v", addr, err)
	}
	if line, _ := bufio.NewReader(ar).ReadString('\n'); line != "482913\n" {
		t.Errorf("serve got %q", line)
	}
	<-seen

	w2, app2, r2 := standInApp(t)
	rp.events = make(chan loginq.Event, 1)
	rp.events <- loginq.Event{Type: loginq.EventAsk, Question: &q}
	go func() { r2.ReadString('\n'); app2.Close() }()
	_, _, err = awaitRelay(context.Background(), "corp", 5*time.Second, rp, &serveRelay{Ask: w2.app.ask, Waiting: w2.app.waiting})
	wantReason(t, err, "closed")
}

// The password of an own client (OpenVPN, IPsec) with none saved is asked
// of the app with komando's label and the VPN's saved address; a saved one
// is never asked; with nobody there the start needs a person.
func TestTheAppIsAskedAnOwnClientsPassword(t *testing.T) {
	w, app, r := standInApp(t)
	tcl.signIn = w.app
	defer func() { tcl.signIn = nil }()
	v := &store.Vpn{Name: "corp", Kind: "openvpn", User: "ana"}
	seen := make(chan map[string]any, 1)
	go func() { m := readMsg(t, r); _, _ = io.WriteString(app, "pw\n"); seen <- m }()
	got, err := ownClientPassword(tcl, v, false, "vpn.corp.example")
	m := <-seen
	if err != nil || got != "pw" || m["kind"] != "password" || m["label"] != "Password for ana" || m["hidden"] != true || m["server"] != "vpn.corp.example" {
		t.Errorf("%q %v %v", got, err, m)
	}
	if got, err := ownClientPassword(tcl, &store.Vpn{Name: "corp", Kind: "openvpn", User: "ana", KeyRef: "credential:x"}, false, ""); got != "" || err != nil {
		t.Errorf("a saved password: %q %v", got, err)
	}
	quiet(t, app, r)
	tcl.signIn = nil
	if _, err := ownClientPassword(tcl, v, false, ""); toErr(err) == nil || toErr(err).Code != "VPN_LOGIN_REQUIRED" {
		t.Errorf("nobody: %v", err)
	}
}

// The whole start of an SSL VPN through the app: the login's questions go
// to the app and its answers to the login; the server's "waiting" reaches
// the app; a hidden answer the server repeats in its error is hidden; the
// audit holds the kinds asked, never an answer. An expired password stops
// the start with VPN_LOGIN_REQUIRED, reason password_change.
func TestAppAnswersThroughVpnStart(t *testing.T) {
	invHome(t)
	savedGOOS, savedLogin := signInAppGOOS, sslVPNLogin
	signInAppGOOS = "darwin"
	defer func() { signInAppGOOS, sslVPNLogin = savedGOOS, savedLogin }()
	mustRun(t, "vpn", "anyconnect", "add", "corp", "--portal", "vpn.corp.example", "--user", "ana", "--mfa")

	app, r := appEndFor(t)
	var got []string
	sslVPNLogin = func(ctx context.Context, v *store.Vpn, ask loginq.Ask, waiting func(),
		_ func(context.Context, sslvpn.BrowserPage) (string, error), _ io.Writer) (string, error) {
		pw, err := ask(loginq.Question{Kind: loginq.Password, Label: "Password for ana", Hidden: true, Server: "vpn.corp.example"})
		if err != nil {
			return "", err
		}
		code, err := ask(loginq.Question{Kind: loginq.Text, Text: "Second code:", Server: "vpn.corp.example"})
		if err != nil {
			return "", err
		}
		waiting()
		got = []string{pw, code}
		return "", &sslvpn.LoginError{Msg: "stand-in portal refused " + pw}
	}
	read := make(chan struct{})
	go func() {
		defer close(read)
		for _, answer := range []string{"pw-0f-ana", "482913"} {
			readMsg(t, r)
			_, _ = io.WriteString(app, answer+"\n")
		}
		if m := readMsg(t, r); m["type"] != "waiting" {
			t.Errorf("then %v", m)
		}
	}()
	_, e := invRun(t, "vpn", "anyconnect", "start", "corp", "--sign-in-to-app")
	if strings.Join(got, " ") != "pw-0f-ana 482913" || e == nil || strings.Contains(tcl.out.ScrubText(e.Message), "pw-0f-ana") {
		t.Fatalf("answers %q, error %+v", got, e)
	}
	// both answers went through, so the waiting message was sent: the
	// stand-in app reads it before the test ends and its cleanup closes the
	// app's end
	<-read
	if shown := tcl.out.ScrubText("code 482913"); shown != "code 482913" {
		t.Errorf("an answer that was not hidden is hidden: %q", shown)
	}
	var rec map[string]any
	for _, r := range auditRecords(t) {
		if r["command"] == "vpn.anyconnect.start" {
			rec = r
		}
	}
	if rec == nil || rec["sign_in"] != "app" || !strings.Contains(string(detailsJSON(t, rec)), `"questions":["password","text"]`) ||
		strings.Contains(string(detailsJSON(t, rec)), "pw-0f-ana") || strings.Contains(string(detailsJSON(t, rec)), "482913") {
		t.Errorf("audit %v", rec)
	}

	appEndFor(t)
	sslVPNLogin = func(context.Context, *store.Vpn, loginq.Ask, func(),
		func(context.Context, sslvpn.BrowserPage) (string, error), io.Writer) (string, error) {
		return "", &sslvpn.LoginError{Msg: "the VPN says the password has expired", Expired: true}
	}
	_, e = invRun(t, "vpn", "anyconnect", "start", "corp", "--sign-in-to-app")
	if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"password_change"`) {
		t.Errorf("an expired password: %+v", e)
	}
}

// A locked vault stops a start through the app before anything goes to the
// app or to the VPN's server: the app never asks for the vault's
// passphrase. The store and the vault share one key, so the first to stop
// is the audit's check of the store before the command runs:
// AUDIT_UNAVAILABLE with reason vault_locked, which an app reads without the
// text, and the hint of a locked vault, not of file permissions.
func TestAppModeStopsAtALockedVault(t *testing.T) {
	invHome(t)
	savedGOOS, savedLogin := signInAppGOOS, sslVPNLogin
	signInAppGOOS = "darwin"
	defer func() { signInAppGOOS, sslVPNLogin = savedGOOS, savedLogin }()
	mustRun(t, "vpn", "anyconnect", "add", "corp", "--portal", "vpn.corp.example", "--user", "ana", "--mfa")
	logins := 0
	sslVPNLogin = func(context.Context, *store.Vpn, loginq.Ask, func(),
		func(context.Context, sslvpn.BrowserPage) (string, error), io.Writer) (string, error) {
		logins++
		return "", nil
	}
	app, r := appEndFor(t)
	store.Close()
	t.Setenv("KOMANDO_VAULT_PASS", "")
	_ = vault.ReadPassStdin(strings.NewReader(""))
	t.Cleanup(func() { _ = vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough")) })
	_, e := invRun(t, "vpn", "anyconnect", "start", "corp", "--sign-in-to-app")
	if e == nil || e.Code != "AUDIT_UNAVAILABLE" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"vault_locked"`) ||
		e.Hint != toErr(vault.ErrLocked).Hint || logins != 0 {
		t.Errorf("a locked vault: %+v, %d logins", e, logins)
	}
	quiet(t, app, r)
}

// waiting runs on a timer's goroutine while the login asks its next
// questions, also of a new server step: it reads only what is locked, so a
// run with -race finds nothing, and the waiting it sends names the host
// that holds the answer.
func TestWaitingRacesNoQuestion(t *testing.T) {
	w, app, r := standInApp(t)
	a := w.app
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				a.waiting()
			}
		}
	}()
	go func() { // the app answers questions and skips waitings, until the channel ends
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, `"type":"question"`) {
				_, _ = io.WriteString(app, "1\n")
			}
		}
	}()
	for _, host := range []string{"portal.example", "portal.example", "gw.example", "gw.example"} {
		if _, err := a.ask(loginq.Question{Kind: loginq.Code, Server: host}); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	if a.waitHost != "gw.example" {
		t.Errorf("waiting names %q", a.waitHost)
	}
}

// A question for a new password (an expired one being changed) or a
// token's new PIN is not put to the app: the start stops with
// VPN_LOGIN_REQUIRED, reason password_change, worded for what was asked
// (only a password is saved again afterwards), and the app is handed
// nothing.
func TestTheAppIsNotAskedANewSecret(t *testing.T) {
	for _, c := range []struct {
		secret, says string
		saveHint     bool
	}{{loginq.NewPassword, "new password", true}, {loginq.NewPIN, "new PIN", false}} {
		w, app, r := standInApp(t)
		_, err := w.app.ask(loginq.Question{Kind: loginq.Password, Text: "New one:", Hidden: true, NewSecret: c.secret, Server: "vpn.corp.example"})
		e := toErr(err)
		if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(string(detailsJSON(t, e.Details)), `"reason":"password_change"`) ||
			!strings.Contains(e.Message, c.says) || strings.Contains(e.Hint, "credential password add") != c.saveHint {
			t.Errorf("%s: %+v", c.secret, e)
		}
		quiet(t, app, r)
	}
}

// A start waits for an own client's session server openvpn.PushWait longer
// only when a person answers its login (at the terminal or through the
// app): with nobody, a push could not be approved.
func TestOwnClientWaitGrowsOnlyWithAPerson(t *testing.T) {
	st := &store.State{}
	if got := ownClientWait(st, false); got != serveWait(st) {
		t.Errorf("nobody: %v", got)
	}
	if got := ownClientWait(st, true); got != serveWait(st)+openvpn.PushWait {
		t.Errorf("a person: %v", got)
	}
}

// An own client's start through the app: the app is asked the password
// before the session server starts; the server gets it, with the app as
// the asker of its questions and the app's waiting; a password the app does
// not give ends the start before any server starts.
func TestAnOwnClientsStartThroughTheApp(t *testing.T) {
	invHome(t)
	saved := spawnOwnClient
	t.Cleanup(func() { spawnOwnClient = saved })
	spawned, gotPw := 0, ""
	var gotRelay *serveRelay
	spawnOwnClient = func(_ context.Context, _, _ string, _ time.Duration, pw string, _ *store.VpnSession, relay *serveRelay) (int, string, error) {
		spawned++
		gotPw, gotRelay = pw, relay
		return 0, "", errors.New("stand-in: no session server here")
	}
	defer func() { tcl.signIn = nil }()
	v := &store.Vpn{Name: "corp", Kind: "openvpn", User: "ana", MFA: true}

	w, app, r := standInApp(t)
	tcl.signIn = w.app
	go func() { readMsg(t, r); _, _ = io.WriteString(app, "pw-0f-ana\n") }()
	if _, err := startSession(tcl, context.Background(), &store.State{}, v, false); err == nil {
		t.Fatal("the stand-in server's failure was not returned")
	}
	if spawned != 1 || gotPw != "pw-0f-ana" || gotRelay == nil || gotRelay.Ask == nil || gotRelay.Waiting == nil {
		t.Fatalf("spawned %d, password %q, relay %+v", spawned, gotPw, gotRelay)
	}
	gotRelay.Waiting() // the app's: after its answer, the app is told
	if m := readMsg(t, r); m["type"] != "waiting" {
		t.Errorf("the relay's waiting reached the app as %v", m)
	}

	w2, app2, r2 := standInApp(t)
	tcl.signIn = w2.app
	go func() { _, _ = r2.ReadString('\n'); app2.Close() }()
	_, err := startSession(tcl, context.Background(), &store.State{}, v, false)
	wantReason(t, err, "closed")
	if spawned != 1 {
		t.Errorf("a session server started after the app closed: %d", spawned)
	}
}

// Whether an own client's start asks a password: with none saved, when the
// VPN has a user or asks a second factor (MFA), also without a user; never
// with a saved one, and not for a VPN with neither.
func TestOwnClientPasswordIsAskedWhenTheLoginWantsOne(t *testing.T) {
	w, app, r := standInApp(t)
	tcl.signIn = w.app
	defer func() { tcl.signIn = nil }()
	go func() {
		for {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = io.WriteString(app, "pw\n")
		}
	}()
	for _, c := range []struct {
		v     store.Vpn
		asked bool
	}{
		{store.Vpn{User: "ana"}, true}, {store.Vpn{MFA: true}, true}, {store.Vpn{User: "ana", MFA: true}, true},
		{store.Vpn{}, false}, {store.Vpn{User: "ana", KeyRef: "credential:x"}, false}, {store.Vpn{MFA: true, KeyRef: "credential:x"}, false},
	} {
		c.v.Name, c.v.Kind = "corp", "openvpn"
		got, err := ownClientPassword(tcl, &c.v, false, "vpn.corp.example")
		if err != nil || (got == "pw") != c.asked {
			t.Errorf("%+v: %q %v", c.v, got, err)
		}
	}
}

// A start without the app records no questions, and its sign-in as none.
func TestAStartWithoutTheAppAuditsNoQuestions(t *testing.T) {
	invHome(t)
	tcl.signIn = nil
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	auditVpnUp(tcl, st, &store.Vpn{Name: "corp", Kind: "openvpn"}, true, nil)
	recs := auditRecords(t)
	if len(recs) == 0 {
		t.Fatal("no record")
	}
	rec := recs[len(recs)-1]
	if _, ok := rec["questions"]; ok || rec["sign_in"] != "none" {
		t.Errorf("audit %v", rec)
	}
}
