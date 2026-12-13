package openvpn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A static challenge's answer goes with the password in one field, both in
// base64: OpenVPN's SCRV1.
func TestStaticResponse(t *testing.T) {
	got := StaticResponse("pa:ss", "123456")
	want := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte("pa:ss")) + ":" + base64.StdEncoding.EncodeToString([]byte("123456"))
	if got != want || got != "SCRV1:cGE6c3M=:MTIzNDU2" {
		t.Errorf("got %q, want %q", got, want)
	}
}

func authFailed(msg string) error {
	return fmt.Errorf("127.0.0.1:1194 (udp): %w", &AuthError{Msg: msg})
}

// A dynamic challenge is read out of the refused login: the state id as it
// came, the user decoded, the server's words, and the two flags.
func TestChallengeOf(t *testing.T) {
	user := base64.StdEncoding.EncodeToString([]byte("alice@corp"))
	c, ok := ChallengeOf(authFailed("CRV1:R,E:s3ssion-Id_1.2=:" + user + ":Enter the code: from your app"))
	if !ok || c.State != "s3ssion-Id_1.2=" || c.User != "alice@corp" || c.Text != "Enter the code: from your app" || !c.Response || !c.Echo {
		t.Fatalf("%+v %v", c, ok)
	}
	if c, ok := ChallengeOf(authFailed("CRV1:R:abc:" + user + ":Code?")); !ok || !c.Response || c.Echo {
		t.Errorf("flag R alone: %+v %v", c, ok)
	}
	if c, ok := ChallengeOf(authFailed("CRV1:E:abc:" + user + ":Please wait")); !ok || c.Response {
		t.Errorf("flag E alone wants no answer: %+v %v", c, ok)
	}
	// the reply is the user and CRV1::state::answer, and nothing of the saved password
	c, _ = ChallengeOf(authFailed("CRV1:R:abc123:" + user + ":Code?"))
	if l := c.Reply("482913"); l.User != "alice@corp" || l.Password != "CRV1::abc123::482913" {
		t.Errorf("reply %+v", l)
	}
}

// What is not a well-formed challenge is no challenge: a state id with a
// colon (it would end the field early), a space, nothing or too much, a user
// that is not base64 or holds a control character, a plain AUTH_FAILED and an
// error that is not a refused login.
func TestChallengeOfRefusesWhatIsNotWellFormed(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte("alice"))
	ctl := base64.StdEncoding.EncodeToString([]byte("al\x1bice"))
	empty := base64.StdEncoding.EncodeToString(nil)
	for name, msg := range map[string]string{
		"plain":            "Authentication failed",
		"state with space": "CRV1:R:ab cd:" + good + ":x",
		"state empty":      "CRV1:R::" + good + ":x",
		"state too long":   "CRV1:R:" + strings.Repeat("a", 257) + ":" + good + ":x",
		"state symbol":     "CRV1:R:ab$cd:" + good + ":x",
		"user not base64":  "CRV1:R:abc:!!!:x",
		"user control":     "CRV1:R:abc:" + ctl + ":x",
		"user empty":       "CRV1:R:abc:" + empty + ":x",
		"too few fields":   "CRV1:R:abc",
	} {
		if c, ok := ChallengeOf(authFailed(msg)); ok {
			t.Errorf("%s: taken as a challenge: %+v", name, c)
		}
	}
	// a state id with a colon splits into more fields: the user field is then not base64
	if _, ok := ChallengeOf(authFailed("CRV1:R:ab:cd:" + good + ":x")); ok {
		t.Error("a state id with a colon was taken")
	}
	if _, ok := ChallengeOf(errors.New("CRV1:R:abc:" + good + ":x")); ok {
		t.Error("an error that is not a refused login was taken")
	}
	if _, ok := ChallengeOf(nil); ok {
		t.Error("nil was taken")
	}
	// the server's words are cut
	c, ok := ChallengeOf(authFailed("CRV1:R:abc:" + good + ":" + strings.Repeat("w", 5000)))
	if !ok || len(c.Text) != maxChallengeText {
		t.Errorf("text %d long", len(c.Text))
	}
}

func TestParseStaticChallenge(t *testing.T) {
	p := newPKI(t)
	base := func(extra string) string {
		return "client\nremote vpn.example 1194\nauth-user-pass\n" + extra + "\n<ca>\n" + string(p.caPEM) + "</ca>\n"
	}
	for _, c := range []struct {
		line string
		want string
		echo bool
	}{
		{`static-challenge "Enter the code" 0`, "Enter the code", false},
		{`static-challenge "Enter the code" 1`, "Enter the code", true},
		{`static-challenge Code 1`, "Code", true},
	} {
		cfg, err := Parse(base(c.line))
		if err != nil || cfg.StaticChallenge != c.want || cfg.StaticEcho != c.echo {
			t.Errorf("%s: %+v %v", c.line, cfg, err)
		}
	}
	for _, line := range []string{`static-challenge`, `static-challenge "Code"`, `static-challenge "Code" 2`, `static-challenge "Code" yes`} {
		if _, err := Parse(base(line)); err == nil || !strings.Contains(err.Error(), "static-challenge takes the question and 0 or 1") {
			t.Errorf("%s: %v", line, err)
		}
	}
	// no password to send the answer with: the directive is dropped, and said so
	noPass := strings.Replace(base(`static-challenge "Code" 0`), "auth-user-pass\n", "", 1)
	noPass = strings.Replace(noPass, "<ca>", "<cert>\n"+string(p.caPEM)+"</cert>\n<key>\n"+string(p.caPEM)+"</key>\n<ca>", 1)
	if cfg, err := Parse(noPass); err == nil {
		if cfg.StaticChallenge != "" || !strings.Contains(strings.Join(cfg.Warnings, "|"), "static-challenge is ignored") {
			t.Errorf("without auth-user-pass: %q %v", cfg.StaticChallenge, cfg.Warnings)
		}
	}
}

// What the server sends in place of a login reaches the caller as an error it
// can read: the client against the fake server.
func TestClientReturnsADynamicChallenge(t *testing.T) {
	p := newPKI(t)
	s := newFakeServer(t, p)
	user := base64.StdEncoding.EncodeToString([]byte("alice"))
	s.push = "AUTH_FAILED,CRV1:R,E:st4te:" + user + ":Enter your code"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := Connect(ctx, s.config(p), Login{User: "alice", Password: "SCRV1:cGE6c3M=:MTIzNDU2"}, nil)
	ch, ok := ChallengeOf(err)
	if !ok || ch.State != "st4te" || ch.User != "alice" || ch.Text != "Enter your code" || !ch.Response || !ch.Echo {
		t.Fatalf("the challenge: %+v %v (error %v)", ch, ok, err)
	}
	if l := <-s.logins; l.pass != "SCRV1:cGE6c3M=:MTIzNDU2" {
		t.Errorf("the server was sent %q", l.pass)
	}
}
