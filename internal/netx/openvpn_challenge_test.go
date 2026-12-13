package netx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// stand-in for openvpn.Connect: it records the logins it was given and
// refuses each with the next error, then lets one through.
type fakeConnect struct {
	logins []openvpn.Login
	refuse []error
}

func (f *fakeConnect) connect(_ context.Context, _ *openvpn.Config, login openvpn.Login, _ func(context.Context, string, string) (net.Conn, error)) (*openvpn.Client, error) {
	f.logins = append(f.logins, login)
	if n := len(f.logins); n <= len(f.refuse) {
		return nil, f.refuse[n-1]
	}
	return &openvpn.Client{}, nil
}

func crv1(state, text, flags string) error {
	user := base64.StdEncoding.EncodeToString([]byte("alice"))
	return fmt.Errorf("vpn.example:1194 (udp): %w", &openvpn.AuthError{Msg: "CRV1:" + flags + ":" + state + ":" + user + ":" + text})
}

func ovpn() (*store.Vpn, *openvpn.Config) {
	return &store.Vpn{Name: "office", Kind: "openvpn"}, &openvpn.Config{AuthUserPass: true}
}

// A profile with a static challenge: the question is asked before the
// connection, hidden unless the profile says the echo is on, and its answer
// goes with the saved password in one field (SCRV1).
func TestStaticChallengeIsAskedAndSentWithThePassword(t *testing.T) {
	for _, echo := range []bool{false, true} {
		v, cfg := ovpn()
		cfg.StaticChallenge, cfg.StaticEcho = "Enter the code", echo
		var asked []loginq.Question
		f := &fakeConnect{}
		_, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "saved-pw"},
			func(q loginq.Question) (string, error) { asked = append(asked, q); return "123456", nil }, f.connect)
		if err != nil || len(asked) != 1 || len(f.logins) != 1 {
			t.Fatalf("echo %v: asked %v, connected %d times: %v", echo, asked, len(f.logins), err)
		}
		if q := asked[0]; q.Kind != loginq.Code || q.Text != "Enter the code" || q.Label != "" || q.Hidden == echo {
			t.Errorf("echo %v: asked %+v", echo, q)
		}
		if l := f.logins[0]; l.User != "alice" || l.Password != openvpn.StaticResponse("saved-pw", "123456") {
			t.Errorf("echo %v: logged in with %+v", echo, l)
		}
	}
}

// A dynamic challenge: the login is refused, the question is asked (hidden
// unless the server says E) and the client logs in again with the answer
// alone, as the user the server named. The saved password is not sent again.
func TestDynamicChallengeIsAskedAndAnsweredWithoutThePassword(t *testing.T) {
	v, cfg := ovpn()
	f := &fakeConnect{refuse: []error{crv1("st4te", "Enter your code", "R")}}
	var asked []loginq.Question
	_, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "saved-pw"},
		func(q loginq.Question) (string, error) { asked = append(asked, q); return "482913", nil }, f.connect)
	if err != nil || len(f.logins) != 2 {
		t.Fatalf("connected %d times: %v", len(f.logins), err)
	}
	if q := asked[0]; q.Kind != loginq.Code || q.Text != "Enter your code" || !q.Hidden {
		t.Errorf("asked %+v", q)
	}
	if f.logins[0].Password != "saved-pw" {
		t.Errorf("the first login: %+v", f.logins[0])
	}
	if l := f.logins[1]; l.User != "alice" || l.Password != "CRV1::st4te::482913" || strings.Contains(l.Password, "saved-pw") {
		t.Errorf("the second login: %+v", l)
	}
	// the E flag: the answer may be shown
	f = &fakeConnect{refuse: []error{crv1("s", "Code?", "R,E")}}
	asked = nil
	if _, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"},
		func(q loginq.Question) (string, error) { asked = append(asked, q); return "1", nil }, f.connect); err != nil || asked[0].Hidden {
		t.Errorf("flag E: %+v %v", asked, err)
	}
}

// A server that keeps asking is answered a few times, not for ever; each
// round is a new connection that carries only the answer.
func TestADynamicChallengeThatNeverEndsIsLimited(t *testing.T) {
	v, cfg := ovpn()
	f := &fakeConnect{}
	for range 100 {
		f.refuse = append(f.refuse, crv1("again", "Code?", "R"))
	}
	asked := 0
	_, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "saved-pw"},
		func(loginq.Question) (string, error) { asked++; return "1", nil }, f.connect)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "VPN_DOWN" {
		t.Fatalf("got %v", err)
	}
	if asked != maxChallenges || len(f.logins) != maxChallenges+1 {
		t.Errorf("asked %d times, connected %d times; want %d and %d", asked, len(f.logins), maxChallenges, maxChallenges+1)
	}
	for i, l := range f.logins[1:] {
		if strings.Contains(l.Password, "saved-pw") || !strings.HasPrefix(l.Password, "CRV1::again::") {
			t.Errorf("connection %d carried %q", i+2, l.Password)
		}
	}
}

// The limit counts a static challenge too.
func TestTheLimitCountsTheStaticChallenge(t *testing.T) {
	v, cfg := ovpn()
	cfg.StaticChallenge = "Code"
	f := &fakeConnect{}
	for range 100 {
		f.refuse = append(f.refuse, crv1("again", "Code?", "R"))
	}
	asked := 0
	connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"},
		func(loginq.Question) (string, error) { asked++; return "1", nil }, f.connect)
	if asked != maxChallenges {
		t.Errorf("asked %d times, want %d", asked, maxChallenges)
	}
}

// A challenge that wants no answer (no R flag) asks nothing and repeats
// nothing of what the server sent; a challenge that is not well formed is a
// refused login; a plain refusal is as before.
func TestAChallengeWithNoQuestionAsksNothing(t *testing.T) {
	for name, refuse := range map[string]error{
		"no R flag":     crv1("st4te-secret", "Please wait for approval", "E"),
		"bad state":     crv1("st4te:secret", "Code?", "R"),
		"plain refusal": &openvpn.AuthError{Msg: "Authentication failed"},
		"another error": errors.New("connection refused"),
	} {
		v, cfg := ovpn()
		f := &fakeConnect{refuse: []error{refuse}}
		asked := 0
		_, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"},
			func(loginq.Question) (string, error) { asked++; return "1", nil }, f.connect)
		var oe *out.Error
		if !errors.As(err, &oe) || oe.Code != "VPN_DOWN" || asked != 0 || len(f.logins) != 1 {
			t.Errorf("%s: %v, asked %d, connected %d", name, err, asked, len(f.logins))
		}
		if name == "no R flag" && (strings.Contains(err.Error(), "st4te-secret") || strings.Contains(err.Error(), "approval")) {
			t.Errorf("%s: the server's state or words are in %q", name, err)
		}
	}
}

// With nobody to ask, a static or a dynamic challenge ends the login with
// VPN_LOGIN_REQUIRED that says what kind of question it was.
func TestAChallengeWithNobodyThereNeedsAPerson(t *testing.T) {
	v, cfg := ovpn()
	cfg.StaticChallenge = "Code"
	f := &fakeConnect{}
	_, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"}, nil, f.connect)
	if AskedFor(err) != loginq.Code || len(f.logins) != 0 {
		t.Errorf("static: %v, connected %d times", err, len(f.logins))
	}
	v, cfg = ovpn()
	f = &fakeConnect{refuse: []error{crv1("s", "Code?", "R")}}
	_, err = connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"}, nil, f.connect)
	if AskedFor(err) != loginq.Code || len(f.logins) != 1 {
		t.Errorf("dynamic: %v, connected %d times", err, len(f.logins))
	}
}

// A person who stops at the question (Ctrl-C) ends the login with their error.
func TestAPersonWhoStopsEndsTheLogin(t *testing.T) {
	v, cfg := ovpn()
	cfg.StaticChallenge = "Code"
	stop := errors.New("stopped by Ctrl-C")
	f := &fakeConnect{}
	if _, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"},
		func(loginq.Question) (string, error) { return "", stop }, f.connect); !errors.Is(err, stop) || len(f.logins) != 0 {
		t.Errorf("got %v, connected %d times", err, len(f.logins))
	}
}

// A profile with no challenge connects as before, with the password as it is.
func TestNoChallengeConnectsAsBefore(t *testing.T) {
	v, cfg := ovpn()
	f := &fakeConnect{}
	if _, err := connectChallenged(context.Background(), v, cfg, openvpn.Login{User: "alice", Password: "pw"},
		func(loginq.Question) (string, error) { t.Fatal("asked"); return "", nil }, f.connect); err != nil || f.logins[0].Password != "pw" {
		t.Errorf("%v %+v", err, f.logins)
	}
}
