package netx

import (
	"errors"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// Ask puts a question of a VPN's server to a person while the client logs
// in: a one-time code, an answer, a challenge. `komando vpn serve` sets it
// when a person started the VPN and is there to answer. nil means nobody
// is, and a question then ends the login with VPN_LOGIN_REQUIRED
// (LoginRequiredAsking). What the person typed is never logged, audited or
// kept.
var Ask loginq.Ask

var asksText = map[loginq.Kind]string{
	loginq.Password: "a password",
	loginq.Code:     "a one-time code or an answer",
	loginq.Text:     "an answer",
	loginq.Choice:   "which one to choose",
	loginq.Notice:   "a notice to accept",
	sslvpn.SignIn:   "a browser sign-in",
}

// loginAsk is a VPN_LOGIN_REQUIRED stop that says why: the server asked a
// question of this kind.
type loginAsk struct {
	e    *out.Error
	kind loginq.Kind
}

func (l *loginAsk) Error() string { return l.e.Error() }
func (l *loginAsk) Unwrap() error { return l.e }

// LoginRequiredAsking is LoginRequired for a VPN whose server asked a
// question nobody could answer (a script, an agent, an app): the stop says
// what kind of question it was, in komando's words and in details (reason
// "prompt", asks the kind), never in the server's.
func LoginRequiredAsking(v *store.Vpn, kind loginq.Kind) error {
	text, ok := asksText[kind]
	if !ok {
		return LoginRequired(v)
	}
	// the stop is LoginRequired's own (one code, one message and hint in the
	// catalog) with the reason added to its message and its details
	e := LoginRequired(v).(*out.Error)
	e.Message += ": its server asks " + text
	e.Details = map[string]string{"reason": "prompt", "asks": string(kind)}
	return &loginAsk{e: e, kind: kind}
}

// AskedFor is the kind of question when err comes from LoginRequiredAsking,
// and "" for any other error.
func AskedFor(err error) loginq.Kind {
	var l *loginAsk
	if errors.As(err, &l) {
		return l.kind
	}
	return ""
}
