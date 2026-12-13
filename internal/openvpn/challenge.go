package openvpn

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// The two ways an OpenVPN server asks for more than a password:
//
//   - a static challenge: the profile names the question (static-challenge
//     "text" echo) and the answer goes with the password in one field,
//     "SCRV1:" + base64(password) + ":" + base64(answer);
//   - a dynamic challenge (CRV1): the server refuses the login with
//     "AUTH_FAILED,CRV1:flags:state:base64(user):text", and the client logs in
//     again, on a new connection, with that user and the password
//     "CRV1::state::answer". The flag R says an answer is wanted, E that it is
//     typed in the open.

// StaticResponse is the password field for a profile with a static challenge:
// the password and the answer, both in base64 (OpenVPN's SCRV1).
func StaticResponse(password, answer string) string {
	return "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(password)) + ":" + base64.StdEncoding.EncodeToString([]byte(answer))
}

// Challenge is a dynamic challenge a server put in place of a login.
type Challenge struct {
	State    string // the server's id of this login, sent back as it came
	User     string // the user name the answer is sent with
	Text     string // the server's words; not yet cleaned
	Echo     bool   // flag E: the answer may be shown as it is typed
	Response bool   // flag R: an answer is wanted (without it there is nothing to ask)
}

// A state id is what the server will look up: a short token of the
// characters base64, hex and UUIDs use. Anything else (a colon would end the
// field early) is not sent back.
var stateRE = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]{1,256}$`)

const maxChallengeText = 1000

// ChallengeOf reads the dynamic challenge out of the error of a refused login
// ("the server refused the login: CRV1:R,E:state:user:text"). It is false for
// any other error and for a challenge that is not well formed: its state id
// has characters it should not, its user is not base64 or holds control
// characters.
func ChallengeOf(err error) (*Challenge, bool) {
	var ae *AuthError
	if !errors.As(err, &ae) {
		return nil, false
	}
	rest, ok := strings.CutPrefix(ae.Msg, "CRV1:")
	if !ok {
		return nil, false
	}
	parts := strings.SplitN(rest, ":", 4)
	if len(parts) != 4 || !stateRE.MatchString(parts[1]) {
		return nil, false
	}
	user, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(user) == 0 || len(user) > 255 || !utf8.Valid(user) || strings.ContainsFunc(string(user), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, false
	}
	c := &Challenge{State: parts[1], User: string(user), Text: parts[3]}
	if len(c.Text) > maxChallengeText {
		c.Text = c.Text[:maxChallengeText]
	}
	for _, f := range strings.Split(parts[0], ",") {
		switch f {
		case "R":
			c.Response = true
		case "E":
			c.Echo = true
		}
	}
	return c, true
}

// Reply is the login that answers the challenge: its user and the password
// "CRV1::state::answer". The saved password is not part of it.
func (c *Challenge) Reply(answer string) Login {
	return Login{User: c.User, Password: "CRV1::" + c.State + "::" + answer}
}
