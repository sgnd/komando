package netx

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/store"
)

// maxChallenges is how many questions one login may ask, a static challenge
// and the dynamic ones together: each dynamic challenge is a refused login and a
// new connection, and a server that keeps asking must not keep a person at it.
const maxChallenges = 8

// connectFunc is openvpn.Connect (tests put a stand-in server here).
type connectFunc func(ctx context.Context, cfg *openvpn.Config, login openvpn.Login, dial func(context.Context, string, string) (net.Conn, error)) (*openvpn.Client, error)

// connectChallenged logs in to an OpenVPN server that may ask a person more
// than the password:
//
//   - a profile with a static challenge: the question is asked first and the
//     answer goes with the password (SCRV1);
//   - a dynamic challenge (CRV1): the server refuses the login and says what to
//     answer; the question is asked and the client logs in again with the answer
//     alone. The saved password is not sent again for it: a second send is
//     another push to the person's phone, or a lockout.
//
// ask puts a question to the person (nil: nobody is there, and a question ends
// the login with VPN_LOGIN_REQUIRED). The questions' kind and whether the
// answer is hidden come from the profile's echo flag and the challenge's E flag,
// never from the words; a typed answer is not kept or printed. A challenge
// without the R flag wants no answer, and nothing is asked.
func connectChallenged(ctx context.Context, v *store.Vpn, cfg *openvpn.Config, login openvpn.Login, ask loginq.Ask, connect connectFunc) (*openvpn.Client, error) {
	asked := 0
	question := func(q loginq.Question) (string, error) {
		if ask == nil {
			return "", LoginRequiredAsking(v, loginq.Code)
		}
		if asked++; asked > maxChallenges {
			return "", Down(v, errors.New("the server asked more questions than komando answers in one login"))
		}
		return ask(q)
	}
	if cfg.AuthUserPass && cfg.StaticChallenge != "" {
		answer, err := question(loginq.Question{Kind: loginq.Code, Text: cfg.StaticChallenge, Hidden: !cfg.StaticEcho})
		if err != nil {
			return nil, err
		}
		login.Password = openvpn.StaticResponse(login.Password, answer)
	}
	for {
		c, err := connect(ctx, cfg, login, nil)
		if err == nil {
			return c, nil
		}
		ch, ok := openvpn.ChallengeOf(err)
		if ok && !ch.Response {
			// a notice, not a question: nothing to ask, and nothing of the server's text or state to repeat
			return nil, Down(v, errors.New("the server refused the login and asked for nothing more (check --user and the password)"))
		}
		if !ok {
			var ae *openvpn.AuthError
			if errors.As(err, &ae) {
				return nil, Down(v, fmt.Errorf("%v (check --user and the password)", err))
			}
			return nil, Down(v, err)
		}
		answer, err := question(loginq.Question{Kind: loginq.Code, Text: ch.Text, Hidden: !ch.Echo})
		if err != nil {
			return nil, err
		}
		login = ch.Reply(answer)
	}
}
