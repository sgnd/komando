package sslvpn

import (
	"errors"
	"testing"

	"github.com/sgnd/komando/internal/loginq"
)

// A question names the portal that asks, by host, and with nobody to ask it
// ends the login.
func TestOptionsAskNamesThePortalAndNeedsAPerson(t *testing.T) {
	for portal, host := range map[string]string{
		"vpn.example": "vpn.example", "vpn.example:8443": "vpn.example", "https://vpn.example/global": "vpn.example",
		"https://vpn.example:8443": "vpn.example", "10.0.0.1": "10.0.0.1",
	} {
		var got loginq.Question
		o := Options{Portal: portal, Ask: func(q loginq.Question) (string, error) { got = q; return "x", nil }}
		if _, err := o.ask(loginq.Question{Kind: loginq.Code, Server: "evil.example"}); err != nil || got.Server != host {
			t.Errorf("%s: the server of the question is %q, want %q (%v)", portal, got.Server, host, err)
		}
	}
	if _, err := (Options{Portal: "vpn.example"}).ask(loginq.Question{Kind: loginq.Code}); !errors.Is(err, ErrNeedsPerson) {
		t.Errorf("nobody there: %v", err)
	}
}
