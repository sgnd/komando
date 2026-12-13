package sslvpn

import (
	"net"
	"net/url"
	"strings"

	"github.com/sgnd/komando/internal/loginq"
)

// SignIn is the kind of a NeedsPersonError for a browser sign-in nobody is
// there to do. It is not a question: nothing is asked in the terminal.
const SignIn loginq.Kind = "browser"

// NeedsPersonError is ErrNeedsPerson with the kind of question nobody could
// answer: the caller's stop says it, in its own words.
type NeedsPersonError struct{ Kind loginq.Kind }

func (e *NeedsPersonError) Error() string        { return ErrNeedsPerson.Error() }
func (e *NeedsPersonError) Is(target error) bool { return target == ErrNeedsPerson }

// ask puts q to the person, naming the portal as the one that asks. With
// nobody to ask it is ErrNeedsPerson.
func (o Options) ask(q loginq.Question) (string, error) {
	if o.Ask == nil {
		return "", &NeedsPersonError{Kind: q.Kind}
	}
	q.Server = PortalHost(o.Portal)
	return o.Ask(q)
}

// PortalHost is the host of a portal given as host, host:port or an https URL.
func PortalHost(portal string) string {
	if strings.Contains(portal, "://") {
		if u, err := url.Parse(portal); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(portal); err == nil {
		return h
	}
	return portal
}
