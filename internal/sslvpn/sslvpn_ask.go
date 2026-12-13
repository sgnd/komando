package sslvpn

import (
	"net"
	"net/url"
	"strings"

	"github.com/sgnd/komando/internal/loginq"
)

// NeedsPersonError is ErrNeedsPerson with the kind of question nobody could
// answer: the caller's stop says it, in its own words.
type NeedsPersonError struct{ Kind loginq.Kind }

func (e *NeedsPersonError) Error() string        { return ErrNeedsPerson.Error() }
func (e *NeedsPersonError) Is(target error) bool { return target == ErrNeedsPerson }

// ask puts q to the person, naming the host that asks (the portal, or the
// gateway that asks now). With nobody to ask it is ErrNeedsPerson. The
// request that carries the answer may be held (heldAnswer).
func (o Options) ask(q loginq.Question) (string, error) {
	if o.Ask == nil {
		return "", &NeedsPersonError{Kind: q.Kind}
	}
	q.Server = o.askingHost()
	v, err := o.Ask(q)
	if err == nil {
		o.held.answered()
	}
	return v, err
}

// askingHost is the host that asks: a gateway's while it logs in, else the
// portal's.
func (o Options) askingHost() string {
	if o.asker != "" {
		return o.asker
	}
	return PortalHost(o.Portal)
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
