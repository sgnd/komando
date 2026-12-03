package out

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// redirectRefusal is an error that refused a redirect from https
// (transport.DowngradeError).
type redirectRefusal interface{ RedirectRefused() }

// HideRedirectURLs returns err with each URL net/http names in it cut to
// its scheme and host, when err refused a redirect: the request it names
// may itself be a redirect's target (an https hop with a signed query, on
// its way to plain http), chosen by the server, not by komando. Any other
// err comes back as it is.
func HideRedirectURLs(err error) error {
	var r redirectRefusal
	if err == nil || !errors.As(err, &r) {
		return err
	}
	msg := err.Error()
	for e := err; e != nil; e = errors.Unwrap(e) {
		ue, ok := e.(*url.Error)
		if !ok {
			continue
		}
		if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
			msg = strings.Replace(msg, ue.Error(), fmt.Sprintf("%s %q: %s", ue.Op, u.Scheme+"://"+u.Host, ue.Err), 1)
		}
	}
	return hiddenURLs{msg, err}
}

type hiddenURLs struct {
	msg string
	err error
}

func (h hiddenURLs) Error() string { return h.msg }
func (h hiddenURLs) Unwrap() error { return h.err }

// hideRedirectArgs is a with HideRedirectURLs applied to each error in it
// (Errf's arguments); a without an error comes back as it is.
func hideRedirectArgs(a []any) []any {
	if !slices.ContainsFunc(a, func(x any) bool { _, ok := x.(error); return ok }) {
		return a
	}
	a = slices.Clone(a)
	for i, x := range a {
		if e, ok := x.(error); ok {
			a[i] = HideRedirectURLs(e)
		}
	}
	return a
}
