package transport

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Client is the HTTP client of a komando client that follows redirects:
// rt with RefuseDowngrade around it, KeepHTTPS as its redirect rule, and
// timeout (0: none). A caller may set more fields (a cookie jar) and a
// stricter redirect rule of its own that ends in KeepHTTPS.
func Client(rt http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{Transport: RefuseDowngrade(rt), Timeout: timeout, CheckRedirect: KeepHTTPS}
}

// KeepHTTPS is the redirect rule of every HTTP client komando builds that
// follows redirects: a request that started on HTTPS never goes on over
// plain HTTP. net/http copies the Authorization header (and a client's
// own headers) to a redirect on the same host whatever its scheme, and a
// transport that signs or adds a token adds it again, so the login would
// go out readable. It keeps net/http's usual limit of ten redirects.
func KeepHTTPS(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return &DowngradeError{Target: hostOnly(req.URL)}
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// DowngradeError is a refused redirect from https to plain http. Target
// is the scheme and host only: the path and the query of a redirect can
// hold a signature or a token (a presigned storage URL).
type DowngradeError struct{ Target string }

func (e *DowngradeError) Error() string {
	return fmt.Sprintf("refusing a redirect from https to %s: komando does not send a login over plain http", e.Target)
}

func hostOnly(u *url.URL) string { return u.Scheme + "://" + u.Host }

// RefuseDowngrade wraps rt so that an answer to an HTTPS request that
// sends the client on to a URL that is not HTTPS is refused right there,
// before net/http reads the Location: net/http puts the whole Location in
// the error of a refused redirect, path and query too, and an error ends
// up in komando's output and audit log. Nothing goes to the target. rt
// must not be nil.
func RefuseDowngrade(rt http.RoundTripper) http.RoundTripper { return downgradeRefuser{rt} }

type downgradeRefuser struct{ rt http.RoundTripper }

func (d downgradeRefuser) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := d.rt.RoundTrip(req)
	if err != nil || req.URL.Scheme != "https" {
		return resp, err
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		if loc, lerr := resp.Location(); lerr == nil && loc.Scheme != "https" {
			resp.Body.Close()
			return nil, &DowngradeError{Target: hostOnly(loc)}
		}
	}
	return resp, nil
}

// HTTPTransport is the *http.Transport under rt (RefuseDowngrade's, or rt
// itself), for a caller that adds a CA or reads its settings.
func HTTPTransport(rt http.RoundTripper) (*http.Transport, bool) {
	if d, ok := rt.(downgradeRefuser); ok {
		rt = d.rt
	}
	tr, ok := rt.(*http.Transport)
	return tr, ok
}
