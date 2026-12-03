package transport

import (
	"errors"
	"fmt"
	"net/http"
)

// KeepHTTPS is the CheckRedirect of every HTTP client komando builds that
// follows redirects: a request that started on HTTPS never goes on over
// plain HTTP. net/http copies the Authorization header (and a client's
// own headers) to a redirect on the same host whatever its scheme, and a
// transport that signs or adds a token adds it again, so the login would
// go out readable. It keeps net/http's usual limit of ten redirects.
func KeepHTTPS(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect from https to %s: komando does not send a login over plain http", req.URL.Redacted())
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}
