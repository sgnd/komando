package cloud

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sgnd/komando/internal/transport"
)

// komando's AWS client keeps the SDK's own redirect rule (only 307 and
// 308, no session token to another host) and adds komando's: no redirect
// from https to plain http.
func TestAWSHTTPClientRedirects(t *testing.T) {
	var plainHit atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainHit.Store(true) }))
	t.Cleanup(plain.Close)
	var tokenElsewhere atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tokenElsewhere.Store(r.Header.Get("X-Amz-Security-Token"))
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/302":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/other":
			http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
		case "/down":
			http.Redirect(w, r, plain.URL+"/x", http.StatusTemporaryRedirect)
		}
	}))
	t.Cleanup(srv.Close)
	tr, _ := transport.HTTPTransport(srv.Client().Transport)
	c := awsHTTPClient(tr)
	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-Amz-Security-Token", "made-up-session-token")
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return resp, err
	}
	if resp, err := get("/302"); err != nil || resp.StatusCode != http.StatusFound {
		t.Errorf("a 302 was followed: %v %v", resp, err)
	}
	if _, err := get("/other"); err != nil {
		t.Fatalf("a 307 to another https host: %v", err)
	}
	if v, _ := tokenElsewhere.Load().(string); v != "" {
		t.Error("the session token went on to another host")
	}
	var d *transport.DowngradeError
	if _, err := get("/down"); !errors.As(err, &d) || plainHit.Load() {
		t.Errorf("a 307 to plain http was followed: %v", err)
	}
}
