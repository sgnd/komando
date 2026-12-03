package registry

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// An https registry that sends the client on to plain http keeps its
// scheme: the client refuses the redirect, and the login never goes out
// over http.
func TestRedirectKeepsTheScheme(t *testing.T) {
	var gotLogin atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			gotLogin.Store(true)
		}
	}))
	t.Cleanup(plain.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := New(context.Background(), strings.TrimPrefix(srv.URL, "https://"), TLS{RootCAs: pool}, "me", "made-up-password", nil)
	err := c.Ping(context.Background())
	if gotLogin.Load() {
		t.Fatal("the login went out over http after a redirect from https")
	}
	if err == nil || !strings.Contains(err.Error(), "http") {
		t.Errorf("the redirect to http was not refused: %v", err)
	}
}
