package cli

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// signInForm serves a sign-in page that is a form (a portal that answers
// with a SAML POST, which no address can start) to the person's own
// browser: on 127.0.0.1, at a path no other page can guess, once.
type signInForm struct {
	srv *http.Server
	url string
}

// signInFormPath is where a served sign-in form's path starts.
const signInFormPath = "/sign-in/"

// serveSignInForm starts serving html; close stops it.
func serveSignInForm(html string) (*signInForm, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tok := make([]byte, 16)
	_, _ = rand.Read(tok) // crypto/rand.Read does not fail
	host, path := ln.Addr().String(), signInFormPath+hex.EncodeToString(tok)
	var used atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the Host check keeps out a page of another site that a name of its
		// own points at 127.0.0.1 (DNS rebinding)
		if r.Host != host || r.URL.Path != path || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if !used.CompareAndSwap(false, true) {
			http.Error(w, "This sign-in page was already opened. Run the komando command again for a new one.", http.StatusGone)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = io.WriteString(w, html)
	})
	f := &signInForm{srv: &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}, url: "http://" + host + path}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

func (f *signInForm) close() { _ = f.srv.Close() }

// isSignInFormURL: u is a sign-in form komando serves on 127.0.0.1, the
// one address that is not https which komando opens in a browser.
func isSignInFormURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
		return false
	}
	h, _, err := net.SplitHostPort(p.Host)
	return err == nil && h == "127.0.0.1" && strings.HasPrefix(p.Path, signInFormPath) &&
		len(p.Path) == len(signInFormPath)+32 && strings.Trim(p.Path[len(signInFormPath):], "0123456789abcdef") == ""
}
