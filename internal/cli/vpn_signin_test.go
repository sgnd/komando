package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// signInWith runs one browser sign-in of w for page with in as what the
// person pastes, and gives the answer, what was printed and the error.
func signInWith(t *testing.T, w *signInWindow, page sslvpn.BrowserPage, in string) (string, string, error) {
	t.Helper()
	var errw bytes.Buffer
	saved := tcl.out.Err
	tcl.out.Err = &errw
	defer func() { tcl.out.Err = saved }()
	w.paste = func(label string) (string, error) {
		errw.WriteString(label)
		return in, nil
	}
	got, err := w.show(context.Background(), page)
	return got, errw.String(), err
}

func get(t *testing.T, url, host string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if host != "" {
		req.Host = host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A portal that signs in with a form (a SAML POST) and no Chrome-family
// browser: the form is served on 127.0.0.1 and that address is printed and
// opened, so the person (and an app reading the "sign in at" line) has a
// page to start from. Before, nothing was opened and no address printed.
func TestSignInFormIsServedAndItsAddressPrinted(t *testing.T) {
	// a screen the person sees, on every system the test runs on (a CI
	// runner has no display, and then nothing is opened: another test)
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	const form = `<form method="post" action="https://idp.example/sso"><input name="SAMLRequest" value="x"></form>`
	var opened, body string
	var status int
	w := &signInWindow{cl: tcl, goos: "linux", find: func() string { return "" }, open: func(_ context.Context, u string) bool {
		opened = u
		status, body = get(t, u, "")
		return true
	}}
	got, printed, err := signInWith(t, w, sslvpn.BrowserPage{HTML: form}, "globalprotectcallback:done")
	if err != nil || got != "globalprotectcallback:done" {
		t.Fatalf("sign-in: %q, %v", got, err)
	}
	if !isSignInFormURL(opened) || status != http.StatusOK || body != form {
		t.Fatalf("opened %q: %d %q", opened, status, body)
	}
	if !strings.Contains(printed, "komando: sign in at "+opened+"\n") || !strings.Contains(printed, "opens in your browser") {
		t.Errorf("printed:\n%s", printed)
	}
	if _, err := http.Get(opened); err == nil {
		t.Error("the form is still served after the sign-in")
	}
}

// The form is served once, only at its own path, only with its own Host
// (a page whose name points at 127.0.0.1 gets nothing) and only to GET.
func TestSignInFormServedOnceToItsOwnAddress(t *testing.T) {
	f, err := serveSignInForm("<p>form</p>")
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	host := strings.TrimPrefix(f.url, "http://")
	host = host[:strings.Index(host, "/")]
	if code, _ := get(t, f.url, "evil.example:"+strings.Split(host, ":")[1]); code != http.StatusNotFound {
		t.Errorf("another Host: %d", code)
	}
	if code, _ := get(t, "http://"+host+signInFormPath+strings.Repeat("0", 32), ""); code != http.StatusNotFound {
		t.Errorf("another path: %d", code)
	}
	if resp, err := http.Post(f.url, "text/plain", nil); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST: %v %v", resp, err)
	}
	resp, err := http.Get(f.url)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "<p>form</p>" {
		t.Fatalf("first GET: %d %q", resp.StatusCode, b)
	}
	// the portal's page gets an opaque origin: no allow-same-origin, so its
	// script reaches no cookie of another service on 127.0.0.1
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "sandbox allow-scripts allow-forms allow-top-navigation" {
		t.Errorf("Content-Security-Policy %q", csp)
	}
	if code, _ := get(t, f.url, ""); code != http.StatusGone {
		t.Errorf("second GET: %d", code)
	}
}

// Only komando's own served form is opened besides https: not another
// host, port form, query, login part or path.
func TestIsSignInFormURL(t *testing.T) {
	tok := strings.Repeat("ab", 16)
	for u, want := range map[string]bool{
		"http://127.0.0.1:4000/sign-in/" + tok:                  true,
		"https://127.0.0.1:4000/sign-in/" + tok:                 false,
		"http://localhost:4000/sign-in/" + tok:                  false,
		"http://10.0.0.1:4000/sign-in/" + tok:                   false,
		"http://127.0.0.1:4000/sign-in/" + tok + "?x=1":         false,
		"http://u@127.0.0.1:4000/sign-in/" + tok:                false,
		"http://127.0.0.1:4000/sign-in/" + tok[:30]:             false,
		"http://127.0.0.1:4000/sign-in/" + tok + "/x":           false,
		"http://127.0.0.1:4000/other/" + tok:                    false,
		"file:///tmp/sign-in.html":                              false,
		"http://127.0.0.1:4000/sign-in/" + strings.ToUpper(tok): false,
	} {
		if got := isSignInFormURL(u); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
}

// Over SSH no window is opened on this computer's screen, neither
// komando's own (a Chrome-family browser is there) nor the person's: the
// address is printed, and for a served form the port forward is named.
func TestSignInOverSSHOpensNothingHere(t *testing.T) {
	// a display is there too: over SSH it is still not the person's screen
	t.Setenv("SSH_CONNECTION", "10.0.0.9 50000 10.0.0.5 22")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	for _, page := range []sslvpn.BrowserPage{{URL: "https://portal.example/saml"}, {HTML: "<form></form>"}} {
		w := &signInWindow{cl: tcl, goos: "linux", find: func() string { return "/no/such/chrome" }, open: func(context.Context, string) bool {
			t.Error("a browser was opened on this computer")
			return true
		}}
		got, printed, err := signInWith(t, w, page, "globalprotectcallback:ok")
		if err != nil || got != "globalprotectcallback:ok" {
			t.Fatalf("%+v: %q, %v", page, got, err)
		}
		if strings.Contains(printed, "opens in your browser") || !strings.Contains(printed, "in your own browser, on the computer you are working at") {
			t.Errorf("%+v printed:\n%s", page, printed)
		}
		if hasForward := strings.Contains(printed, "ssh -L"); hasForward != (page.URL == "") {
			t.Errorf("%+v: port forward named %v:\n%s", page, hasForward, printed)
		}
		if page.URL != "" && !strings.Contains(printed, "komando: sign in at https://portal.example/saml\n") {
			t.Errorf("address not printed:\n%s", printed)
		}
	}
}

// komando's own window is used only where the person sees it: never over
// SSH, and on Linux and the BSDs only with a display.
func TestSignInWindowNeedsAScreenSeen(t *testing.T) {
	w := newSignInWindow(tcl)
	desktop := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	for _, c := range []struct {
		ssh, display string
		want         bool
	}{
		{"", ":0", true},
		{"", "", desktop},
		{"10.0.0.9 50000 10.0.0.5 22", ":0", false},
	} {
		t.Setenv("SSH_CONNECTION", c.ssh)
		t.Setenv("SSH_TTY", "")
		t.Setenv("DISPLAY", c.display)
		t.Setenv("WAYLAND_DISPLAY", "")
		if got := w.screenSeen(); got != c.want {
			t.Errorf("ssh %q display %q: %v, want %v", c.ssh, c.display, got, c.want)
		}
	}
}

// vpn status says which VPNs need a person to log in, also those that are
// not marked mfa (a user with no saved password), as the start decides.
func TestVpnStatusSaysWhoNeedsALogin(t *testing.T) {
	vpns := []*store.Vpn{
		{Name: "sso", Kind: "globalprotect", MFA: true},
		{Name: "typed", Kind: "openvpn", User: "ana"},
		{Name: "saved", Kind: "openvpn", User: "ana", KeyRef: "credential:ovpn"},
	}
	rows := vpnStatusRows(&store.State{}, vpns)
	for i, want := range []bool{true, true, false} {
		r := rows[i]
		if r.NeedsLogin != want || r.NeedsLogin != needsPersonLogin(vpns[i]) {
			t.Errorf("%s: needs_login %v, want %v", r.Name, r.NeedsLogin, want)
		}
		if mentions := strings.Contains(r.Detail, "komando vpn "+r.Kind+" start "+r.Name); mentions != want {
			t.Errorf("%s: detail %q", r.Name, r.Detail)
		}
	}
}

// On Linux with no display (and no SSH) nothing is opened: no xdg-open,
// no claim that the sign-in opened; the address and, for a served form,
// the port forward are given instead.
func TestSignInWithNoDisplayOpensNothing(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	for _, page := range []sslvpn.BrowserPage{{URL: "https://portal.example/saml"}, {HTML: "<form></form>"}} {
		w := &signInWindow{cl: tcl, goos: "linux", find: func() string { return "/no/such/chrome" }, open: func(context.Context, string) bool {
			t.Error("a browser was opened on a computer with no display")
			return true
		}}
		_, printed, err := signInWith(t, w, page, "globalprotectcallback:ok")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(printed, "opens in your browser") || !strings.Contains(printed, "has no display") {
			t.Errorf("%+v printed:\n%s", page, printed)
		}
		if hasForward := strings.Contains(printed, "ssh -L"); hasForward != (page.URL == "") {
			t.Errorf("%+v: port forward named %v", page, hasForward)
		}
	}
}

// With a screen but no opener that starts (none installed, or it failed),
// komando says to open the address on this computer: no "no display", no
// port forward, no claim that the sign-in opened.
func TestSignInWhenTheOpenerFailsSaysOpenItHere(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	for _, page := range []sslvpn.BrowserPage{{URL: "https://portal.example/saml"}, {HTML: "<form></form>"}} {
		w := &signInWindow{cl: tcl, goos: "linux", find: func() string { return "" }, open: func(context.Context, string) bool { return false }}
		_, printed, err := signInWith(t, w, page, "globalprotectcallback:ok")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(printed, "open the address below in a browser on this computer") ||
			strings.Contains(printed, "no display") || strings.Contains(printed, "ssh -L") || strings.Contains(printed, "opens in your browser") {
			t.Errorf("%+v printed:\n%s", page, printed)
		}
	}
}

// With a Chrome-family browser and a screen the person sees, the sign-in
// goes to komando's own window and never to the person's browser or a
// paste: here the browser cannot start, and that failure is the answer.
func TestSignInWithABrowserAndAScreenUsesTheOwnWindow(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DISPLAY", ":0")
	w := &signInWindow{cl: tcl, goos: "linux", find: func() string { return filepath.Join(t.TempDir(), "no-such-chrome") },
		open: func(context.Context, string) bool {
			t.Error("the person's browser was opened although komando's own window was possible")
			return true
		}}
	got, printed, err := signInWith(t, w, sslvpn.BrowserPage{URL: "https://portal.example/saml"}, "globalprotectcallback:ok")
	if err == nil || got != "" {
		t.Fatalf("own window with no browser to start: %q, %v", got, err)
	}
	if !strings.Contains(printed, "a browser window opens for the sign-in") || strings.Contains(printed, "Address from the last page") {
		t.Errorf("printed:\n%s", printed)
	}
}
