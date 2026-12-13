package cli

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sgnd/komando/internal/browserx"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// sslLogin logs in to a built-in SSL VPN. With a person at the terminal
// (interactive) the login may ask them: a code, or a browser sign-in.
func sslLogin(cl *call, ctx context.Context, v *store.Vpn, interactive bool) (string, error) {
	if !interactive {
		return netx.SSLVPNLogin(ctx, v, nil, nil, nil)
	}
	w := newSignInWindow(cl)
	defer w.close()
	return netx.SSLVPNLogin(ctx, v, loginAsker(cl, interactive), w.show, cl.out.Err)
}

// signInWindow is the browser window of one VPN login. A login may sign
// in twice (the portal, then a gateway); the same window shows both, so
// the second passes on the first one's session without typing again.
type signInWindow struct {
	cl   *call // the call it works for
	b    *browserx.Browser
	find func() string                              // a Chromium-family browser, "" for none (tests replace it)
	open func(ctx context.Context, url string) bool // the person's own browser; true when one was started
	goos string                                     // the system, for the display check (tests replace it)
	// paste reads the address the sign-in ended on, hidden (it carries the login)
	paste func(label string) (string, error)
}

func newSignInWindow(cl *call) *signInWindow {
	return &signInWindow{cl: cl, goos: runtime.GOOS, find: browserx.Find, open: openBrowserStarted,
		paste: func(label string) (string, error) { return loginSecret(cl, label) }}
}

func (w *signInWindow) close() {
	if w.b != nil {
		w.b.Close()
	}
}

// signInWait is how long a browser sign-in may take.
const signInWait = 10 * time.Minute

// show shows a VPN's browser sign-in to the person at the terminal and
// returns the address it ends on (globalprotectcallback:...), which
// carries the login. With Chrome, Edge, Brave or Chromium on the computer
// and a screen the person sees, komando opens its own window and reads
// that address itself; otherwise the page opens in the person's browser
// (or they open it) and they paste the address.
func (w *signInWindow) show(ctx context.Context, p sslvpn.BrowserPage) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, signInWait)
	defer cancel()
	if exe := w.find(); exe != "" && w.screenSeen() {
		return w.inOwnWindow(ctx, exe, p)
	}
	return w.byPaste(ctx, p)
}

// inOwnWindow is the sign-in in a browser window komando opened, which
// reads the answer by itself.
func (w *signInWindow) inOwnWindow(ctx context.Context, exe string, p sslvpn.BrowserPage) (string, error) {
	if w.b == nil {
		sayLine(w.cl, "komando: a browser window opens for the sign-in. Finish it there (password, one-time code); the window closes by itself.")
		var err error
		if w.b, err = browserx.Open(exe); err != nil {
			return "", err
		}
	}
	back, err := w.b.SignIn(ctx, browserx.Page{URL: p.URL, HTML: p.HTML}, sslvpn.GPCallback, sslvpn.GPCallbackOK)
	var st *browserx.Stopped
	if errors.As(err, &st) && (errors.Is(err, browserx.ErrClosed) || errors.Is(err, context.DeadlineExceeded)) {
		why := st.Err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			why = "the sign-in was not finished within " + humanAge(signInWait)
		}
		if st.At != "" {
			why += "; the window was at " + st.At
		}
		return "", &sslvpn.LoginError{Msg: why}
	}
	return back, err
}

// byPaste is the sign-in in the person's own browser: the page's address,
// or, for a page that is a form (a portal that signs in with a SAML POST),
// an address on 127.0.0.1 that serves the form once. The person pastes the
// address the sign-in ends on.
func (w *signInWindow) byPaste(ctx context.Context, p sslvpn.BrowserPage) (string, error) {
	target := p.URL
	if target == "" {
		f, err := serveSignInForm(p.HTML)
		if err != nil {
			return "", err
		}
		defer f.close()
		target = f.url
	}
	// open nothing on a screen the person does not see (over SSH, or no display)
	seen := w.screenSeen()
	opened := seen && w.open(ctx, target)
	var msg string
	switch {
	case opened:
		msg = "komando: the sign-in opens in your browser."
	case seen: // a screen, but no opener started (none installed, or it failed)
		msg = "komando: open the address below in a browser on this computer."
	case w.remote():
		msg = "komando: open the address below in your own browser, on the computer you are working at."
	default:
		msg = "komando: this computer has no display: open the address below in a browser on one that has."
	}
	if !seen && p.URL == "" { // the form's address is on a computer the person is not at
		msg += "\n  The address is on this computer: forward its port first\n" +
			"  (ssh -L PORT:127.0.0.1:PORT to this computer, PORT as in the address), then open it."
	}
	fmt.Fprintln(w.cl.out.Err, msg+"\n"+
		"  komando can read the result by itself only from a Chrome, Edge, Brave or\n"+
		"  Chromium window it opens on this screen. When the sign-in is done, the last\n"+
		"  page has a link or button that opens GlobalProtect. Copy that link's address\n"+
		"  (it starts with "+sslvpn.GPCallback+") and paste it here.")
	fmt.Fprintln(w.cl.out.Err, "komando: sign in at "+term.CleanText(target))
	return w.paste("Address from the last page: ")
}

// remote: the person is connected over SSH, so a window on this computer's
// screen is not theirs to see.
func (w *signInWindow) remote() bool {
	return w.cl.getenv("SSH_CONNECTION") != "" || w.cl.getenv("SSH_TTY") != ""
}

// screenSeen: a window komando opens is on a screen the person sees. Not
// over SSH, and on Linux and the BSDs only with a display to draw on.
func (w *signInWindow) screenSeen() bool {
	if w.remote() {
		return false
	}
	switch w.goos {
	case "darwin", "windows":
		return true
	}
	return w.cl.getenv("DISPLAY") != "" || w.cl.getenv("WAYLAND_DISPLAY") != ""
}

// signInForm serves a sign-in page that is a form (a portal that answers
// with a SAML POST, which no address can start) to the person's own
// browser: on 127.0.0.1, at a path no other page can guess, once.
type signInForm struct {
	srv *http.Server
	url string
}

// signInFormCSP makes the served form's page an opaque origin (no
// allow-same-origin), keeping what a sign-in form needs: its script (an
// auto-submit), the form, and leaving the page for the provider's.
const signInFormCSP = "sandbox allow-scripts allow-forms allow-top-navigation"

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
			http.Error(w, "Nothing here. Open the sign-in address komando printed.", http.StatusNotFound)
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
		// an origin of its own that is no one's (opaque): the portal's page
		// may run its script and send its form, but cannot read or set the
		// cookies of another service on 127.0.0.1, and its requests do not
		// count as that service's own site
		w.Header().Set("Content-Security-Policy", signInFormCSP)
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

// loginAsker is who answers a login's questions in this call: the person at
// the terminal, or nil when nobody is there. It is the one place that says,
// so every login of a VPN (the SSL kinds in this process, the own clients in
// serve) asks the same one.
func loginAsker(cl *call, interactive bool) loginq.Ask {
	if !interactive {
		return nil
	}
	return func(q loginq.Question) (string, error) { return terminalAsk(cl, q) }
}

// terminalAsk shows a question at the terminal in the words a login question
// has always had: the server's text when it gave one, else komando's own, the
// last line ending in ": ". A choice is a numbered list asked for its number
// or name, up to three times; a notice is asked [y/N]. It is the one place
// that turns a Question into the text of a terminal prompt.
func terminalAsk(cl *call, q loginq.Question) (string, error) {
	switch q.Kind {
	case loginq.Choice:
		return terminalChoice(cl, q)
	case loginq.Notice:
		v, err := loginPrompt(cl, strings.TrimSpace(q.Text)+"\nAccept the sign-in notice? [y/N]", false)
		if err != nil {
			return "", err
		}
		if a := strings.ToLower(strings.TrimSpace(v)); a == "y" || a == "yes" {
			return loginq.Accept, nil
		}
		return loginq.Decline, nil
	}
	return loginPrompt(cl, cmp.Or(q.Text, q.Label), q.Hidden)
}

func terminalChoice(cl *call, q loginq.Question) (string, error) {
	var list strings.Builder
	fmt.Fprintf(&list, "The VPN offers more than one %s:\n", strings.ToLower(q.Label))
	for i, o := range q.Options {
		fmt.Fprintf(&list, "  %d  %s\n", i+1, o)
	}
	question := q.Label + " (number or name)"
	label := list.String() + question
	var v string
	for range 3 {
		var err error
		if v, err = loginPrompt(cl, label, false); err != nil {
			return "", err
		}
		if c, ok := loginq.Pick(q.Options, v); ok {
			return c, nil
		}
		label = "Not one of the choices.\n" + question
	}
	return "", &sslvpn.LoginError{Msg: fmt.Sprintf("%q is not one of the VPN's choices (%s)", strings.TrimSpace(v), strings.Join(q.Options, ", "))}
}

// waitingNotice is what a person is told when the VPN's server keeps the last
// answer: a push approval looks like this from the client.
func waitingNotice(cl *call) func() {
	return func() {
		sayLine(cl, "komando: waiting for the VPN's server; if it sent an approval to your phone, approve it there.")
	}
}
