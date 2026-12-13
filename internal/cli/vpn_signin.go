package cli

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/sgnd/komando/internal/browserx"
	"github.com/sgnd/komando/internal/cli/kit/term"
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
	return netx.SSLVPNLogin(ctx, v, func(label string, secret bool) (string, error) { return loginPrompt(cl, label, secret) }, w.show, cl.out.Err)
}

// signInWindow is the browser window of one VPN login. A login may sign
// in twice (the portal, then a gateway); the same window shows both, so
// the second passes on the first one's session without typing again.
type signInWindow struct {
	cl   *call // the call it works for
	b    *browserx.Browser
	find func() string                              // a Chromium-family browser, "" for none (tests replace it)
	open func(ctx context.Context, url string) bool // the person's own browser; true when one was started
	// paste reads the address the sign-in ended on, hidden (it carries the login)
	paste func(label string) (string, error)
}

func newSignInWindow(cl *call) *signInWindow {
	return &signInWindow{cl: cl, find: browserx.Find, open: openBrowserStarted,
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
	opened := !w.remote() && w.open(ctx, target)
	msg := "komando: open the address below in a browser on this computer to sign in."
	if opened {
		msg = "komando: the sign-in opens in your browser."
	}
	if w.remote() && p.URL == "" {
		msg += "\n  You are connected over SSH and the address is on this computer: forward its port first\n" +
			"  (ssh -L PORT:127.0.0.1:PORT to here, PORT as in the address), then open it on yours."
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
	switch runtime.GOOS {
	case "darwin", "windows":
		return true
	}
	return w.cl.getenv("DISPLAY") != "" || w.cl.getenv("WAYLAND_DISPLAY") != ""
}
