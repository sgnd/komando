package cli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/browserx"
	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// sslLogin logs in to a built-in SSL VPN. With a person at the terminal
// (interactive) the login may ask them: a code, or a browser sign-in.
func sslLogin(cl *call, ctx context.Context, v *store.Vpn, interactive bool) (string, error) {
	if !interactive && cl.signIn != nil {
		// a person through the app (--sign-in-to-app): the browser page and
		// the server's questions go to the app (signInApp.ask)
		w := &signInWindow{cl: cl, v: v, app: cl.signIn}
		cookie, err := sslVPNLogin(ctx, v, loginAsker(cl, interactive), cl.signIn.waiting, w.show, cl.out.Err)
		var le *sslvpn.LoginError
		if errors.As(err, &le) && le.Expired {
			// a new password is not asked through the app: the saved one
			// would go stale behind the person's back
			return "", appStops(v, "password_change", "VPN "+v.Name+"'s password has expired, and the app does not change it",
				"change it at a terminal with `komando vpn "+v.Kind+" start "+v.Name+"`, then save the new one with `komando credential password add "+cmp.Or(strings.TrimPrefix(v.KeyRef, "credential:"), "NAME")+"`")
		}
		return cookie, err
	}
	if !interactive {
		return sslVPNLogin(ctx, v, nil, nil, nil, nil)
	}
	w := newSignInWindow(cl)
	w.v = v
	defer w.close()
	return sslVPNLogin(ctx, v, loginAsker(cl, interactive), waitingNotice(cl), w.show, cl.out.Err)
}

// sslVPNLogin is the login of a built-in SSL VPN (tests replace it, to see
// what a start hands it).
var sslVPNLogin = netx.SSLVPNLogin

// signInWindow is the browser window of one VPN login. A login may sign
// in twice (the portal, then a gateway); the same window shows both, so
// the second passes on the first one's session without typing again.
type signInWindow struct {
	cl   *call      // the call it works for
	v    *store.Vpn // the VPN it signs in to (its saved user, if any)
	b    *browserx.Browser
	find func() string                              // a Chromium-family browser, "" for none (tests replace it)
	open func(ctx context.Context, url string) bool // the person's own browser; true when one was started
	goos string                                     // the system, for the display check (tests replace it)
	// paste reads the address the sign-in ended on, hidden (it carries the login)
	paste func(label string) (string, error)
	app   *signInApp // the app that shows the sign-in (--sign-in-to-app), or nil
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

// signInWait is how long a browser sign-in may take (tests shorten it).
var signInWait = 10 * time.Minute

// show shows a VPN's browser sign-in to the person at the terminal and
// returns the address it ends on (globalprotectcallback:...), which
// carries the login. With Chrome, Edge, Brave or Chromium on the computer
// and a screen the person sees, komando opens its own window and reads
// that address itself; otherwise the page opens in the person's browser
// (or they open it) and they paste the address.
func (w *signInWindow) show(ctx context.Context, p sslvpn.BrowserPage) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, signInWait)
	defer cancel()
	var back string
	var err error
	if w.app != nil {
		back, err = w.app.page(ctx, p)
		w.cl.signInWay = "app"
	} else if exe := w.find(); exe != "" && w.screenSeen() {
		back, err = w.inOwnWindow(ctx, exe, p)
		w.cl.signInWay = "window"
	} else {
		back, err = w.byPaste(ctx, p)
		w.cl.signInWay = "paste"
	}
	if err == nil && w.v != nil && w.v.User != "" && !sameVPNUser(w.v.User, sslvpn.GPCallbackUser(back)) {
		e := out.Errf(out.ExitError, "VPN_LOGIN_FAILED", "sign in as "+w.v.User+", or change the VPN's user with `komando vpn "+w.v.Kind+" edit "+w.v.Name+" --user NAME`",
			"VPN %s: the sign-in failed: it was for another user than %s", w.v.Name, w.v.User)
		e.Details = map[string]string{"reason": "wrong_user"}
		return "", e
	}
	return back, err
}

// sameVPNUser: the user a sign-in names is the VPN's saved user, ignoring
// case. When the saved user holds an @ or a \ the whole names are
// compared; otherwise the signed-in name is cut to its bare name (after
// the last \, before the first @), so CORP\ana, ana@corp.example and ana
// are all ana. A sign-in that names no user is not the saved one.
func sameVPNUser(saved, signed string) bool {
	saved, signed = strings.ToLower(saved), strings.ToLower(signed)
	if signed == "" {
		return false
	}
	if strings.ContainsAny(saved, "@\\") {
		return saved == signed
	}
	if i := strings.LastIndex(signed, "\\"); i >= 0 {
		signed = signed[i+1:]
	}
	if i := strings.Index(signed, "@"); i >= 0 {
		signed = signed[:i]
	}
	return saved == signed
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
// the terminal, the app that started komando (--sign-in-to-app), or nobody
// (nil). It is the one place that says, so every login of a VPN (the SSL
// kinds in this process, the own clients in serve) asks the same one.
func loginAsker(cl *call, interactive bool) loginq.Ask {
	switch {
	case interactive:
		return func(q loginq.Question) (string, error) { return terminalAsk(cl, q) }
	case cl.signIn != nil:
		return cl.signIn.ask
	}
	return nil
}

// terminalAsk shows a question at the terminal. It names the server that
// asks and shows the server's words apart from komando's, marked as the
// server's, so that a server's text never reads as komando's own question
// (a "Vault passphrase:" of a server is shown as that server's words). The
// last line is komando's label. A choice is a numbered list asked for its
// number or name, up to three times; a notice is asked [y/N]. It is the one
// place that turns a Question into the text of a terminal prompt.
func terminalAsk(cl *call, q loginq.Question) (string, error) {
	raw := q
	q = loginq.Clean(q, shownWords)
	// the text keeps its lines (a notice has several), each cleaned; every
	// line is shown marked as the server's, so none reads as komando's
	q.Text = serverText(raw.Text, loginq.TextLimit(q.Kind))
	q.Hidden = q.Hidden || q.Kind == loginq.Password
	switch q.Kind {
	case loginq.Choice:
		return terminalChoice(cl, q, raw.Options)
	case loginq.Notice:
		v, err := terminalRead(cl, serverWords(asker(q)+" shows a sign-in notice", q.Text)+"\nAccept the sign-in notice? [y/N]", false)
		if err != nil {
			return "", err
		}
		if a := strings.ToLower(strings.TrimSpace(v)); a == "y" || a == "yes" {
			return loginq.Accept, nil
		}
		return loginq.Decline, nil
	}
	v, err := terminalRead(cl, terminalLabel(q), q.Hidden)
	if q.Hidden && err == nil {
		// a server that repeats the answer in an error never gets it printed
		cl.out.HideMoreInErrors(v)
	}
	return v, err
}

// terminalRead reads a login's answer at the terminal (loginPrompt; tests
// replace it, as a hidden answer needs a real terminal).
var terminalRead = loginPrompt

// terminalLabel is what a password, code or text question shows: the
// server's words, when it sent some, under a line that names the server,
// then komando's label; or komando's label and who asks.
func terminalLabel(q loginq.Question) string {
	label := cmp.Or(q.Label, loginq.KindLabel(q.Kind))
	if strings.TrimSpace(q.Text) == "" {
		return label + " at " + asker(q)
	}
	return serverWords(asker(q)+" asks", q.Text) + "\n" + label
}

// serverLineWidth is the most terminal columns of a server's words on one
// line of a question: with its mark ("  | ") a line fits an 80-column
// terminal, so the terminal never wraps it and no word of the server's
// starts a line without the mark. Wide characters (CJK) count two.
const serverLineWidth = 76

// shownWords is one line of a server's words made fit to show: control,
// direction and invisible format characters dropped, and each run of
// spaces made one space, so padding cannot push words to where a terminal
// wraps them to the start of a line.
func shownWords(s string) string {
	s = strings.Map(func(r rune) rune {
		if out.InvisibleFormat(r) {
			return -1
		}
		return r
	}, term.CleanText(strings.ReplaceAll(s, "\t", " ")))
	return strings.Join(strings.Fields(s), " ")
}

// serverText is a question's text as shown: each line made fit to show
// (shownWords), cut to limit characters with "..." when it was longer (the
// breaks komando adds are not counted), then wrapped at serverLineWidth:
// komando breaks a long line, so every piece is shown with the server's
// mark.
func serverText(s string, limit int) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = shownWords(l)
	}
	text := strings.Join(lines, "\n")
	if r := []rune(text); len(r) > limit {
		text = string(r[:limit]) + "..."
	}
	var shown []string
	for _, l := range strings.Split(text, "\n") {
		shown = append(shown, wrapWords(l, serverLineWidth)...)
	}
	return strings.Join(shown, "\n")
}

// wrapWords breaks a line of words into lines of at most width terminal
// columns, between words; a word wider than width is cut into pieces.
func wrapWords(line string, width int) []string {
	var lines []string
	cur, used := "", 0
	for _, w := range strings.Fields(line) {
		for term.DisplayWidth(w) > width {
			if cur != "" {
				lines, cur, used = append(lines, cur), "", 0
			}
			head := cutColumns(w, width)
			lines, w = append(lines, head), w[len(head):]
		}
		ww := term.DisplayWidth(w)
		switch {
		case cur == "":
			cur, used = w, ww
		case used+1+ww <= width:
			cur, used = cur+" "+w, used+1+ww
		default:
			lines, cur, used = append(lines, cur), w, ww
		}
	}
	if cur != "" || len(lines) == 0 {
		lines = append(lines, cur)
	}
	return lines
}

// cutColumns is the longest start of s that takes at most n columns, and at
// least its first character.
func cutColumns(s string, n int) string {
	used := 0
	for i, r := range s {
		if used += term.DisplayWidth(string(r)); used > n && i > 0 {
			return s[:i]
		}
	}
	return s
}

// asker names who asks: the server's host, or the VPN's server.
func asker(q loginq.Question) string {
	return cmp.Or(q.Server, "the VPN's server")
}

// serverWords is lead and the server's text, each of its lines marked as
// the server's words.
func serverWords(lead, text string) string {
	var b strings.Builder
	b.WriteString(lead + ", in its own words:")
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		b.WriteString("\n  | " + l)
	}
	return b.String()
}

// terminalChoice asks for one of q's options (cleaned and cut) and returns
// the server's own option it stands for (raw, as the server sent them).
func terminalChoice(cl *call, q loginq.Question, raw []string) (string, error) {
	// each option on one line; two that look the same there cannot be told
	// apart by the person, so the list is refused
	shown := make([]string, len(q.Options))
	for i, o := range q.Options {
		if shown[i] = term.TruncateWidth(o, serverLineWidth-6); slices.Contains(shown[:i], shown[i]) {
			return "", &sslvpn.LoginError{Msg: "two of the VPN's choices look the same once shown, so komando cannot tell which is meant"}
		}
	}
	label := cmp.Or(q.Label, loginq.KindLabel(q.Kind))
	var list strings.Builder
	fmt.Fprintf(&list, "%s offers more than one %s:\n", asker(q), strings.ToLower(label))
	for i, o := range shown {
		fmt.Fprintf(&list, "  %d  %s\n", i+1, o)
	}
	question := label + " (number or name)"
	prompt := list.String() + question
	var v string
	for range 3 {
		var err error
		if v, err = terminalRead(cl, prompt, false); err != nil {
			return "", err
		}
		if i, ok := loginq.Pick(q.Options, v); ok {
			return raw[i], nil
		}
		prompt = "Not one of the choices.\n" + question
	}
	return "", &sslvpn.LoginError{Msg: fmt.Sprintf("%q is not one of the VPN's choices (%s)", term.CleanText(strings.TrimSpace(v)), strings.Join(q.Options, ", "))}
}

// waitingNotice is what a person is told when the VPN's server keeps the last
// answer: a push approval looks like this from the client.
func waitingNotice(cl *call) func() {
	return func() {
		sayLine(cl, "komando: waiting for the VPN's server; if it sent an approval to your phone, approve it there.")
	}
}

// signInApp is the channel of a VPN sign-in handed to the desktop app that
// started komando (--sign-in-to-app): one end of a stream socketpair on fd
// 3. komando writes one JSON line per message (a sign-in page, a question
// of the VPN's server, "the server holds the answer") and reads one line
// back for a page or a question. komando's own secrets (a saved password,
// the vault's passphrase, a session cookie) never travel on it, and stdin
// is not read.
type signInApp struct {
	conn net.Conn
	r    *bufio.Reader
	vpn  string
	kind string
	ctx  context.Context // the command's: Ctrl-C ends a wait for an answer
	hide func(string)    // hides an answer typed hidden in this command's output

	steps loginq.Steps // the server steps and the questions of each; only the asking goroutine uses it

	mu       sync.Mutex // one writer: a page or a question here, a waiting message from a timer
	waitOK   bool       // an answer was the last thing taken: one waiting message may follow
	waitHost string     // the host that holds that answer
	asked    []string   // the kinds of the questions the app answered, in order (the audit)
}

// appAnswerWait is how long the app may take to answer one question (tests
// shorten it).
var appAnswerWait = 5 * time.Minute

// signInPage is one page komando hands to the app.
type signInPage struct {
	Type         string `json:"type"`    // "page"
	SignIn       string `json:"sign_in"` // what signs in: "vpn"
	VPN          string `json:"vpn"`
	Step         int    `json:"step"`
	Server       string `json:"server,omitempty"` // the VPN's host the sign-in is for
	URL          string `json:"url,omitempty"`    // an https address to load, or
	HTML         string `json:"html,omitempty"`   // a page to load with no base address (a portal's SAML form)
	AnswerPrefix string `json:"answer_prefix"`    // the address the sign-in ends on starts with it
}

// signInAppFD is the descriptor of the app's channel, signInAppGOOS the
// system (tests replace both).
var (
	signInAppFD   = netx.AppChannelFD
	signInAppGOOS = runtime.GOOS
)

// signInAnswerMax is the longest answer line, signInWriteWait how long a
// page may wait for the app to take it (tests shorten it).
const signInAnswerMax = 64 << 10

var signInWriteWait = 10 * time.Second

// signInAppAllowed says why --sign-in-to-app cannot be used for v, before
// anything is sent or connected (also in a dry run): an AI agent's caller
// (the same check as every agent stop; the boundary is the person, who
// sees a sign-in they did not start), a kind whose login asks nothing, a
// system without the app, an SSL VPN that signs in through openconnect (it
// asks its questions at a terminal, as text komando does not read), and a
// person at a terminal.
func signInAppAllowed(cl *call, v *store.Vpn) error {
	switch {
	case cl.isAgent():
		return loginRequiredBecause(v, "agent")
	case !slices.Contains(capability.SignInToAppKinds, v.Kind):
		return out.Errf(out.ExitUsage, "USAGE", "run `komando vpn "+v.Kind+" start "+v.Name+"` without it",
			"--sign-in-to-app is for VPNs whose login asks a person (%s), and %s is a %s VPN", strings.Join(capability.SignInToAppKinds, ", "), v.Name, v.Kind)
	case signInAppGOOS != "darwin":
		return out.Errf(out.ExitUsage, "USAGE", "run `komando vpn "+v.Kind+" start "+v.Name+"` without it",
			"--sign-in-to-app is for the desktop app on macOS")
	case netx.Kinds[v.Kind].Protocol != "" && !netx.BuiltinSSLFor(v):
		return out.Errf(out.ExitUsage, "USAGE", "connect it in a terminal: `komando vpn "+v.Kind+" start "+v.Name+"`; KOMANDO_EXPERIMENTAL_VPN="+v.Kind+" chooses komando's own client, for the terminal and the app alike",
			"VPN %s signs in through openconnect, which asks its questions at a terminal, so the app cannot show its sign-in", v.Name)
	case cl.terminal:
		return out.Errf(out.ExitUsage, "USAGE", "at a terminal, run `komando vpn "+v.Kind+" start "+v.Name+"` without it",
			"--sign-in-to-app is for the desktop app, not for a terminal")
	}
	return nil
}

// withSignInToApp gives vpn start its --sign-in-to-app flag (the table
// offers it for globalprotect).
func withSignInToApp(c *cobra.Command) *cobra.Command {
	c.Flags().Bool("sign-in-to-app", false, capability.SignInToAppOpt.Help)
	return c
}

// signInToAppAsked reads --sign-in-to-app of a start and checks that it
// may be used for v, before anything else, also in a dry run.
func signInToAppAsked(cl *call, cmd *cobra.Command, v *store.Vpn) (bool, error) {
	if on, _ := cmd.Flags().GetBool("sign-in-to-app"); !on {
		return false, nil
	}
	return true, signInAppAllowed(cl, v)
}

// useSignInApp opens the app's channel for this command's start when
// viaApp, and makes the call a person through the app; done ends both.
func useSignInApp(cl *call, ctx context.Context, v *store.Vpn, viaApp bool) (func(), error) {
	if !viaApp {
		return func() {}, nil
	}
	app, err := openSignInApp(v)
	if err != nil {
		return func() {}, err
	}
	app.ctx, app.hide = ctx, func(s string) { cl.out.HideMoreInErrors(s) }
	cl.signIn = app
	return func() { cl.signIn = nil; app.close() }, nil
}

// openSignInApp takes the app's channel for v's sign-in.
func openSignInApp(v *store.Vpn) (*signInApp, error) {
	c, err := netx.AppChannel(signInAppFD)
	if err != nil {
		return nil, out.Errf(out.ExitUsage, "USAGE", "the desktop app passes one end of a stream socketpair as descriptor 3",
			"--sign-in-to-app needs the app's channel: descriptor %d is %s", signInAppFD, err)
	}
	return &signInApp{conn: c, r: bufio.NewReaderSize(c, 4096), vpn: v.Name, kind: v.Kind, ctx: context.Background(), hide: func(string) {}}, nil
}

func (a *signInApp) close() { _ = a.conn.Close() }

// page hands p to the app and returns the address the sign-in ended on.
// Every failure of the channel cancels the sign-in (VPN_LOGIN_FAILED):
// a line sent before the page, the app not taking the page in time, the
// channel's end (also in the middle of a line), no answer in time, and an
// answer that is not a GlobalProtect login. Nothing is tried again.
func (a *signInApp) page(ctx context.Context, p sslvpn.BrowserPage) (string, error) {
	server := shownWords(p.Server)
	step, ok := a.steps.Of(server, true)
	if !ok {
		return "", &sslvpn.LoginError{Msg: "the VPN asked for a third sign-in"}
	}
	if p.URL != "" && !strings.HasPrefix(p.URL, "https://") {
		return "", &sslvpn.LoginError{Msg: "the VPN's sign-in page is not an https address"}
	}
	if f := a.early(); f != nil {
		return "", a.cancelled(f)
	}
	if !a.send(signInPage{Type: "page", SignIn: "vpn", VPN: a.vpn, Step: step, Server: server, URL: p.URL, HTML: p.HTML, AnswerPrefix: sslvpn.GPCallback}) {
		return "", a.cancelled(&loginq.Fault{Why: "the app did not take the sign-in page", Reason: "not_taken"})
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = a.conn.SetReadDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = a.conn.SetReadDeadline(time.Now()) })
	defer stop()
	line, f := loginq.ReadAppLine(a.r, signInAnswerMax, "the sign-in was not finished within "+humanAge(signInWait))
	if f == nil && (!strings.HasPrefix(line, sslvpn.GPCallback) || !sslvpn.GPCallbackOK(line)) {
		f = &loginq.Fault{Why: "the app's answer is not a GlobalProtect login", Reason: "bad_answer"}
	}
	if f != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			f = &loginq.Fault{Why: "the command was stopped", Reason: "stopped"} // Ctrl-C, not the sign-in's time
		}
		return "", a.cancelled(f)
	}
	return line, nil
}

// ask puts a question of the VPN's server to the app (loginq.AppQuestion)
// and returns what the login takes for its answer (loginq.AppAnswer). Every
// failure ends the login (VPN_LOGIN_FAILED, with its reason): a question
// komando cannot show as one clear question, one past loginq.AppRounds or
// from a third server, a line before the question, the app not taking it,
// the channel's end, no answer in appAnswerWait, an answer too long or with
// a control character, a choice not among the options sent, a declined
// notice. Nothing is asked again.
func (a *signInApp) ask(q loginq.Question) (string, error) {
	shown := loginq.AppShown(q, shownWords)
	if f := loginq.AppAskable(q, shown); f != nil {
		return "", a.cancelled(f)
	}
	step, ok := a.steps.Of(shown.Server, false)
	if !ok {
		return "", a.cancelled(&loginq.Fault{Why: "the VPN asked from a third server", Reason: "bad_answer"})
	}
	round, ok := a.steps.Round()
	if !ok {
		return "", a.cancelled(&loginq.Fault{Why: "the VPN asked too many questions", Reason: "bad_answer"})
	}
	if f := a.early(); f != nil {
		return "", a.cancelled(f)
	}
	if !a.send(loginq.AppQuestion{Type: "question", VPN: a.vpn, Step: step, Round: round, Kind: string(shown.Kind),
		Server: shown.Server, Text: shown.Text, Label: shown.Label, Hidden: shown.Hidden, Options: shown.Options}) {
		return "", a.cancelled(&loginq.Fault{Why: "the app did not take the question", Reason: "not_taken"})
	}
	_ = a.conn.SetReadDeadline(time.Now().Add(appAnswerWait))
	stop := context.AfterFunc(a.ctx, func() { _ = a.conn.SetReadDeadline(time.Now()) })
	line, f := loginq.ReadAppLine(a.r, loginq.AppAnswerMax, "no answer came within "+humanAge(appAnswerWait))
	stop()
	_ = a.conn.SetReadDeadline(time.Time{})
	if f != nil && a.ctx.Err() != nil {
		f = &loginq.Fault{Why: "the command was stopped", Reason: "stopped"}
	}
	answer := line
	if f == nil {
		answer, f = loginq.AppAnswer(q, shown, line)
	}
	if f != nil {
		return "", a.cancelled(f)
	}
	if shown.Hidden {
		a.hide(answer) // a server that repeats it in an error never gets it printed
	}
	a.mu.Lock()
	a.waitOK, a.waitHost = true, shown.Server
	a.asked = append(a.asked, string(q.Kind))
	a.mu.Unlock()
	return answer, nil
}

// send writes one message line; false when the app did not take it in
// signInWriteWait or the channel ended. A waiting message no longer
// belongs once something else is sent.
func (a *signInApp) send(msg any) bool {
	b, err := json.Marshal(msg)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waitOK = false
	_ = a.conn.SetWriteDeadline(time.Now().Add(signInWriteWait))
	_, err = a.conn.Write(append(b, '\n'))
	return err == nil
}

// waiting tells the app, once per answer, that the server holds it
// (loginq.AppWaiting). It runs on a timer's goroutine, so it reads only what
// a.mu guards. A waiting that comes after the next question or page went out
// is dropped.
func (a *signInApp) waiting() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.waitOK {
		return
	}
	a.waitOK = false
	b, _ := json.Marshal(loginq.AppWaiting{Type: "waiting", VPN: a.vpn, Server: a.waitHost})
	_ = a.conn.SetWriteDeadline(time.Now().Add(signInWriteWait))
	_, _ = a.conn.Write(append(b, '\n')) // an app that is gone shows at the next read
}

// early says why the channel cannot take a page or a question now: a line
// already sent (it cannot belong to it) or the channel's end. nil when it
// is quiet.
func (a *signInApp) early() *loginq.Fault {
	if a.r.Buffered() > 0 {
		return &loginq.Fault{Why: "the app sent a line before komando asked", Reason: "bad_answer"}
	}
	// a deadline already past fails before the read is tried: give the
	// read a moment, which a line already there needs none of
	_ = a.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := a.r.Peek(1)
	_ = a.conn.SetReadDeadline(time.Time{})
	switch {
	case err == nil:
		return &loginq.Fault{Why: "the app sent a line before komando asked", Reason: "bad_answer"}
	case errors.Is(err, io.EOF):
		return &loginq.Fault{Why: "the app closed the sign-in", Reason: "closed"}
	}
	return nil
}

// cancelled is VPN_LOGIN_FAILED for f, with its reason, the fixed word an
// app reads: closed (the channel's end, also in the middle of a line),
// timeout (no answer in time), not_taken (the app did not take a message in
// signInWriteWait), bad_answer (a line before its page or question, too
// long, a control character, not a GlobalProtect login, not one of a
// choice's options, a question too many), bad_server_choice (what komando
// cannot show the app as one clear question), declined (a declined notice),
// stopped (the command was stopped); wrong_user comes from
// signInWindow.show.
func (a *signInApp) cancelled(f *loginq.Fault) error {
	return netx.LoginFailed(&store.Vpn{Name: a.vpn, Kind: a.kind}, f.Reason, f.Why,
		"start it again from the app, or run `komando vpn "+a.kind+" start "+a.vpn+"` at a terminal")
}

// appStops is VPN_LOGIN_REQUIRED of a start through the app that the app
// cannot finish (a password to change), with reason in its details: the
// person goes on at a terminal.
func appStops(v *store.Vpn, reason, msg, hint string) error {
	e := toErr(loginRequiredBecause(v, reason))
	e.Message, e.Hint = msg, hint
	return e
}

// loginRequiredBecause is VPN_LOGIN_REQUIRED with its reason in the
// details, so an app can tell the cases apart without reading the text:
// agent (an AI agent's caller), no_terminal (nobody at a terminal and no
// app), password_change (the server asks for a new password, which the
// app does not change).
func loginRequiredBecause(v *store.Vpn, reason string) error {
	e := toErr(netx.LoginRequired(v))
	e.Details = map[string]string{"reason": reason}
	return e
}
