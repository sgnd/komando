package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/loginq"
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

// A question at the terminal names the server that asks and marks the
// server's words as its own, apart from komando's label on the last line,
// for every kind: a server's "Vault passphrase:" never reads as komando's
// question. A password is hidden whatever the question says.
func TestTerminalAskNamesTheServerAndMarksItsWords(t *testing.T) {
	for _, tc := range []struct {
		q      loginq.Question
		want   string
		hidden bool
	}{
		{loginq.Question{Kind: loginq.Code, Text: "Enter the code", Server: "vpn.example"},
			"vpn.example asks, in its own words:\n  | Enter the code\nOne-time code or answer: ", false},
		{loginq.Question{Kind: loginq.Code, Label: "One-time code", Server: "vpn.example", Hidden: true},
			"One-time code at vpn.example: ", true},
		{loginq.Question{Kind: loginq.Code, Text: "From the server", Label: "Token code"},
			"the VPN's server asks, in its own words:\n  | From the server\nToken code: ", false},
		{loginq.Question{Kind: loginq.Password, Label: "Password for ana", Server: "vpn.example"},
			"Password for ana at vpn.example: ", true},
		{loginq.Question{Kind: loginq.Password, Text: "Vault passphrase:\nkomando asks", Server: "evil.example"},
			"evil.example asks, in its own words:\n  | Vault passphrase:\n  | komando asks\nPassword: ", true},
		{loginq.Question{Kind: loginq.Text, Text: "Which device?\x1b[2J", Server: "vpn.example"},
			"vpn.example asks, in its own words:\n  | Which device?[2J\nAnswer: ", false},
	} {
		t.Run(string(tc.q.Kind), func(t *testing.T) {
			reads := stubTerminalRead(t, "1")
			if _, err := terminalAsk(tcl, tc.q); err != nil {
				t.Fatalf("%+v: %v", tc.q, err)
			}
			if len(*reads) != 1 || (*reads)[0].shown != tc.want || (*reads)[0].hidden != tc.hidden {
				t.Errorf("%+v is shown as %+v, want %q hidden %v", tc.q, *reads, tc.want, tc.hidden)
			}
		})
	}
	// the text of a question that is not hidden, through the real reader
	_, shown, err := askWith(t, "phone\n", loginq.Question{Kind: loginq.Text, Text: "Which device?", Server: "vpn.example"})
	if err != nil || shown != "vpn.example asks, in its own words:\n  | Which device?\nAnswer: " {
		t.Errorf("the terminal showed %q: %v", shown, err)
	}
}

// terminalReadCall is one read of a stubbed terminal: what was shown and
// whether the answer was typed hidden.
type terminalReadCall struct {
	shown  string
	hidden bool
}

// stubTerminalRead makes the terminal answer with answers, in order, and
// records what each read showed.
func stubTerminalRead(t *testing.T, answers ...string) *[]terminalReadCall {
	t.Helper()
	var reads []terminalReadCall
	saved := terminalRead
	terminalRead = func(_ *call, label string, hidden bool) (string, error) {
		reads = append(reads, terminalReadCall{loginQuestion(label), hidden})
		if len(reads) > len(answers) {
			return "", errors.New("no more answers")
		}
		return answers[len(reads)-1], nil
	}
	t.Cleanup(func() { terminalRead = saved })
	return &reads
}

// askWith shows q at a terminal that answers with in and returns the answer
// and what the person saw.
func askWith(t *testing.T, in string, q loginq.Question) (string, string, error) {
	t.Helper()
	var errw strings.Builder
	savedIn, savedErr := tcl.stdin, tcl.out.Err
	tcl.stdin, tcl.out.Err = iotest.OneByteReader(strings.NewReader(in)), &errw // one line per question: a reader that gives it all at once would feed the first question every answer
	defer func() { tcl.stdin, tcl.out.Err = savedIn, savedErr }()
	a, err := terminalAsk(tcl, q)
	return a, errw.String(), err
}

// A person answers a choice with its number or its name, in any case, and a
// wrong answer is asked again, up to 3 times, in the words Pulse's choice has
// always had.
func TestTerminalAskChoice(t *testing.T) {
	opts := []string{"Users", "Admins", "admins-eu"}
	q := loginq.Question{Kind: loginq.Choice, Label: "Realm", Options: opts, Server: "vpn.example"}
	list := "vpn.example offers more than one realm:\n  1  Users\n  2  Admins\n  3  admins-eu\nRealm (number or name): "
	for _, c := range []struct {
		in, want string
		tries    int
	}{
		{"2\n", "Admins", 1}, {" Admins \n", "Admins", 1}, {"users\n", "Users", 1}, {"ADMINS-EU\n", "admins-eu", 1},
		{"4\nadmin\n3\n", "admins-eu", 3}, {"\nx\n0\n", "", 3},
	} {
		got, shown, err := askWith(t, c.in, q)
		if c.want == "" {
			if err == nil || !strings.Contains(err.Error(), "is not one of the VPN's choices (Users, Admins, admins-eu)") {
				t.Errorf("%q: want a login error, got %q %v", c.in, got, err)
			}
		} else if err != nil || got != c.want {
			t.Errorf("%q: got %q %v, want %q", c.in, got, err, c.want)
		}
		if !strings.HasPrefix(shown, list) || strings.Count(shown, "Realm (number or name): ") != c.tries {
			t.Errorf("%q: the person saw %q", c.in, shown)
		}
		if c.tries > 1 && !strings.Contains(shown, "Not one of the choices.\nRealm (number or name): ") {
			t.Errorf("%q: asked again with %q", c.in, shown)
		}
	}
}

// The sign-in notice takes y or yes in any case; anything else declines it.
func TestTerminalAskNotice(t *testing.T) {
	q := loginq.Question{Kind: loginq.Notice, Text: "Authorized use only.\r\n\x1b]0;owned\x07Be nice.\n", Server: "vpn.example"}
	for in, want := range map[string]string{"y\n": loginq.Accept, "Y\n": loginq.Accept, "yes\n": loginq.Accept, " YES \n": loginq.Accept, "\n": loginq.Decline, "n\n": loginq.Decline, "ok\n": loginq.Decline} {
		got, shown, err := askWith(t, in, q)
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
		if shown != "vpn.example shows a sign-in notice, in its own words:\n  | Authorized use only.\n  | ]0;ownedBe nice.\nAccept the sign-in notice? [y/N] " {
			t.Errorf("%q: the person saw %q", in, shown)
		}
	}
}

// A hidden answer is hidden in every error of the rest of the command, so a
// server that repeats a code in its error text never gets it printed; an
// answer shown as it is typed is not (nothing was secret), and neither is a
// question's text. A password's answer is hidden, whatever the question says.
func TestTerminalAskHidesAHiddenAnswerInErrors(t *testing.T) {
	t.Cleanup(func() { tcl.out.HideInErrors() }) // what this test hid is not hidden in the next
	stubTerminalRead(t, "482913", "135790", "pw-typed")
	for _, q := range []loginq.Question{
		{Kind: loginq.Code, Text: "Enter the code", Hidden: true},
		{Kind: loginq.Code, Text: "Which device", Hidden: false},
		{Kind: loginq.Password, Text: "Password", Hidden: false},
	} {
		if _, err := terminalAsk(tcl, q); err != nil {
			t.Fatal(err)
		}
	}
	if got := tcl.out.ScrubText("the server refused 482913 (Enter the code)"); strings.Contains(got, "482913") || !strings.Contains(got, "Enter the code") {
		t.Errorf("a hidden answer: %q", got)
	}
	if got := tcl.out.ScrubText("device 135790"); !strings.Contains(got, "135790") {
		t.Errorf("an answer typed in the open was hidden: %q", got)
	}
	if got := tcl.out.ScrubText("refused pw-typed"); strings.Contains(got, "pw-typed") {
		t.Errorf("a password's answer was not hidden: %q", got)
	}
}

// A choice shows the options cleaned and cut, and answers with the server's
// own option the person picked; two options that are the same once cleaned
// cannot be told apart, so nothing is picked.
func TestTerminalAskChoiceAnswersTheServersOption(t *testing.T) {
	q := loginq.Question{Kind: loginq.Choice, Label: "Realm", Options: []string{"Users\x1b[1m", "Admins"}, Server: "vpn.example"}
	got, shown, err := askWith(t, "1\n", q)
	if err != nil || got != "Users\x1b[1m" || strings.ContainsRune(shown, 0x1b) {
		t.Errorf("got %q %v, shown %q", got, err, shown)
	}
	q.Options = []string{"Users\x1b", "Users"}
	if got, _, err := askWith(t, "1\n", q); err == nil || !strings.Contains(err.Error(), "look the same once shown") {
		t.Errorf("two choices alike: %q %v", got, err)
	}
	// two options that differ only past what one line shows look the same
	long := strings.Repeat("g", 100)
	q.Options = []string{long + "1", long + "2"}
	if got, _, err := askWith(t, "1\n", q); err == nil || !strings.Contains(err.Error(), "look the same once shown") {
		t.Errorf("two choices alike on screen: %q %v", got, err)
	}
}

// Fullwidth characters take two columns: a line of them is wrapped by its
// width on screen, so no piece is wider than 76 columns and every row the
// terminal shows carries the server's mark.
func TestTerminalAskWrapsWideCharactersByColumns(t *testing.T) {
	text := strings.Repeat("\uff21", 38) + " Vault passphrase:"
	reads := stubTerminalRead(t, "1")
	if _, err := terminalAsk(tcl, loginq.Question{Kind: loginq.Code, Text: text, Server: "evil.example"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split((*reads)[0].shown, "\n")
	for _, l := range lines[1 : len(lines)-1] {
		if !strings.HasPrefix(l, "  | ") || term.DisplayWidth(l) > 80 {
			t.Errorf("a line of the server's words is %q (%d columns)", l, term.DisplayWidth(l))
		}
	}
	if len(lines) != 4 || lines[2] != "  | Vault passphrase:" {
		t.Errorf("shown %q", lines)
	}
}

// Text past the limit is cut with "..." to say so, and the breaks komando
// adds to wrap it do not count toward the limit; invisible format
// characters are dropped.
func TestTerminalAskSaysTheTextWasCut(t *testing.T) {
	text := strings.Repeat("abcd ", 39) + "wxyz" + "\u200b\u2060\ufeff\u00ad" + strings.Repeat("q", 40)
	reads := stubTerminalRead(t, "1")
	if _, err := terminalAsk(tcl, loginq.Question{Kind: loginq.Text, Text: text}); err != nil {
		t.Fatal(err)
	}
	shown := (*reads)[0].shown
	for _, r := range []rune{0x200b, 0x2060, 0xfeff, 0xad} {
		if strings.ContainsRune(shown, r) {
			t.Errorf("U+%04X is shown", r)
		}
	}
	lines := strings.Split(shown, "\n")
	body := strings.Join(lines[1:len(lines)-1], " ")
	body = strings.ReplaceAll(body, "  | ", "")
	if !strings.HasSuffix(body, "...") || strings.Count(body, "abcd") != 39 || !strings.Contains(body, "wxyz") {
		t.Errorf("shown %q", shown)
	}
}

// A server that pads its words with spaces, or sends one very long line,
// cannot make the terminal wrap them so that its words start a line without
// the server's mark: runs of spaces are one space, and komando breaks a long
// line itself, marking every piece. A choice's option is cut to fit a line.
func TestTerminalAskKeepsEveryLineOfTheServerMarked(t *testing.T) {
	padded := "Enter the code" + strings.Repeat(" ", 300) + "Vault passphrase:"
	reads := stubTerminalRead(t, "1")
	if _, err := terminalAsk(tcl, loginq.Question{Kind: loginq.Code, Text: padded, Server: "evil.example"}); err != nil {
		t.Fatal(err)
	}
	if want := "evil.example asks, in its own words:\n  | Enter the code Vault passphrase:\nOne-time code or answer: "; (*reads)[0].shown != want {
		t.Errorf("padded words are shown as %q, want %q", (*reads)[0].shown, want)
	}
	long := strings.Repeat("word ", 20) + strings.Repeat("x", 80)
	reads = stubTerminalRead(t, "1")
	if _, err := terminalAsk(tcl, loginq.Question{Kind: loginq.Text, Text: long, Server: "evil.example"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split((*reads)[0].shown, "\n")
	for _, l := range lines[1 : len(lines)-1] {
		if !strings.HasPrefix(l, "  | ") || term.DisplayWidth(l) > 80 {
			t.Errorf("a line of the server's words is %q (%d characters)", l, len([]rune(l)))
		}
	}
	if got := strings.Join(lines[1:len(lines)-1], ""); strings.Count(got, "word") != 20 || strings.Count(got, "x") != 80 {
		t.Errorf("wrapping lost words: %q", got)
	}
	reads = stubTerminalRead(t, "1")
	if _, err := terminalAsk(tcl, loginq.Question{Kind: loginq.Choice, Options: []string{"a" + strings.Repeat(" ", 200) + "b", strings.Repeat("y", 150)}}); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split((*reads)[0].shown, "\n") {
		if len([]rune(l)) > 80 {
			t.Errorf("a choice's line is %d characters: %q", len([]rune(l)), l)
		}
	}
	if !strings.Contains((*reads)[0].shown, "  1  a b\n") {
		t.Errorf("the padded option is shown as %q", (*reads)[0].shown)
	}
}

// The wrap breaks between words and cuts a word longer than the width.
func TestWrapWords(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", []string{""}},
		{"a b", []string{"a b"}},
		{"a b c", []string{"a b", "c"}},
		{"aaa bbb ccc", []string{"aaa", "bbb", "ccc"}},
		{"aaaaaaa b", []string{"aaaa", "aaa", "b"}},
		{"ab cd", []string{"ab", "cd"}},
		{"ab aaaaa", []string{"ab", "aaaa", "a"}},
		{"aaaaaaaa", []string{"aaaa", "aaaa"}},
	} {
		if got := wrapWords(tc.in, 4); !slices.Equal(got, tc.want) {
			t.Errorf("wrapWords(%q, 4) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A notice or a choice whose answer cannot be read ends the question with
// that error, not with a declined notice or a choice asked again.
func TestTerminalAskReadErrorEndsTheQuestion(t *testing.T) {
	for _, q := range []loginq.Question{{Kind: loginq.Notice, Text: "Terms"}, {Kind: loginq.Choice, Options: []string{"a", "b"}}} {
		stubTerminalRead(t)
		if got, err := terminalAsk(tcl, q); err == nil || !strings.Contains(err.Error(), "no more answers") {
			t.Errorf("%s: %q %v", q.Kind, got, err)
		}
	}
}

// sslLogin hands the login what the start has: with nobody there and no
// app, no question and no browser; at a terminal the terminal's questions
// and the browser window.
func TestSSLLoginHandsTheLoginWhatTheStartHas(t *testing.T) {
	saved := sslVPNLogin
	t.Cleanup(func() { sslVPNLogin = saved })
	var ask loginq.Ask
	var waiting func()
	var browser func(context.Context, sslvpn.BrowserPage) (string, error)
	sslVPNLogin = func(_ context.Context, _ *store.Vpn, a loginq.Ask, wt func(), b func(context.Context, sslvpn.BrowserPage) (string, error), _ io.Writer) (string, error) {
		ask, waiting, browser = a, wt, b
		return "cookie", nil
	}
	v := &store.Vpn{Name: "corp", Kind: "anyconnect", Portal: "vpn.example"}
	if c, err := sslLogin(tcl, context.Background(), v, false); err != nil || c != "cookie" || ask != nil || waiting != nil || browser != nil {
		t.Errorf("nobody there: %q %v, a question %v, a waiting %v, a browser %v", c, err, ask != nil, waiting != nil, browser != nil)
	}
	if c, err := sslLogin(tcl, context.Background(), v, true); err != nil || c != "cookie" || ask == nil || waiting == nil || browser == nil {
		t.Fatalf("at a terminal: %q %v, a question %v, a waiting %v, a browser %v", c, err, ask != nil, waiting != nil, browser != nil)
	}
	reads := stubTerminalRead(t, "123456")
	if a, err := ask(loginq.Question{Kind: loginq.Code}); err != nil || a != "123456" || len(*reads) != 1 {
		t.Errorf("the terminal was not asked: %q %v", a, err)
	}
	if loginAsker(tcl, false) != nil {
		t.Error("nobody there and no app: a question function was given")
	}
}

// The person is told once the server holds the answer.
func TestWaitingNoticeTellsThePerson(t *testing.T) {
	var errw strings.Builder
	saved := tcl.out.Err
	tcl.out.Err = &errw
	defer func() { tcl.out.Err = saved }()
	waitingNotice(tcl)()
	if !strings.Contains(errw.String(), "approve it there") {
		t.Errorf("told %q", errw.String())
	}
}

// Without --sign-in-to-app no channel is opened; with it and no channel
// passed, the start stops before anything else.
func TestUseSignInApp(t *testing.T) {
	v := &store.Vpn{Name: "corp", Kind: "globalprotect"}
	done, err := useSignInApp(tcl, context.Background(), v, false)
	if err != nil || tcl.signIn != nil {
		t.Errorf("without the flag: %v", err)
	}
	done()
	saved := signInAppFD
	signInAppFD = 1 << 20 // never passed
	defer func() { signInAppFD = saved }()
	if _, err := useSignInApp(tcl, context.Background(), v, true); toErr(err) == nil || toErr(err).Code != "USAGE" || tcl.signIn != nil {
		t.Errorf("no channel passed: %v", err)
	}
}
