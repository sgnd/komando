package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
)

// Corporate SSL VPNs run inside komando (internal/sslvpn). A login that
// needs a person happens at the terminal (SSLVPNLogin); the session's
// server gets only the session cookie.

// builtinSSL are the SSL VPN kinds komando speaks itself. experimentalSSL
// are written but not yet tested against the vendor's own servers: they
// are used when openconnect is not installed, or when
// KOMANDO_EXPERIMENTAL_VPN names them (or says all); with openconnect
// installed, it still carries them.
var builtinSSL = map[string]bool{"anyconnect": true}
var experimentalSSL = map[string]bool{"fortinet": true, "globalprotect": true, "f5": true, "pulse": true}

// BuiltinSSL reports whether komando speaks the kind itself.
func BuiltinSSL(kind string) bool {
	if builtinSSL[kind] {
		return true
	}
	if !experimentalSSL[kind] {
		return false
	}
	for _, k := range strings.Split(os.Getenv("KOMANDO_EXPERIMENTAL_VPN"), ",") {
		if k = strings.TrimSpace(k); k == kind || k == "all" {
			return true
		}
	}
	_, err := exec.LookPath("openconnect")
	return err != nil
}

// BuiltinSSLFor is BuiltinSSL for one VPN: a GlobalProtect VPN without a
// user signs in through a browser, which only komando's own client does,
// so it never goes to openconnect.
func BuiltinSSLFor(v *store.Vpn) bool {
	return BuiltinSSL(v.Kind) || v.Kind == "globalprotect" && v.User == ""
}

func sslOptions(v *store.Vpn, password string, ask loginq.Ask) sslvpn.Options {
	return sslvpn.Options{Portal: v.Portal, User: v.User, Password: password, Ask: ask, Group: v.AuthGroup}
}

// SSLVPNLogin logs in at the terminal and returns the session cookie.
// browser shows a sign-in page to the person (GlobalProtect with SAML);
// nil, like a nil ask, means nobody is there. waiting tells the person the
// server holds their last answer (nil: nobody to tell). notices gets what
// the browser sign-in tells the person (the stderr of the command that
// logs in); nil writes them nowhere.
func SSLVPNLogin(ctx context.Context, v *store.Vpn, ask loginq.Ask, waiting func(),
	browser func(context.Context, sslvpn.BrowserPage) (string, error), notices io.Writer) (string, error) {
	password := ""
	if v.KeyRef != "" {
		var err error
		if password, err = secret(v, v.KeyRef); err != nil {
			return "", err
		}
	} else if ask != nil && v.Kind != "globalprotect" { // GlobalProtect asks only when the portal wants a password
		var err error
		if password, err = ask(loginq.Question{Kind: loginq.Password, Label: "Password for " + v.User, Hidden: true, Server: sslvpn.PortalHost(v.Portal)}); err != nil {
			return "", err
		}
	}
	o := loginOptions(v, password, ask, waiting, browser, notices)
	switch v.Kind {
	case "anyconnect":
		c, err := sslvpn.AnyConnectLogin(ctx, o)
		return c, sslErr(v, err)
	case "fortinet":
		c, err := sslvpn.FortinetLogin(ctx, o)
		return c, sslErr(v, err)
	case "globalprotect":
		s, err := sslvpn.GlobalProtectLogin(ctx, o)
		return s.String(), sslErr(v, err)
	case "f5":
		c, err := sslvpn.F5Login(ctx, o)
		return c, sslErr(v, err)
	case "pulse":
		c, err := sslvpn.PulseLogin(ctx, o)
		return c, sslErr(v, err)
	}
	return "", fmt.Errorf("%s is not built in", v.Kind)
}

// loginOptions are the options of a login a start runs: the saved VPN's,
// the password, who answers its questions, who is told the server holds an
// answer, and the browser sign-in with its notices (only with a browser).
func loginOptions(v *store.Vpn, password string, ask loginq.Ask, waiting func(),
	browser func(context.Context, sslvpn.BrowserPage) (string, error), notices io.Writer) sslvpn.Options {
	o := sslOptions(v, password, ask)
	o.Waiting = waiting
	if o.Browser = browser; browser != nil {
		o.Notice = signInNotice(notices)
	}
	return o
}

// signInNotice writes what a browser sign-in tells the person to w, one
// line each, without control characters: the text holds what a server
// wrote. A nil w writes nothing.
func signInNotice(w io.Writer) func(string) {
	return func(s string) {
		if w == nil {
			return
		}
		fmt.Fprintln(w, "komando: "+strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
				return -1
			}
			return r
		}, s))
	}
}

func openSSLVPN(ctx context.Context, v *store.Vpn, timeout time.Duration) (Dialer, io.Closer, error) {
	cookie := SessionSecret
	ctx, cancel := context.WithTimeout(ctx, ConnectLimit(timeout))
	defer cancel()
	if cookie == "" { // no person: only a stored password can log in
		if v.MFA {
			return nil, nil, LoginRequired(v)
		}
		var err error
		if cookie, err = SSLVPNLogin(ctx, v, nil, nil, nil, nil); err != nil {
			return nil, nil, err
		}
	}
	var t sslvpn.Tunnel
	var err error
	o := sslOptions(v, "", nil)
	switch v.Kind {
	case "anyconnect":
		t, err = sslvpn.AnyConnectTunnel(ctx, o, cookie)
	case "fortinet":
		t, err = sslvpn.FortinetTunnel(ctx, o, cookie)
	case "f5":
		t, err = sslvpn.F5Tunnel(ctx, o, cookie)
	case "pulse":
		t, err = sslvpn.PulseTunnel(ctx, o, cookie)
	case "globalprotect":
		var s sslvpn.GPSession
		if s, err = sslvpn.ParseGPSession(cookie); err == nil {
			t, err = sslvpn.GlobalProtectTunnel(ctx, o, s)
		}
	default:
		return nil, nil, configErr(v, fmt.Errorf("%s is not built in", v.Kind))
	}
	if err != nil {
		return nil, nil, sslErr(v, err)
	}
	return stackDialer(v, t, t.Addresses(), t.DNS(), t.MTU())
}

func sslErr(v *store.Vpn, err error) error {
	if err == nil {
		return nil
	}
	var np *sslvpn.NeedsPersonError
	if errors.As(err, &np) {
		return LoginRequiredAsking(v, np.Kind) // says which kind of question the server asked
	}
	if errors.Is(err, sslvpn.ErrNeedsPerson) {
		return LoginRequired(v)
	}
	if errors.Is(err, sslvpn.ErrAnswerHeld) {
		return LoginFailed(v, "timeout", sslvpn.ErrAnswerHeld.Error(), "start it again and approve the sign-in sooner: `komando vpn "+v.Kind+" start "+v.Name+"`")
	}
	// a login question's own error (Ctrl-C, an answer pasted with more
	// than one line): the VPN is not down, say what it is
	var oe *out.Error
	if errors.As(err, &oe) {
		return err
	}
	return Down(v, err)
}
