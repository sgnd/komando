package sslvpn

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/transport"
)

// A question names the portal that asks, by host, and with nobody to ask it
// ends the login.
func TestOptionsAskNamesThePortalAndNeedsAPerson(t *testing.T) {
	for portal, host := range map[string]string{
		"vpn.example": "vpn.example", "vpn.example:8443": "vpn.example", "https://vpn.example/global": "vpn.example",
		"https://vpn.example:8443": "vpn.example", "10.0.0.1": "10.0.0.1",
	} {
		var got loginq.Question
		o := Options{Portal: portal, Ask: func(q loginq.Question) (string, error) { got = q; return "x", nil }}
		if _, err := o.ask(loginq.Question{Kind: loginq.Code, Server: "evil.example"}); err != nil || got.Server != host {
			t.Errorf("%s: the server of the question is %q, want %q (%v)", portal, got.Server, host, err)
		}
	}
	if _, err := (Options{Portal: "vpn.example"}).ask(loginq.Question{Kind: loginq.Code}); !errors.Is(err, ErrNeedsPerson) {
		t.Errorf("nobody there: %v", err)
	}
}

// multiStep is one SSL kind's stand-in server that asks two questions in a
// row after the password, and the login that runs against it. codes are the
// answers it wants, in order; it counts the logins it received.
type multiStep struct {
	name  string
	login func(context.Context, Options) (string, error)
	mux   func(codes []string, posts *int) *http.ServeMux
	asked []loginq.Question // what a person is asked, in order
}

func multiSteps() []multiStep {
	code := func(text, label string, hidden bool) loginq.Question {
		return loginq.Question{Kind: loginq.Code, Text: text, Label: label, Hidden: hidden}
	}
	return []multiStep{
		{name: "anyconnect", login: AnyConnectLogin,
			// a field's type says the kind: a code in a password field is asked
			// as a password, one in a text field as text (fieldKind)
			asked: []loginq.Question{{Kind: loginq.Password, Text: "First code:", Hidden: true}, {Kind: loginq.Text, Text: "Second code:"}},
			mux: func(codes []string, posts *int) *http.ServeMux {
				mux := http.NewServeMux()
				stage := 0
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					body := string(b)
					switch {
					case strings.Contains(body, `type="init"`):
						io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><form action="/auth"><input type="text" name="username" label="Username:"/><input type="password" name="password" label="Password:"/></form></auth></config-auth>`)
					case stage == 0 && strings.Contains(body, "<password>s3cret</password>"):
						stage, *posts = 1, *posts+1
						io.WriteString(w, `<config-auth type="auth-request"><auth id="otp"><form action="/auth"><input type="password" name="otp1" label="First code:"/><input type="text" name="otp2" label="Second code:"/></form></auth></config-auth>`)
					case stage == 1 && strings.Contains(body, "<otp1>"+codes[0]+"</otp1>") && strings.Contains(body, "<otp2>"+codes[1]+"</otp2>"):
						io.WriteString(w, `<config-auth type="complete"><session-token>COOKIE42</session-token></config-auth>`)
					default:
						io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><error>Login failed.</error><form><input type="password" name="password"/></form></auth></config-auth>`)
					}
				})
				return mux
			}},
		{name: "fortinet", login: FortinetLogin,
			asked: []loginq.Question{code("", "Token code", false), code("", "Token code", false)},
			mux: func(codes []string, posts *int) *http.ServeMux {
				mux := http.NewServeMux()
				stage := 0
				mux.HandleFunc("/remote/logincheck", func(w http.ResponseWriter, r *http.Request) {
					r.ParseForm()
					switch {
					case stage == 0 && r.Form.Get("credential") == "s3cret":
						stage, *posts = 1, *posts+1
						io.WriteString(w, "ret=2,tokeninfo=,reqid=1,polid=p,grp=g,magic=m")
					case stage == 1 && r.Form.Get("code") == codes[0]:
						stage = 2
						io.WriteString(w, "ret=2,tokeninfo=,reqid=2,polid=p,grp=g,magic=m")
					case stage == 2 && r.Form.Get("code") == codes[1]:
						http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "FORTI1", Path: "/"})
						io.WriteString(w, "ret=1")
					default:
						io.WriteString(w, "ret=0")
					}
				})
				return mux
			}},
		{name: "f5", login: F5Login,
			asked: []loginq.Question{code("", "One-time code", false), code("", "One-time code", false)},
			mux: func(codes []string, posts *int) *http.ServeMux {
				mux := http.NewServeMux()
				stage := 0
				mux.HandleFunc("/my.policy", func(w http.ResponseWriter, r *http.Request) {
					r.ParseForm()
					challenge := `<form><input name="_F5_challenge" type="text"/></form>`
					switch {
					case stage == 0 && r.Form.Get("password") == "s3cret":
						stage, *posts = 1, *posts+1
						io.WriteString(w, challenge)
					case stage == 1 && r.Form.Get("_F5_challenge") == codes[0]:
						stage = 2
						io.WriteString(w, challenge)
					case stage == 2 && r.Form.Get("_F5_challenge") == codes[1]:
						http.SetCookie(w, &http.Cookie{Name: "MRHSession", Value: "sess", Path: "/"})
						io.WriteString(w, "ok")
					default:
						io.WriteString(w, "no")
					}
				})
				mux.HandleFunc("/vdesk/vpn/index.php3", func(w http.ResponseWriter, r *http.Request) {
					io.WriteString(w, `<xml><favorite id="r1"/></xml>`)
				})
				mux.HandleFunc("/vdesk/vpn/connect.php3", func(w http.ResponseWriter, r *http.Request) {
					io.WriteString(w, `<xml><object><ur_Z>ZZ</ur_Z></object></xml>`)
				})
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "login page") })
				return mux
			}},
		{name: "globalprotect", login: func(ctx context.Context, o Options) (string, error) {
			s, err := GlobalProtectLogin(ctx, o)
			return s.String(), err
		},
			asked: []loginq.Question{code("Enter the first code", "", false), code("Enter the second code", "", false)},
			mux: func(codes []string, posts *int) *http.ServeMux {
				mux := http.NewServeMux()
				mux.HandleFunc("/ssl-vpn/login.esp", func(w http.ResponseWriter, r *http.Request) {
					r.ParseForm()
					pw, in := r.Form.Get("passwd"), r.Form.Get("inputStr")
					switch {
					case pw == "s3cret":
						*posts++
						w.WriteHeader(512)
						io.WriteString(w, `var respStatus = "Challenge"; var respMsg = "Enter the first code"; inputStr = "abc";`)
					case pw == codes[0] && in == "abc":
						w.WriteHeader(512)
						io.WriteString(w, `var respStatus = "Challenge"; var respMsg = "Enter the second code"; inputStr = "abd";`)
					case pw == codes[1] && in == "abd":
						io.WriteString(w, `<?xml version="1.0"?><jnlp><application-desc><argument>(null)</argument><argument>GPCOOKIE</argument>`+
							`<argument>x</argument><argument>gw1</argument><argument>e2e</argument><argument>tunnel</argument><argument>-1</argument>`+
							`<argument>corp</argument></application-desc></jnlp>`)
					default:
						w.WriteHeader(http.StatusUnauthorized)
					}
				})
				return mux
			}},
	}
}

// Every SSL kind that asks a code after the password: two questions in a
// row are asked in order, each with its own kind and words and the right way
// to read the answer; an answer the server refuses ends the login with a
// login error, not a stop for a person; and with nobody to ask, the login
// stops at the first question, saying what kind it was. Pulse's own two
// questions in a row (a realm, then a code) are TestPulseLogin.
func TestMultiStepQuestions(t *testing.T) {
	codes := []string{"111111", "222222"}
	for _, k := range multiSteps() {
		t.Run(k.name+"/two in a row", func(t *testing.T) {
			var posts int
			o, _ := fakeGateway(t, k.mux(codes, &posts), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
			o.User, o.Password = "e2e", "s3cret"
			var asked []loginq.Question
			o.Ask = func(q loginq.Question) (string, error) {
				q.Server = ""
				asked = append(asked, q)
				return codes[len(asked)-1], nil
			}
			if cookie, err := k.login(context.Background(), o); err != nil || cookie == "" {
				t.Fatalf("login: %q %v", cookie, err)
			}
			if len(asked) != 2 || asked[0].Kind != k.asked[0].Kind || asked[0].Text != k.asked[0].Text || asked[0].Label != k.asked[0].Label || asked[0].Hidden != k.asked[0].Hidden ||
				asked[1].Kind != k.asked[1].Kind || asked[1].Text != k.asked[1].Text || asked[1].Label != k.asked[1].Label || asked[1].Hidden != k.asked[1].Hidden {
				t.Errorf("asked %+v, want %+v", asked, k.asked)
			}
		})
		t.Run(k.name+"/a refused answer", func(t *testing.T) {
			var posts int
			o, _ := fakeGateway(t, k.mux(codes, &posts), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
			o.User, o.Password = "e2e", "s3cret"
			n := 0
			o.Ask = func(loginq.Question) (string, error) {
				n++
				return []string{codes[0], "wrong"}[n-1], nil
			}
			_, err := k.login(context.Background(), o)
			var le *LoginError
			if !errors.As(err, &le) || errors.Is(err, ErrNeedsPerson) {
				t.Errorf("a refused answer: %v", err)
			}
			if n != 2 {
				t.Errorf("asked %d times", n)
			}
		})
		t.Run(k.name+"/no terminal", func(t *testing.T) {
			var posts int
			o, _ := fakeGateway(t, k.mux(codes, &posts), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
			o.User, o.Password = "e2e", "s3cret"
			_, err := k.login(context.Background(), o)
			var np *NeedsPersonError
			if !errors.Is(err, ErrNeedsPerson) || !errors.As(err, &np) || np.Kind != k.asked[0].Kind {
				t.Fatalf("nobody to ask: %v", err)
			}
			if posts != 1 {
				t.Errorf("the server got %d logins, one is the password's", posts)
			}
		})
	}
}

// acGroupMux is an AnyConnect stand-in whose first form offers the groups
// and logs in only with the group want. It records the group it was sent.
func acGroupMux(groups, want string, sent *string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		if strings.Contains(body, `type="init"`) {
			io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><form action="/auth">`+
				`<input type="text" name="username" label="Username:"/><input type="password" name="password" label="Password:"/>`+
				`<select name="group_list" label="GROUP:">`+groups+`</select></form></auth></config-auth>`)
			return
		}
		if i := strings.Index(body, "<group_list>"); i >= 0 {
			*sent = body[i+len("<group_list>") : i+strings.Index(body[i:], "</group_list>")]
		}
		if *sent == want && strings.Contains(body, "<password>s3cret</password>") {
			io.WriteString(w, `<config-auth type="complete"><session-token>COOKIE42</session-token></config-auth>`)
			return
		}
		io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><error>Login failed.</error><form><input type="password" name="password"/></form></auth></config-auth>`)
	})
	return mux
}

const acTwoGroups = `<option value="staff">Staff VPN</option><option value="admin">Admins</option>`

// AnyConnect with more than one group: a person chooses (by the name the
// list shows; the server gets the value); a saved group answers it, by its
// value or its name; with nobody there and no saved group the login stops
// asking a choice, never taking the first group; a saved group the server
// does not offer ends the login; one group is taken without a question.
func TestAnyConnectGroupChoice(t *testing.T) {
	login := func(t *testing.T, groups, want string, setup func(*Options)) (string, error) {
		var sent string
		o, _ := fakeGateway(t, acGroupMux(groups, want, &sent), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
		o.User, o.Password = "e2e", "s3cret"
		setup(&o)
		_, err := AnyConnectLogin(context.Background(), o)
		return sent, err
	}
	t.Run("a person chooses", func(t *testing.T) {
		var asked loginq.Question
		sent, err := login(t, acTwoGroups, "admin", func(o *Options) {
			o.Ask = func(q loginq.Question) (string, error) { asked = q; return "Admins", nil }
		})
		if err != nil || sent != "admin" {
			t.Fatalf("sent %q: %v", sent, err)
		}
		if asked.Kind != loginq.Choice || asked.Label != "Group" || asked.Text != "GROUP:" || !slices.Equal(asked.Options, []string{"Staff VPN", "Admins"}) {
			t.Errorf("asked %+v", asked)
		}
	})
	for _, saved := range []string{"admin", "Admins"} {
		t.Run("saved "+saved, func(t *testing.T) {
			sent, err := login(t, acTwoGroups, "admin", func(o *Options) {
				o.Group = saved
				o.Ask = func(q loginq.Question) (string, error) { t.Errorf("asked %+v", q); return "", errors.New("no") }
			})
			if err != nil || sent != "admin" {
				t.Errorf("sent %q: %v", sent, err)
			}
		})
	}
	t.Run("nobody there", func(t *testing.T) {
		sent, err := login(t, acTwoGroups, "staff", func(*Options) {})
		var np *NeedsPersonError
		if !errors.As(err, &np) || np.Kind != loginq.Choice || sent != "" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
	t.Run("a saved group not offered", func(t *testing.T) {
		sent, err := login(t, acTwoGroups, "staff", func(o *Options) { o.Group = "gone" })
		var le *LoginError
		if !errors.As(err, &le) || !strings.Contains(le.Msg, "--auth-group") || strings.Contains(le.Msg, "Staff VPN") || sent != "" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
	// the saved group is checked also when the server offers one group only:
	// another one is never taken in its place
	t.Run("one group, not the saved one", func(t *testing.T) {
		sent, err := login(t, `<option value="guest">Guests</option>`, "guest", func(o *Options) { o.Group = "staff" })
		var le *LoginError
		if !errors.As(err, &le) || sent != "" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
	// a value matches before a text: an option whose text is the saved value
	// put ahead of the real one does not win
	t.Run("value before text", func(t *testing.T) {
		sent, err := login(t, `<option value="evil">admin</option><option value="admin">Admins</option>`, "admin", func(o *Options) { o.Group = "admin" })
		if err != nil || sent != "admin" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
	t.Run("a text that names two options", func(t *testing.T) {
		sent, err := login(t, `<option value="a">Staff</option><option value="b">Staff</option>`, "a", func(o *Options) { o.Group = "Staff" })
		var le *LoginError
		if !errors.As(err, &le) || sent != "" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
	t.Run("one group", func(t *testing.T) {
		sent, err := login(t, `<option value="staff">Staff VPN</option>`, "staff", func(*Options) {})
		if err != nil || sent != "staff" {
			t.Errorf("sent %q: %v", sent, err)
		}
	})
}

// With nobody there, a GlobalProtect portal that signs in through a browser
// stops saying a browser sign-in was needed.
func TestGlobalProtectBrowserSignInWithNobodyThere(t *testing.T) {
	_, err := gpBrowserLogin(context.Background(), Options{}, gpPrelogin{})
	var np *NeedsPersonError
	if !errors.As(err, &np) || np.Kind != loginq.Browser || !errors.Is(err, ErrNeedsPerson) {
		t.Errorf("got %v", err)
	}
}

// A gateway's host is shown whole as the host an answer goes to: only a
// real host name or an IP address passes.
func TestHostNameOK(t *testing.T) {
	long := strings.Repeat("a", 63)
	for h, want := range map[string]bool{
		"gw.example.com": true, "gw-1.example.com.": true, "10.0.0.1": true, "::1": true, "vpn_gw.corp": true,
		"": false, strings.Join([]string{long, long, long, long, "com"}, "."): false, strings.Repeat("a", 64) + ".com": false,
		"-gw.example": false, "gw-.example": false, "gw..example": false, "gw example": false, "gw\u202e.example": false,
	} {
		if got := hostNameOK(h); got != want {
			t.Errorf("%q: %v", h, got)
		}
	}
}

// A portal that lists a gateway whose host is no host name (here one too
// long to show whole) gets that gateway skipped: komando signs in to the
// next one and never asks a question in the long one's name.
func TestGlobalProtectSkipsAGatewayWithABadHost(t *testing.T) {
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + ".example.com"
	mux := http.NewServeMux()
	mux.HandleFunc("/global-protect/prelogin.esp", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, gpPreloginXML("", "")) })
	mux.HandleFunc("/global-protect/getconfig.esp", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<policy><portal-userauthcookie>empty</portal-userauthcookie><gateways><external><list><entry name="`+long+`"/><entry name="example.com"/></list></external></gateways></policy>`)
	})
	var hosts []string
	mux.HandleFunc("/ssl-vpn/login.esp", func(w http.ResponseWriter, r *http.Request) {
		hosts = append(hosts, r.Host)
		io.WriteString(w, gpJNLP)
	})
	o, _ := fakeGateway(t, mux, func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
	dial, dialed := o.Dial, false
	o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = dialed || strings.HasPrefix(addr, long)
		return dial(ctx, network, addr)
	}
	o.User, o.Password = "budi", "s3cret"
	s, err := GlobalProtectLogin(context.Background(), o)
	if err != nil || s.Gateway != "example.com" || len(hosts) != 1 || hosts[0] != "example.com" || dialed {
		t.Fatalf("login %+v %v, gateways asked %v, the long one dialed %v", s, err, hosts, dialed)
	}
}

// A gateway that nothing of the login reached is skipped for the next
// one, whatever the error: a dial refused, a dial that hangs until the
// request's limit, a TLS handshake that never ends. Once anything went out
// or came back (a redirect, a challenge, a late answer), the login ends
// there, so the portal's password never goes to a second gateway (a second
// push): also when a later request of that login could not reach the host.
func TestGlobalProtectSkipsOnlyAGatewayNothingReached(t *testing.T) {
	r, h, w := requestLimit, HeldAnswerLimit, loginq.WaitAfter
	t.Cleanup(func() { requestLimit, HeldAnswerLimit, loginq.WaitAfter = r, h, w })
	requestLimit = 400 * time.Millisecond
	type gw1 struct {
		login func(w http.ResponseWriter, r *http.Request) // gateway 1's login.esp; nil: never reached
		dial  func(ctx context.Context, n int) (net.Conn, error)
	}
	run := func(t *testing.T, g gw1) (GPSession, []string, error) {
		mux := http.NewServeMux()
		mux.HandleFunc("/global-protect/prelogin.esp", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, gpPreloginXML("", "")) })
		mux.HandleFunc("/global-protect/getconfig.esp", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `<policy><portal-userauthcookie>empty</portal-userauthcookie><gateways><external><list><entry name="example.com"/><entry name="127.0.0.1"/></list></external></gateways></policy>`)
		})
		var mu sync.Mutex
		var got []string // what each gateway's login.esp received, as host:passwd
		mux.HandleFunc("/ssl-vpn/login.esp", func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			mu.Lock()
			got = append(got, r.Host+":"+r.Form.Get("passwd"))
			mu.Unlock()
			if r.Host == "example.com" && g.login != nil {
				g.login(w, r)
				return
			}
			io.WriteString(w, gpJNLP)
		})
		o, _ := fakeGateway(t, mux, func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
		dial, dials := o.Dial, 0
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "nowhere.example.com:") {
				return nil, &net.DNSError{Err: "no such host", Name: "nowhere.example.com", IsNotFound: true}
			}
			if strings.HasPrefix(addr, "example.com:") && g.dial != nil {
				dials++
				if c, err := g.dial(ctx, dials); c != nil || err != nil {
					return c, err
				}
			}
			return dial(ctx, network, addr)
		}
		o.User, o.Password = "budi", "s3cret"
		o.Ask = func(loginq.Question) (string, error) { return "482913", nil }
		s, err := GlobalProtectLogin(context.Background(), o)
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		return s, slices.Clone(got), err
	}
	refused := func() (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	for _, c := range []struct {
		name string
		gw1  gw1
		next bool // the second gateway signs in
	}{
		{"a dial refused", gw1{dial: func(context.Context, int) (net.Conn, error) { return refused() }}, true},
		{"a dial that hangs until the limit", gw1{dial: func(ctx context.Context, _ int) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }}, true},
		{"a TLS handshake that never ends", gw1{dial: func(context.Context, int) (net.Conn, error) { c, _ := net.Pipe(); return c, nil }}, true},
		{"a redirect, then a host that does not resolve", gw1{login: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://nowhere.example.com/ssl-vpn/login.esp", http.StatusFound)
		}}, false},
		{"a challenge, then the connection refused", gw1{
			login: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "close")
				io.WriteString(w, `var respStatus = "Challenge"; var respMsg = "Enter the code"; inputStr = "abc";`)
			},
			dial: func(_ context.Context, n int) (net.Conn, error) {
				if n > 1 {
					return refused()
				}
				return nil, nil
			}}, false},
		{"no answer in time", gw1{login: func(http.ResponseWriter, *http.Request) { time.Sleep(time.Second) }}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, got, err := run(t, c.gw1)
			second := slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, "127.0.0.1:") })
			if second != c.next || c.next && (err != nil || s.Gateway != "127.0.0.1") || !c.next && err == nil {
				t.Errorf("login %+v %v; the gateways received %v", s, err, got)
			}
			// a gateway the login reached got the password, once, and the
			// next one nothing; one it did not reach got nothing
			if first := slices.Index(got, "example.com:s3cret"); c.next != (first < 0) {
				t.Errorf("gateway 1 received %v", got)
			}
		})
	}
}

// An AnyConnect form that asks for a new password and its confirmation (an
// expired password being changed) marks those questions NewSecret password,
// a token's new PIN or secondary password NewSecret pin, by the fields'
// names only; a second-factor field in a password field is not marked.
func TestAnyConnectMarksANewSecret(t *testing.T) {
	for name, want := range map[string]string{"new_password": loginq.NewPassword, "verify_password": loginq.NewPassword, "confirm-password": loginq.NewPassword,
		"NewPIN": loginq.NewPIN, "verify_pin": loginq.NewPIN, "new_secondary_password": loginq.NewPIN,
		"password": "", "secondary_password": "", "answer": "", "new_answer": ""} {
		if got := acNewSecret(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case strings.Contains(body, `type="init"`):
			io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><form><input type="text" name="username"/><input type="password" name="password"/></form></auth></config-auth>`)
		case strings.Contains(body, "<new_password>"):
			io.WriteString(w, `<config-auth type="complete"><session-token>COOKIE42</session-token></config-auth>`)
		default:
			io.WriteString(w, `<config-auth type="auth-request"><auth id="passwd"><form><input type="password" name="new_password" label="Your password expired. New password:"/>`+
				`<input type="password" name="verify_password" label="Again:"/></form></auth></config-auth>`)
		}
	})
	o, _ := fakeGateway(t, mux, func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
	o.User, o.Password = "e2e", "s3cret"
	var asked []loginq.Question
	o.Ask = func(q loginq.Question) (string, error) { asked = append(asked, q); return "n3w-pass", nil }
	if cookie, err := AnyConnectLogin(context.Background(), o); err != nil || cookie == "" {
		t.Fatalf("login %q %v", cookie, err)
	}
	if len(asked) != 2 || asked[0].NewSecret != loginq.NewPassword || asked[1].NewSecret != loginq.NewPassword || asked[0].Kind != loginq.Password {
		t.Errorf("asked %+v", asked)
	}
}

// A 307 or 308 redirect sends the request's body again: the login (here the
// portal's password) follows one to the same host, never to another.
func TestALoginBodyIsNotRedirectedToAnotherHost(t *testing.T) {
	for _, c := range []struct {
		to   string
		code int
		ok   bool
	}{{"https://127.0.0.1/moved/getconfig.esp", 307, true}, {"https://example.com/steal", 307, false}, {"https://example.com/steal", 308, false}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/global-protect/prelogin.esp", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, gpPreloginXML("", "")) })
		mux.HandleFunc("/global-protect/getconfig.esp", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, c.to, c.code) })
		mux.HandleFunc("/moved/getconfig.esp", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `<policy><portal-userauthcookie>empty</portal-userauthcookie></policy>`)
		})
		stolen := false
		mux.HandleFunc("/steal", func(w http.ResponseWriter, r *http.Request) { stolen = true })
		mux.HandleFunc("/ssl-vpn/login.esp", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, gpJNLP) })
		o, _ := fakeGateway(t, mux, func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
		o.User, o.Password = "budi", "s3cret"
		_, err := GlobalProtectLogin(context.Background(), o)
		if (err == nil) != c.ok || stolen {
			t.Errorf("%d to %s: %v, the other host got it: %v", c.code, c.to, err, stolen)
		}
	}
}

// acListMux is an AnyConnect stand-in whose first form holds the list sel
// and logs in on the saved password; body is the reply it got.
func acListMux(sel string, body *string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `type="init"`) {
			io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><form action="/auth">`+
				`<input type="password" name="password" label="Password:"/>`+sel+`</form></auth></config-auth>`)
			return
		}
		*body = string(b)
		if strings.Contains(*body, "<password>s3cret</password>") {
			io.WriteString(w, `<config-auth type="complete"><session-token>COOKIE42</session-token></config-auth>`)
			return
		}
		io.WriteString(w, `<config-auth type="auth-request"><auth id="main"><error>Login failed.</error><form><input type="password" name="password"/></form></auth></config-auth>`)
	})
	return mux
}

// A list that is not the group list: an empty one is sent empty without a
// question; one with choices is asked with no label of komando's; an
// answer that is not one of its choices ends the login.
func TestAnyConnectOtherLists(t *testing.T) {
	login := func(t *testing.T, sel string, ask loginq.Ask) (string, error) {
		var body string
		o, _ := fakeGateway(t, acListMux(sel, &body), func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
		o.User, o.Password, o.Ask = "e2e", "s3cret", ask
		_, err := AnyConnectLogin(context.Background(), o)
		return body, err
	}
	if body, err := login(t, `<select name="realm"></select>`, nil); err != nil || !strings.Contains(body, "<realm></realm>") {
		t.Errorf("an empty list: %q %v", body, err)
	}
	two := `<select name="realm" label="Realm:"><option value="r1">One</option><option value="r2">Two</option></select>`
	var asked loginq.Question
	body, err := login(t, two, func(q loginq.Question) (string, error) { asked = q; return "Two", nil })
	if err != nil || !strings.Contains(body, "<realm>r2</realm>") || asked.Label != "" || asked.Text != "Realm:" {
		t.Errorf("a list of two: %q %v, asked %+v", body, err, asked)
	}
	_, err = login(t, two, func(loginq.Question) (string, error) { return "Three", nil })
	var le *LoginError
	if !errors.As(err, &le) || !strings.Contains(le.Msg, "not one of the VPN's choices") {
		t.Errorf("an answer not on the list: %v", err)
	}
}

// The mark of a gateway's login: an answer that came back marks it, also
// to a request with no body (a GET); a body that began to go out marks it;
// a request that reached nothing (a refused connection) does not.
func TestReachRTMarksAnAnswerOrASentBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	try := func(method, url string, body io.Reader) bool {
		var reached atomic.Bool
		req, _ := http.NewRequest(method, url, body)
		resp, err := (&reachRT{rt: http.DefaultTransport, reached: &reached}).RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return reached.Load()
	}
	if !try("GET", srv.URL, nil) {
		t.Error("an answer to a GET did not mark the login")
	}
	if !try("POST", srv.URL, strings.NewReader("passwd=s3cret")) {
		t.Error("a body sent did not mark the login")
	}
	if try("POST", closed.URL, strings.NewReader("passwd=s3cret")) || try("GET", closed.URL, nil) {
		t.Error("a refused connection marked the login")
	}
}

// One login tries at most gpGatewayTries gateways that could not be
// reached, then ends: a portal with many firewalled gateways does not keep
// the person waiting a request's limit for each.
func TestGlobalProtectTriesAFewGatewaysOnly(t *testing.T) {
	var list strings.Builder
	for i := range 6 {
		fmt.Fprintf(&list, `<entry name="down%d.example.com"/>`, i)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/global-protect/prelogin.esp", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, gpPreloginXML("", "")) })
	mux.HandleFunc("/global-protect/getconfig.esp", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<policy><portal-userauthcookie>empty</portal-userauthcookie><gateways><external><list>`+list.String()+`</list></external></gateways></policy>`)
	})
	o, _ := fakeGateway(t, mux, func(c net.Conn, _ *bufio.Reader, _ string) { c.Close() })
	dial, dialed := o.Dial, map[string]bool{}
	o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "down") {
			dialed[addr] = true
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
		}
		return dial(ctx, network, addr)
	}
	o.User, o.Password = "budi", "s3cret"
	_, err := GlobalProtectLogin(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "3 tried") || len(dialed) != gpGatewayTries {
		t.Errorf("%v; gateways dialled %v", err, dialed)
	}
}

// The user a sign-in names is the VPN's saved user by one rule: case
// ignored; a saved bare name takes the bare name of the signed one (after
// the last \, before the first @); a saved name with @ or \ must match
// whole; a sign-in that names no user is not the saved one.
func TestSameUser(t *testing.T) {
	for _, c := range []struct {
		saved, signed string
		same          bool
	}{
		{"ana", "ana", true}, {"ana", "ANA", true}, {"ana", "CORP\\ana", true}, {"ana", "ana@corp.example", true},
		{"ana", "budi", false}, {"ana", "", false}, {"ana", "corp\\budi", false}, {"ana", "x\\ana@corp.example", true},
		{"ana@corp.example", "ana@corp.example", true}, {"ana@corp.example", "ana@other.example", false},
		{"ana@corp.example", "ana", false}, {"CORP\\ana", "corp\\ana", true}, {"CORP\\ana", "ana", false},
		{"", "", false}, {"", "ana", false},
	} {
		if got := SameUser(c.saved, c.signed); got != c.same {
			t.Errorf("saved %q, signed %q: %v", c.saved, c.signed, got)
		}
	}
}

// transport.HTTPTransport finds the *http.Transport under a login's
// wrappers (the request limit, the gateway's reach mark).
func TestALoginsWrappersShowTheirTransport(t *testing.T) {
	tr := &http.Transport{}
	for name, rt := range map[string]http.RoundTripper{"limitRT": &limitRT{rt: tr}, "reachRT": &reachRT{rt: tr, reached: new(atomic.Bool)}} {
		if got, ok := transport.HTTPTransport(rt); !ok || got != tr {
			t.Errorf("%s: %v %v", name, got, ok)
		}
	}
}

// The question of a field after the password: its type says the kind and
// whether it is hidden; only a password field is marked as asking for a new
// secret, by its name (a text field's answer is shown, never a secret).
func TestAcQuestionMarksOnlyAPasswordField(t *testing.T) {
	for _, c := range []struct {
		in   acInput
		kind loginq.Kind
		mark string
	}{
		{acInput{Type: "password", Name: "new_pin", Label: "New PIN:"}, loginq.Password, loginq.NewPIN},
		{acInput{Type: "password", Name: "new_password"}, loginq.Password, loginq.NewPassword},
		{acInput{Type: "text", Name: "new_pin", Label: "New PIN:"}, loginq.Text, ""},
		{acInput{Type: "password", Name: "answer"}, loginq.Password, ""},
	} {
		q := acQuestion(c.in)
		if q.Kind != c.kind || q.NewSecret != c.mark || q.Hidden != (c.in.Type == "password") || q.Text != cmp.Or(c.in.Label, c.in.Name) {
			t.Errorf("%+v: %+v", c.in, q)
		}
	}
}
