package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sslvpn"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
	"github.com/spf13/cobra"
)

// openRoute and openRouteDirect open a VPN for the proxy a tunnel or a session
// serves; tests put a stand-in dialer here.
var (
	openRoute       = netx.Open
	openRouteDirect = netx.OpenDirect
)

// guardedRoute is d, the dialer of VPN v, as the proxy of a route may use it:
// it connects only to a destination that is not this computer (netx.GuardOwnAddresses).
// A route whose network knows names of its own (a tailnet) resolves them with
// its own lookup, which its closer offers.
func guardedRoute(v *store.Vpn, d netx.Dialer, closer io.Closer) netx.Dialer {
	var lookup netx.Lookup
	if r, ok := closer.(netx.Resolver); ok {
		lookup = r.LookupIPs
	}
	return netx.GuardOwnAddresses(v, d, lookup)
}

// socksFailure is the reply code (RFC 1928) for a destination the proxy did not
// connect to: not allowed (2) for this computer's own address, host unreachable
// (4) for a name that is not there, connection refused (5) for the rest.
func socksFailure(err error) byte {
	if oe := (*out.Error)(nil); errors.As(err, &oe) && oe.Code == netx.OwnAddressDenied {
		return 2
	}
	if dns := (*net.DNSError)(nil); errors.As(err, &dns) {
		return 4
	}
	return 5
}

// vpnServeCmd is the background process of a WireGuard session: it holds
// the VPN and offers a local SOCKS5 port into it.
func vpnServeCmd() *cobra.Command {
	var passwordStdin, passStdin, relay, ask bool
	c := &cobra.Command{
		Use:    "serve NAME",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			var side *loginq.Side // serve's end of the relay (vpn_serve.go), when there is one
			fail := func(err error) error { return vpnServeFail(cl, side, err) }
			in := bufio.NewReader(cl.stdin)
			ticket := readTicket(in)
			socksUser, socksPass, err := serveStdin(in, passwordStdin, passStdin)
			if err != nil {
				return fail(err)
			}
			if err := checkTicket(cl, ticket, "vpn serve", "vpn KIND start "+args[0]); err != nil {
				return fail(err)
			}
			loginDone := make(chan struct{})
			side = serveRelaySide(in, relay, ask, loginDone)
			defer side.Close()
			st, err := loadState()
			if err != nil {
				return fail(err)
			}
			v, ok := st.Vpns[args[0]]
			if !ok {
				return fail(errors.New("no such VPN"))
			}
			hold, err := holdWGKey(v, cl.out.W)
			if err != nil {
				return fail(err)
			}
			defer hold.release()
			ctx := cmd.Context()
			started := time.Now()
			d, closer, err := openRouteDirect(ctx, v, sshOpts(cl, st).ConnectTimeout)
			close(loginDone)
			if err != nil {
				return fail(err)
			}
			defer closer.Close()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return fail(err)
			}
			hold.serving(ln.Addr().String(), closer)
			fmt.Fprintf(cl.out.W, "READY %s\n", ln.Addr())
			idle, _ := time.ParseDuration(st.Settings.VpnIdle)
			var use sessionUse
			use.touch()
			if idle > 0 {
				go func() {
					for range time.Tick(time.Minute) {
						if use.idleFor(time.Now()) > idle {
							ln.Close()
							return
						}
					}
				}()
			}
			go func() { <-ctx.Done(); ln.Close() }() // SIGTERM from `vpn KIND stop`
			if ended, ok := closer.(interface{ Done() <-chan struct{} }); ok {
				// the VPN dropped: stop, so the session is seen as down and
				// the next command connects again
				go func() {
					<-ended.Done()
					if e, ok := closer.(interface{ Err() error }); ok && e.Err() != nil {
						// a timestamp like the log's other lines, and how long it ran
						fmt.Fprintf(cl.out.W, "%s ENDED %v (after %s)\n", time.Now().Format("2006/01/02 15:04:05"), e.Err(), time.Since(started).Round(time.Second))
					}
					ln.Close()
				}()
			}
			cm := &connMgr{cl: cl, ctx: ctx, st: st, vpnDial: guardedRoute(v, d, closer)}
			logger := log.New(cl.out.W, "", log.LstdFlags)
			// only a client that logged in keeps the session from going
			// idle, for as long as its connection stays open
			acceptLoop(ln, logger, func(c net.Conn) {
				defer c.Close()
				loggedIn, done := use.conn()
				defer done()
				socks5Auth(c, cm, logger, socksUser, socksPass, loggedIn)
			})
			_ = store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error {
				if x := s.Sessions[v.Name]; x != nil && x.PID == os.Getpid() { // not a newer session's entry
					delete(s.Sessions, v.Name)
				}
				return nil
			})
			return nil
		}),
	}
	c.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the SOCKS login and a typed VPN password from stdin")
	c.Flags().BoolVar(&passStdin, strings.TrimPrefix(vault.PassStdinFlag, "--"), false, "then read the vault passphrase from stdin (vpn up passes it)")
	c.Flags().BoolVar(&relay, strings.TrimPrefix(loginq.RelayFlag, "--"), false, "tell the start that began this process what the login needs, on descriptor 3")
	c.Flags().BoolVar(&ask, strings.TrimPrefix(loginq.AskFlag, "--"), false, "a person is waiting: ask them the VPN server's questions (answers come on stdin)")
	return c
}

// serveStdin reads what spawnServeWith sends `vpn serve` on stdin after
// the ticket (readTicket): the SOCKS login for this session and a typed VPN password, one line each
// (with password), then the vault passphrase up to the end (with pass;
// vault.PassOnStdin).
func serveStdin(r io.Reader, password, pass bool) (socksUser, socksPass string, err error) {
	in := bufio.NewReader(r)
	if password {
		line, _ := in.ReadString('\n')
		if f := strings.Fields(line); len(f) == 3 && f[0] == "SOCKS" {
			socksUser, socksPass = f[1], f[2]
		}
		line, _ = in.ReadString('\n')
		netx.SessionSecret = strings.TrimRight(line, "\r\n")
	}
	if pass {
		err = vault.ReadPassStdin(in)
	}
	return socksUser, socksPass, err
}

// acceptLoop hands each connection on ln to serve until ln is closed. Any
// other accept error, such as running out of file descriptors, is logged
// and retried: a flood of local connections must not end the session.
func acceptLoop(ln net.Listener, logger *log.Logger, serve func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logger.Printf("accept: %v", err)
			time.Sleep(50 * time.Millisecond) // do not spin
			continue
		}
		go serve(c)
	}
}

// sessionUse is how a session's server tells it is idle: no client that
// logged in has a connection open, and none has for the vpn_idle setting.
// A long connection (a shell, a tunnel) is use for as long
// as it stays open; counting only new logins cut it at vpn_idle.
type sessionUse struct {
	last   atomic.Int64 // unix seconds of the last login or close
	active atomic.Int64 // logged-in connections open now
}

func (u *sessionUse) touch() { u.last.Store(time.Now().Unix()) }

// idleFor is how long the session has been unused at now: 0 while a
// logged-in connection is open.
func (u *sessionUse) idleFor(now time.Time) time.Duration {
	if u.active.Load() > 0 {
		return 0
	}
	return now.Sub(time.Unix(u.last.Load(), 0))
}

// conn is one client connection's part: loggedIn when it has logged in,
// done when it closes (always called; it counts only a logged-in one).
func (u *sessionUse) conn() (loggedIn, done func()) {
	var in atomic.Bool
	loggedIn = func() {
		if in.CompareAndSwap(false, true) {
			u.active.Add(1)
			u.touch()
		}
	}
	done = func() {
		if in.Load() {
			u.active.Add(-1)
			u.touch()
		}
	}
	return loggedIn, done
}

// spawnServe starts `komando vpn serve NAME` and waits for its SOCKS port;
// tests replace it.
var spawnServe = func(ctx context.Context, name, logFile string, wait time.Duration, s *store.VpnSession) (int, string, error) {
	return spawnServeWith(ctx, name, logFile, wait, "", s)
}

// spawnServeWith starts the session's server with a random SOCKS login
// (kept in s), a password a person typed and the vault passphrase, all on
// its stdin. Ctrl-C (ctx) while it waits stops that server: a VPN the
// person cancelled does not come up after all. A question of the VPN's
// server is not answered: see spawnServeAsking.
func spawnServeWith(ctx context.Context, name, logFile string, wait time.Duration, password string, s *store.VpnSession) (int, string, error) {
	return spawnServeAsking(ctx, name, logFile, wait, password, s, nil)
}

// serveRelay is how a started session server reaches the person (see
// loginq's relay): who asks the questions (nil: nobody is there), the host
// the VPN's server is (the VPN's own saved address, which the parent puts on
// every question) and what to do when the server keeps the last answer for a
// while.
type serveRelay struct {
	Ask     loginq.Ask
	Server  string
	Waiting func()
}

// relayPipes are the two pipes of a session server's relay as the start holds
// them: events from serve, answers to it.
type relayPipes struct {
	events     chan loginq.Event
	answers    *io.PipeWriter // nil when nobody answers
	r          *os.File
	closeChild func()
}

// attachServeRelay gives the command of a session server its relay: the
// flags, the pipe on descriptor 3 and, for a person, the stdin that stays
// open for the answers.
func attachServeRelay(c *exec.Cmd, relay *serveRelay) (*relayPipes, error) {
	p := &relayPipes{}
	c.Args = append(c.Args, loginq.RelayFlag)
	if relay.Ask != nil {
		pr, pw := io.Pipe()
		p.answers = pw
		c.Args = append(c.Args, loginq.AskFlag)
		if c.Stdin != nil {
			c.Stdin = io.MultiReader(c.Stdin, pr)
		} else {
			c.Stdin = pr
		}
	}
	r, closeChild, err := loginq.Attach(c)
	if err != nil {
		p.close()
		return nil, err
	}
	p.r, p.closeChild = r, closeChild
	p.events = make(chan loginq.Event, 8)
	go loginq.ReadEvents(r, p.events, relay.Server, term.CleanText)
	return p, nil
}

// started: serve has the child's end of the pipe now; this process must not
// hold it, or serve's end closing would never show here.
func (p *relayPipes) started() {
	if p != nil {
		p.closeChild()
	}
}

func (p *relayPipes) close() {
	if p == nil {
		return
	}
	if p.answers != nil {
		p.answers.Close()
	}
	if p.closeChild != nil {
		p.closeChild()
	}
	if p.r != nil {
		p.r.Close()
	}
}

// spawnServeAsking is spawnServeWith for a VPN whose own client may ask a
// question while it logs in. relay says who answers (nil: no relay, a
// question is not looked for). Each answer restarts the wait: a person takes
// their time.
func spawnServeAsking(ctx context.Context, name, logFile string, wait time.Duration, password string, s *store.VpnSession, relay *serveRelay) (int, string, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, "", err
	}
	c := serveCommand(self, name, password, s)
	var rp *relayPipes
	if relay != nil && relayAvailable {
		if rp, err = attachServeRelay(c, relay); err != nil {
			return 0, "", err
		}
		defer rp.close()
	}
	if err := sealTicket(c); err != nil {
		return 0, "", err
	}
	pid, err := background(c, logFile)
	if err != nil {
		return 0, "", err
	}
	rp.started()
	addr, needs, err := awaitServe(ctx, name, logFile, wait, rp, relay)
	if err != nil {
		_ = netx.Terminate(pid)
		return 0, "", err
	}
	if addr == "" {
		_ = netx.Terminate(pid)
		if needs != "" {
			return 0, "", &serveNeedsLogin{kind: needs}
		}
		b, _ := os.ReadFile(logFile)
		if k := loginq.NeedsLogin(string(b)); k != "" {
			return 0, "", &serveNeedsLogin{kind: k}
		}
		return 0, "", out.Errf(out.ExitConnect, "VPN_DOWN", "the message ends with its log; `komando vpn "+vpnKindWord(name)+" test "+name+"` tries again, and a person reads the whole log in "+logFile, "VPN %s did not start: %s", name, strings.TrimSpace(string(b)))
	}
	return pid, addr, nil
}

// awaitServe waits for serve's SOCKS address (READY in its log) and answers
// what it asks on the relay. It returns the address, or the kind of a
// question nobody could answer, or "" and nothing when serve gave up or the
// time ran out. Its error is Ctrl-C or the person's or a refused answer.
func awaitServe(ctx context.Context, name string, logFile string, wait time.Duration, rp *relayPipes, relay *serveRelay) (string, loginq.Kind, error) {
	var events <-chan loginq.Event
	if rp != nil {
		events = rp.events
	}
	for end := time.Now().Add(wait); time.Now().Before(end); {
		if err := ctx.Err(); err != nil {
			return "", "", stoppedBeforeUp(name, err)
		}
		b, _ := os.ReadFile(logFile)
		logText := string(b)
		if i := strings.Index(logText, "READY "); i >= 0 {
			return strings.TrimSpace(strings.SplitN(logText[i+6:], "\n", 2)[0]), "", nil
		}
		if strings.Contains(logText, "ERROR ") || (events == nil && loginq.NeedsLogin(logText) != "") {
			return "", "", nil
		}
		select {
		case ev, ok := <-events:
			if !ok {
				events = nil // serve closed its end: it ended
				continue
			}
			switch ev.Type {
			case loginq.EventNeeds:
				return "", ev.Kind, nil
			case loginq.EventWait:
				if relay.Waiting != nil {
					relay.Waiting()
				}
			case loginq.EventAsk:
				if relay.Ask == nil {
					continue // serve was not told a person is there; it does not ask
				}
				answer, err := relay.Ask(*ev.Question)
				if err == nil {
					err = loginq.SendAnswer(rp.answers, answer)
				}
				if err != nil {
					return "", "", err
				}
				end = time.Now().Add(wait)
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err := ctx.Err(); err != nil {
		return "", "", stoppedBeforeUp(name, err)
	}
	return "", "", nil
}

// stoppedBeforeUp is the stop for a start that Ctrl-C ended: nothing is left
// running.
func stoppedBeforeUp(name string, err error) error {
	e := toErr(err)
	e.Hint = "vpn " + name + " was stopped before it came up; nothing is left running"
	return e
}

// serveNeedsLogin is what spawnServeAsking returns when serve's login ended
// at a question and nobody could answer it.
type serveNeedsLogin struct{ kind loginq.Kind }

func (e *serveNeedsLogin) Error() string { return "the VPN login asks a person a question" }

// serveFailure turns what a failed start of serve returns into the stop for
// the VPN v: a question nobody could answer is VPN_LOGIN_REQUIRED with its
// reason.
func serveFailure(v *store.Vpn, err error) error {
	var n *serveNeedsLogin
	if !errors.As(err, &n) {
		return err
	}
	stop := netx.LoginRequiredAsking(v, n.kind)
	if !relayAvailable {
		// a person at the terminal gets the same stop, so say what they can do
		e := toErr(stop)
		e.Hint = "a question of a VPN's server cannot be asked on this system yet: type the code joined to the password at `komando vpn " + v.Kind + " start " + v.Name + "`, where the server takes it that way"
	}
	return stop
}

// relayAvailable: this system can give a session server a pipe for its questions
// (loginq.Supported; a variable for the tests).
var relayAvailable = loginq.Supported

// vpnServerOf is the host a VPN's server answers at, from the VPN's own
// saved address (an IPsec server; the first remote of an OpenVPN profile),
// "" when there is none to name.
func vpnServerOf(v *store.Vpn) string {
	if v.Kind == "openvpn" {
		text, err := vault.Resolve(v.ConfigRef)
		if err != nil {
			return ""
		}
		if cfg, err := openvpn.Parse(text); err == nil && len(cfg.Remotes) > 0 {
			return cfg.Remotes[0].Host
		}
		return ""
	}
	return sslvpn.PortalHost(v.Server)
}

// serveRelaySide is serve's end of the relay when it was started with one:
// its questions go to the start that began it, and (with ask) the answers
// come on stdin. nil when there is no relay.
func serveRelaySide(in *bufio.Reader, relay, ask bool, done <-chan struct{}) *loginq.Side {
	if !relay {
		return nil // descriptor 3 may be anything else; it is touched only when the start says it is the pipe
	}
	w := loginq.Writer()
	if w == nil {
		return nil
	}
	side := loginq.NewSide(w, in, done)
	if ask {
		netx.Ask = side.Asker()
	}
	return side
}

// vpnServeFail ends serve's work with err: a question nobody could answer is not
// an error of the VPN, and the start says so on the pipe (or, with no pipe, in
// the log); anything else is an ERROR line in the log.
func vpnServeFail(cl *call, side *loginq.Side, err error) error {
	if kind := netx.AskedFor(err); kind != "" {
		if !side.Needs(kind) {
			fmt.Fprintf(cl.out.W, "%s%s\n", loginq.NeedsLoginLine, kind)
		}
		return exitCode(1)
	}
	fmt.Fprintf(cl.out.W, "ERROR %v\n", err)
	return exitCode(1)
}

// serveCommand is the `komando vpn serve NAME` process (self is komando):
// a new SOCKS login, kept in s, and the typed password go to it on stdin,
// then the vault passphrase, never in its environment: it runs for long
// (serveStdin reads them). spawnServeWith puts its ticket first
// (sealTicket).
var serveCommand = func(self, name, password string, s *store.VpnSession) *exec.Cmd {
	c := exec.Command(self, "vpn", "serve", name, "--password-stdin")
	s.SocksUser, s.SocksPass = "k"+randToken(6), randToken(24)
	c.Stdin = strings.NewReader("SOCKS " + s.SocksUser + " " + s.SocksPass + "\n" + password + "\n")
	vault.PassOnStdin(c)
	return c
}
