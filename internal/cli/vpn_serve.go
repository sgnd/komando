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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/openvpn"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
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
// target for what the person saved (a forward's target: netx.GuardTarget,
// never this computer), client for a client of the proxy (netx.GuardRoute,
// never this computer nor the far end's own). A route whose network knows
// names of its own (a tailnet, a stack of its own) resolves them with its own
// lookup, which its closer offers; a session's closer offers the dialer its
// own proxy judges as a client's (netx.ClientDialer).
func guardedRoute(v *store.Vpn, d netx.Dialer, closer io.Closer) (target, client netx.Dialer) {
	var lookup netx.Lookup
	if r, ok := closer.(netx.Resolver); ok {
		lookup = r.LookupIPs
	}
	cd := d
	if c, ok := closer.(netx.ClientDialer); ok {
		cd = c.ClientDialer()
	}
	return netx.GuardTarget(v, d, lookup), netx.GuardRoute(v, cd, lookup)
}

// socksFailure is the reply code (RFC 1928) for a destination the proxy did not
// connect to: not allowed (2) for this computer's own address or the far end's,
// host unreachable (4) for a name that is not there, connection refused (5) for
// the rest.
func socksFailure(err error) byte {
	if proxyRefusal(err) != nil {
		return 2
	}
	if dns := (*net.DNSError)(nil); errors.As(err, &dns) {
		return 4
	}
	return 5
}

// dialFor dials addr for a client of the proxy, or, when the client logged in
// with the forward's login (netx.ForwardLogin), for what the person saved.
func (m *connMgr) dialFor(forward bool, addr string) (net.Conn, error) {
	if forward {
		return m.dial(addr)
	}
	return m.dialClient(addr)
}

// sessionConnMgr is the way a session's proxy dials through VPN v.
func sessionConnMgr(ctx context.Context, cl *call, st *store.State, v *store.Vpn, d netx.Dialer, closer io.Closer) *connMgr {
	target, client := guardedRoute(v, d, closer)
	return &connMgr{cl: cl, ctx: ctx, st: st, vpnDial: target, proxy: proxySide{route: v.Name, vpnClient: client}}
}

// proxySide is what a route's proxy judges a client by, beside connMgr's way
// to the far end.
type proxySide struct {
	route     string       // the route's name in the audit log
	vpnClient netx.Dialer  // a VPN route's dialer for a client (guardedRoute)
	far       farEnd       // an SSH route's server
	refusals  refusalAudit // the proxy's refusals, written down
}

// dialClient connects a client of the proxy to addr. A VPN route's client
// dialer judges for itself (guardedRoute). An SSH route's never reaches the
// server's own addresses: a name is resolved on the server
// (sshx.Client.LookupIPs), every answer judged against the server's own
// addresses (netx.SelfIP and those it learned, farEnd.own), the judged address
// dialled (netx.GuardFar). A site saved through the server is let through. A
// forward the person saves (-L) goes to its target through connMgr.dial.
func (m *connMgr) dialClient(addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(m.ctx, sshOpts(m.cl, m.st).ConnectTimeout)
	defer cancel()
	switch {
	case m.proxy.vpnClient != nil:
		return m.proxy.vpnClient(ctx, "tcp", addr)
	case m.vpnDial != nil:
		return nil, errors.New("the route has no dialer for a client") // a bug: guardedRoute gives both
	}
	c, err := m.get()
	if err != nil {
		return nil, err
	}
	f := &m.proxy.far
	through := func(_ context.Context, _, a string) (net.Conn, error) { return m.dial(a) }
	return netx.GuardFar(through, netx.Far{Lookup: f.lookup(ctx, c), Own: f.own(ctx, c), Saved: f.saved})(ctx, "tcp", addr)
}

// farEnd is what a tunnel's proxy knows of its server: the sites the person
// saved through it, the server's own addresses, and its recent answers.
type farEnd struct {
	sites []string // host:port of the sites saved with the server as their way (sitesThrough)

	once    sync.Once
	answers netx.Answers
	slots   chan struct{}

	log *log.Logger // the tunnel's log

	mu    sync.Mutex // held while the server's addresses are learned
	addrs []net.IP
	of    *sshx.Client // the connection they were learned on
	next  time.Time    // when they are learned again
}

var (
	// farLookupLimit bounds one command on the server (a lookup, the
	// addresses), from the moment it holds a slot
	farLookupLimit = 5 * time.Second
	// farOwnEvery is how long the server's addresses are taken as learned,
	// or as not to be had (no exec, no tool); a new connection to the server
	// learns them again at once
	farOwnEvery = 10 * time.Minute
	// farOwnRetry is how soon a server that was too slow is asked again
	farOwnRetry = time.Minute
)

func (f *farEnd) init() {
	f.once.Do(func() {
		f.answers.TTL, f.answers.Max = 30*time.Second, 256
		f.slots = make(chan struct{}, 4) // sshd lets a connection hold ten sessions (MaxSessions)
	})
}

func (f *farEnd) saved(addr string) bool {
	return slices.ContainsFunc(f.sites, func(s string) bool { return netx.SameDestination(addr, s) })
}

// lookup resolves a name on the server of c: an answer of the last 30 seconds,
// or one lookup that every dial of the same name shares. ctx, the dial's,
// bounds the wait for one of the route's four slots; the lookup itself then
// has farLookupLimit (NotAt's own limit would count the wait).
func (f *farEnd) lookup(ctx context.Context, c *sshx.Client) netx.Lookup {
	f.init()
	return func(_ context.Context, host string) ([]net.IP, error) {
		return f.answers.Lookup(ctx, host, func() ([]net.IP, error) {
			select {
			case f.slots <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			// the slot is freed when the server has answered the session's
			// opening, also after this dial gave up: four openings at most wait
			var once sync.Once
			free := func() { once.Do(func() { <-f.slots }) }
			lctx, cancel := context.WithTimeout(ctx, farLookupLimit)
			defer cancel()
			return c.LookupIPs(lctx, host, free)
		})
	}
}

// own says whether an address is one of the server's own (its interfaces and
// their broadcast addresses), learned on the first client's dial over a
// connection and again after farOwnEvery. A server whose addresses cannot be
// read matches nothing: only netx.SelfIP is judged there, the tunnel's log says so
// once, and it is tried again after farOwnEvery (no exec, neither ip nor
// ifconfig) or farOwnRetry (the server was slow to answer). Output past its
// cap keeps the addresses before it, and the log says so.
func (f *farEnd) own(ctx context.Context, c *sshx.Client) func(net.IP) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.of != c || !time.Now().Before(f.next) {
		lctx, cancel := context.WithTimeout(ctx, farLookupLimit)
		addrs, cut, err := c.OwnAddresses(lctx)
		cancel()
		if ctx.Err() == nil { // a dial that gave up learned nothing
			wait := farOwnEvery
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				wait = farOwnRetry
				f.logf("the proxy could not read the server's own addresses: it did not answer within %s; an address of its own networks is not recognised as the server's until it does (tried again in %s)", farLookupLimit, wait)
			case err != nil:
				f.logf("the proxy could not read the server's own addresses: neither ip nor ifconfig runs there; an address of its own networks is not recognised as the server's (tried again in %s)", wait)
			case cut:
				f.logf("the server listed more addresses than the proxy reads: the first %d are judged as the server's", len(addrs))
			}
			f.addrs, f.of, f.next = addrs, c, time.Now().Add(wait) // none after an error
		}
	}
	addrs := f.addrs
	return func(ip net.IP) bool { return slices.ContainsFunc(addrs, ip.Equal) }
}

// logf writes one line to the tunnel's log; without one, nothing.
func (f *farEnd) logf(format string, a ...any) {
	if f.log != nil {
		f.log.Printf(format, a...)
	}
}

// sitesThrough are the addresses (host:port) of the sites saved with server h
// as the last step of their way (--via): the person saved them, so a client of
// the proxy reaches them, also on the server's own addresses.
func sitesThrough(st *store.State, h *store.Host) []string {
	var out []string
	for _, c := range st.Conns {
		if c.Kind != "web" || c.Via == "" || h == nil {
			continue
		}
		steps := strings.Split(c.Via, ",")
		if !strings.EqualFold(strings.TrimSpace(steps[len(steps)-1]), h.Name) {
			continue
		}
		if t, err := driver.Parse(c.URL); err == nil {
			out = append(out, t.Address)
		}
	}
	slices.Sort(out)
	return out
}

// refuseClient answers a client whose destination the proxy did not connect
// to. A refusal of the guard is logged without the destination (a page chose
// it) and written down (refusalAudit).
func refuseClient(conn net.Conn, cm *connMgr, logger *log.Logger, addr string, err error) {
	if oe := proxyRefusal(err); oe != nil {
		logger.Printf("socks: refused: %s", oe.Message)
		cm.proxy.refusals.note(cm, oe.Code)
	} else {
		logger.Printf("socks dial %q: %v", addr, err)
	}
	conn.Write([]byte{5, socksFailure(err), 0, 1, 0, 0, 0, 0, 0, 0})
}

// proxyRefusal is a refusal of the proxy's guard (this computer's own
// addresses, the far end's), or nil.
func proxyRefusal(err error) *out.Error {
	if oe := (*out.Error)(nil); errors.As(err, &oe) && (oe.Code == netx.OwnAddressDenied || oe.Code == netx.FarOwnAddressDenied) {
		return oe
	}
	return nil
}

// refusalAudit writes the proxy's refusals to the audit log, one record per
// code a minute at most, with how many it left out: a page can ask again and
// again, and the log is not to fill up with it. The record names the route
// and the code, never the destination (a page chose it).
type refusalAudit struct {
	mu   sync.Mutex
	last map[string]time.Time
	left map[string]int
}

// refusalEvery is how often a refusal of one code is written down.
var refusalEvery = time.Minute

func (r *refusalAudit) note(m *connMgr, code string) {
	r.mu.Lock()
	now := time.Now()
	if r.last == nil {
		r.last, r.left = map[string]time.Time{}, map[string]int{}
	}
	if t, ok := r.last[code]; ok && now.Sub(t) < refusalEvery {
		r.left[code]++
		r.mu.Unlock()
		return
	}
	r.last[code] = now
	left := r.left[code]
	r.left[code] = 0
	r.mu.Unlock()
	refusalNoted(m, code, left)
}

// refusalNoted writes one refusal down (writeRefusal); tests count the calls.
var refusalNoted = writeRefusal

// writeRefusal is the audit record of a refusal: the route, the code, and how
// many of the same code were left out since the last record.
func writeRefusal(m *connMgr, code string, left int) {
	auditEvent(m.cl, m.st, "proxy.refused", []string{m.proxy.route}, "", false, map[string]any{"error_code": code, "left_out": left})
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
			side = serveRelaySide(relay, ask)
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
			d, closer, err := openRouteDirect(ctx, v, serveConnectTimeout(st))
			side.LoginDone()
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
			side.Ready(ln.Addr().String())
			side.Close() // the start is gone now: a later question of the server ends the session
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
						fmt.Fprintf(cl.out.W, "%s ENDED %s (after %s)\n", time.Now().Format("2006/01/02 15:04:05"), loginq.OneLine(e.Err().Error()), time.Since(started).Round(time.Second))
					}
					ln.Close()
				}()
			}
			cm := sessionConnMgr(ctx, cl, st, v, d, closer)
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
	c.Flags().BoolVar(&passStdin, strings.TrimPrefix(vault.PassStdinFlag, "--"), false, "then read the vault passphrase from stdin (vpn KIND start passes it)")
	c.Flags().BoolVar(&relay, strings.TrimPrefix(loginq.RelayFlag, "--"), false, "tell the start that began this process what the login needs, on descriptor 3")
	c.Flags().BoolVar(&ask, strings.TrimPrefix(loginq.AskFlag, "--"), false, "a person is waiting: ask them the VPN server's questions (answers come on descriptor 4)")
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
// server is not answered (see spawnServeAsking): it ends the start with
// VPN_LOGIN_REQUIRED.
func spawnServeWith(ctx context.Context, name, logFile string, wait time.Duration, password string, s *store.VpnSession) (int, string, error) {
	return spawnServeAsking(ctx, name, logFile, wait, password, s, &serveRelay{})
}

// serveRelay is how a started session server reaches the start (see
// loginq's relay): who answers its questions (nil: nobody is there), the
// host the VPN's server is (the VPN's own saved address, which the start
// puts on every question) and what to do when the server keeps the last
// answer for a while.
type serveRelay struct {
	Ask     loginq.Ask
	Server  string
	Waiting func()
}

// relayPipes are the pipes of a session server's relay as the start holds
// them: events from serve, answers to it.
type relayPipes struct {
	*loginq.Pipes
	events chan loginq.Event
	quit   chan struct{}
}

// attachServeRelay gives the command of a session server its relay: the
// flags and the pipes on descriptors 3 and, for a person, 4.
func attachServeRelay(c *exec.Cmd, relay *serveRelay) (*relayPipes, error) {
	p, err := loginq.Attach(c, relay.Ask != nil)
	if err != nil {
		return nil, err
	}
	c.Args = append(c.Args, loginq.RelayFlag)
	if relay.Ask != nil {
		c.Args = append(c.Args, loginq.AskFlag)
	}
	rp := &relayPipes{Pipes: p, events: make(chan loginq.Event, 8), quit: make(chan struct{})}
	go loginq.ReadEvents(p.Events, rp.events, rp.quit, relay.Server, term.CleanText)
	return rp, nil
}

// started: serve has the child's ends of the pipes now; this process must
// not hold them, or serve's end closing would never show here.
func (p *relayPipes) started() {
	if p != nil {
		p.Started()
	}
}

func (p *relayPipes) close() {
	if p == nil {
		return
	}
	close(p.quit)
	p.Close()
}

// spawnServeAsking is spawnServeWith for a VPN whose own client may ask a
// question while it logs in. relay says who answers. Where the system has
// pipes for a child, serve tells the start everything on them (a question,
// up, failed) and its log is not read for any of it; elsewhere the start
// reads serve's own lines in the log. Each answer restarts the wait: a
// person takes their time.
func spawnServeAsking(ctx context.Context, name, logFile string, wait time.Duration, password string, s *store.VpnSession, relay *serveRelay) (int, string, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, "", err
	}
	c := serveCommand(self, name, password, s)
	var rp *relayPipes
	if relayAvailable {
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
	var addr string
	var needs loginq.Kind
	if rp != nil {
		addr, needs, err = awaitRelay(ctx, name, wait, rp, relay)
	} else {
		addr, needs, err = awaitLog(ctx, name, logFile, wait)
	}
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
		return 0, "", out.Errf(out.ExitConnect, "VPN_DOWN", "the message ends with its log; `komando vpn "+vpnKindWord(name)+" test "+name+"` tries again, and a person reads the whole log in "+logFile, "VPN %s did not start: %s", name, strings.TrimSpace(string(b)))
	}
	return pid, addr, nil
}

// awaitRelay waits for serve's events: up, failed, a question it asks (put
// to relay.Ask) or one nobody could answer. It returns the SOCKS address, or
// the kind of a question nobody could answer, or "" and nothing when serve
// failed, ended or the time ran out. Its error is Ctrl-C or the person's or
// a refused answer. The log is not read: what serve's server sends may be in
// it.
func awaitRelay(ctx context.Context, name string, wait time.Duration, rp *relayPipes, relay *serveRelay) (string, loginq.Kind, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", "", stoppedBeforeUp(name, ctx.Err())
		case <-timer.C:
			return "", "", nil
		case ev, ok := <-rp.events:
			if !ok {
				return "", "", nil // serve ended
			}
			switch ev.Type {
			case loginq.EventReady:
				return ev.Addr, "", nil
			case loginq.EventError:
				return "", "", nil
			case loginq.EventNeeds:
				return "", ev.Kind, nil
			case loginq.EventWait:
				if relay.Waiting != nil {
					relay.Waiting()
				}
			case loginq.EventAsk:
				if relay.Ask == nil || rp.Answers == nil {
					continue // serve was not told a person is there; it does not ask
				}
				answer, err := relay.Ask(*ev.Question)
				if err == nil {
					err = loginq.SendAnswer(rp.Answers, answer)
				}
				if err != nil {
					return "", "", err
				}
				timer.Reset(wait)
			}
		}
	}
}

// awaitLog waits for serve's own lines in its log, on a system with no pipe
// for a child: READY and its address, ERROR, or NEEDS_LOGIN and the kind of
// a question nobody could answer, each at the start of a line.
func awaitLog(ctx context.Context, name, logFile string, wait time.Duration) (string, loginq.Kind, error) {
	var addr string
	var needs loginq.Kind
	waitFor(wait, func() bool {
		if ctx.Err() != nil {
			return true
		}
		b, _ := os.ReadFile(logFile)
		text := string(b)
		if a, ok := loginq.LogLine(text, "READY "); ok {
			if loginq.LocalAddr(a) {
				addr = a
			}
			return true
		}
		if _, ok := loginq.LogLine(text, "ERROR "); ok {
			return true
		}
		needs = loginq.NeedsLogin(text)
		return needs != ""
	})
	if err := ctx.Err(); err != nil {
		return "", "", stoppedBeforeUp(name, err)
	}
	return addr, needs, nil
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
		// (the hint is set on the stop's own error, which stop returns)
		toErr(stop).Hint = "a question of a VPN's server cannot be asked on this system yet: type the code joined to the password at `komando vpn " + v.Kind + " start " + v.Name + "`, where the server takes it that way"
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
// it tells the start how the login goes and, with ask, its questions go to
// the start and the answers come back on descriptor 4. nil when there is no
// relay.
func serveRelaySide(relay, ask bool) *loginq.Side {
	if !relay || !loginq.Supported {
		return nil // descriptors 3 and 4 may be anything else; they are touched only when the start says they are the pipes
	}
	side := loginq.NewSide(loginq.ChildEnds(ask))
	if ask {
		netx.Ask = side.Asker()
	}
	return side
}

// vpnServeFail ends serve's work with err: a question nobody could answer is not
// an error of the VPN, and the start is told so on the pipe (or, with no pipe, in
// the log); anything else is an ERROR line in the log, on one line so that a
// server's words in it cannot start a line of their own, and a failure on the
// pipe.
func vpnServeFail(cl *call, side *loginq.Side, err error) error {
	if kind := netx.AskedFor(err); kind != "" {
		if !side.Needs(kind) {
			fmt.Fprintf(cl.out.W, "%s%s\n", loginq.NeedsLoginLine, kind)
		}
		return exitCode(1)
	}
	fmt.Fprintf(cl.out.W, "ERROR %s\n", loginq.OneLine(err.Error()))
	side.Failed()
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
