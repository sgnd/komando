package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// Tunnels run as detached background komando processes so that an agent's
// tool call returns immediately while the forward stays up.

// newID is a tunnel's ID: its prefix, the start time and four random bytes.
func newID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + time.Now().UTC().Format("0102-150405") + "-" + hex.EncodeToString(b)
}

// tunnelCmd is the tunnel group of today's tree, left with the one command
// that tunnel start starts in the background (tunnel serve). The commands a
// person types are `host ssh tunnel VERB`.
func tunnelCmd() *cobra.Command {
	c := &cobra.Command{Use: "tunnel", Short: "Background port forwarding: start, see, stop", Hidden: true}
	c.AddCommand(tunnelServeCmd())
	return c
}

// tunnelServeCommand is the background `komando tunnel serve ID` process
// (self is komando); tests put a stand-in here.
var tunnelServeCommand = func(self string, args []string) *exec.Cmd { return exec.Command(self, args...) }

// tunnelInfo is a started (or, under --dry-run, planned) tunnel.
type tunnelInfo struct {
	ID           string `json:"id,omitempty"`
	Host         string `json:"host"`
	Via          string `json:"via,omitempty"`
	Conn         string `json:"conn,omitempty"`
	Kind         string `json:"kind"`
	Spec         string `json:"spec"`
	Listen       string `json:"listen,omitempty"`
	RemoteListen string `json:"remote_listen,omitempty"` // -R: the address is on the server
	ListenOn     string `json:"listen_on,omitempty"`     // -R: which server
	Target       string `json:"target,omitempty"`
	PID          int    `json:"pid,omitempty"`
	Log          string `json:"log,omitempty"`
	would        bool
}

func (t tunnelInfo) Text() string {
	listen := t.Listen
	if listen == "" {
		listen = t.Spec
	}
	var line string
	switch t.Kind {
	case "remote":
		line = fmt.Sprintf("%s on %s -> %s on this computer", listen, t.Host, t.Target)
	case "dynamic":
		line = fmt.Sprintf("SOCKS5 proxy on %s (this computer), through %s", listen, t.Host)
	default:
		dest := t.Target
		if t.Conn != "" {
			dest = t.Conn + " (" + t.Target + ")"
		}
		line = fmt.Sprintf("%s (this computer) -> %s, through %s", listen, dest, t.Host)
	}
	if t.would {
		return "would start a tunnel: " + line + "\n"
	}
	return "tunnel " + t.ID + " is up: " + line + "\nstop it with: komando host ssh tunnel stop " + t.ID + "\n"
}

func tunnelStartCmd() *cobra.Command {
	var l, r, d string
	var port int
	c := &cobra.Command{
		Use:   "start TARGET (-L SPEC | -R SPEC | -D SPEC)",
		Short: "Start a background tunnel",
		Long: `With a conn name and no -L/-R/-D, the tunnel leads to that conn through its --via path:
point your database app or psql at the local address it prints. With a server, give one of -L, -R or -D.`,
		Example: `  komando host ssh tunnel start prod-db               # localhost:<free port> -> prod-db
  komando host ssh tunnel start prod-db --port 15432
  komando host ssh tunnel start web1 -L 8080:localhost:80
  komando host ssh tunnel start bastion -D 1080       # SOCKS proxy`,
		Args: cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			conn, via := "", ""
			if cmd.Flags().Changed("port") && (l != "" || r != "" || d != "") {
				return out.Usage("--port is for a conn; with -L, -R or -D the port goes in the spec")
			}
			if l == "" && r == "" && d == "" {
				st, err := loadState()
				if err != nil {
					return err
				}
				c, err := tunnelConn(cl, st, args[0])
				if err != nil {
					return err
				}
				t, err := driver.Parse(c.URL)
				if err != nil {
					return err
				}
				conn, via = c.Name, c.Via
				l = fmt.Sprintf("127.0.0.1:%d:%s", port, t.DialAddress())
			}
			n := 0
			kind, spec := "", ""
			for k, v := range map[string]string{"local": l, "remote": r, "dynamic": d} {
				if v != "" {
					n++
					kind, spec = k, v
				}
			}
			if n != 1 {
				return out.Usage("exactly one of -L, -R, -D is required")
			}
			ts, err := parseTunnel(kind, spec)
			if err != nil {
				return err
			}
			if err := guardBind(cl, ts); err != nil {
				return err
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			if v, ok := st.Vpns[args[0]]; ok && via == "" {
				via = v.Name // a tunnel into a VPN: -L or -D through it
			}
			var h *store.Host
			var vpn *store.Vpn
			if via != "" {
				h, vpn, err = resolveVia(st, via)
			} else {
				h, err = singleHost(cl, st, args[0])
			}
			if err != nil {
				return err
			}
			if vpn != nil && kind == "remote" {
				return out.Usage("-R needs a server at the end of the path; a VPN cannot listen for you")
			}
			if err := tunnelGuard(cl, st, h, kind); err != nil {
				return err
			}
			hostName := via
			if h != nil {
				hostName = h.Name
			}
			if cl.dryRun() {
				cl.out.Print("tunnel.start", tunnelInfo{Host: hostName, Via: via, Conn: conn, Kind: kind, Spec: spec, Target: ts.TargetAddr, would: true}, nil)
				return nil
			}
			if err := localPortFree(kind, ts.BindAddr); err != nil {
				return err
			}
			if vpn != nil && netx.RestartUnguarded(cmd.Context(), vpn, kind == "dynamic") {
				fmt.Fprintf(cl.out.Err, "komando: VPN %s has a session an older komando started.\n", vpn.Name)
				fmt.Fprintln(cl.out.Err, "komando: Its proxy does not check every destination a client asks for, so")
				fmt.Fprintln(cl.out.Err, "komando: it was stopped, and a new one starts now.")
			}
			logins, err := pathLogins(cl, st, h) // tunnel serve asks nobody: typed now
			if err != nil {
				return err
			}
			id := newID("t")
			logPath := store.Path("tunnels", id+".log")
			if err := logDir("tunnels", st); err != nil {
				return err
			}
			t := &store.Tunnel{ID: id, Host: hostName, Via: via, Conn: conn, Kind: kind, Spec: spec, LogFile: logPath, StartedAt: time.Now().UTC()}
			if err := store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error { s.Tunnels[id] = t; return nil }); err != nil {
				return err
			}
			self, err := os.Executable()
			if err != nil {
				return err
			}
			lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			p, err := startTunnelServe(tunnelServeProcess(cl, self, id, logins), lf)
			if err != nil {
				return err
			}
			lf.Close()
			pid := p.Process.Pid
			if err := recordTunnel(cl, id, p.Process); err != nil {
				return err
			}
			info := tunnelInfo{ID: id, Host: hostName, Via: via, Conn: conn, Kind: kind, Spec: spec, Target: ts.TargetAddr, PID: pid, Log: logPath}
			return tunnelWait(cl, cmd.Context(), st, info, ts.BindAddr, sshOpts(cl, st).ConnectTimeout+5*time.Second)
		}),
	}
	c.Flags().StringVarP(&l, "local", "L", "", "local forward [bind:]LPORT:RHOST:RPORT")
	c.Flags().StringVarP(&r, "remote", "R", "", "remote forward [rbind:]RPORT:LHOST:LPORT")
	c.Flags().StringVarP(&d, "dynamic", "D", "", "SOCKS5 proxy [bind:]PORT")
	c.Flags().IntVar(&port, "port", 0, "with a conn: the local port (default: a free one)")
	return c
}

// recordTunnel records the process a tunnel runs in, with when it
// started (so tunnel stop never signals a later process on its pid), and
// lets it go.
func recordTunnel(cl *call, id string, p *os.Process) error {
	pid := p.Pid
	start, err := netx.RecordStart(pid)
	_ = p.Release()
	_ = store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error {
		if x, ok := s.Tunnels[id]; ok {
			x.PID, x.ProcStart = pid, start
		}
		return nil
	})
	return err
}

// tunnelWait waits for the READY or ERROR line of the tunnel process that
// tunnel start started (info: its ID, pid and log), and prints the tunnel
// or why it did not start. Ctrl-C (ctx) ends that process, so a tunnel the
// person cancelled does not come up after all.
func tunnelWait(cl *call, ctx context.Context, st *store.State, info tunnelInfo, bind string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	undo := func() {
		_ = netx.Terminate(info.PID)
		_ = store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error { delete(s.Tunnels, info.ID); return nil })
	}
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			undo()
			_ = os.Remove(info.Log)
			e := toErr(err)
			e.Hint = "the tunnel was stopped before it came up; nothing is left running (`komando host ssh tunnel list` shows the rest)"
			return e
		}
		b, _ := os.ReadFile(info.Log)
		s := string(b)
		if i := strings.Index(s, "READY "); i >= 0 {
			addr := strings.TrimSpace(strings.SplitN(s[i+6:], "\n", 2)[0])
			audit(cl, st, "tunnel.start", []string{info.Host}, "", true, map[string]any{"kind": info.Kind, "spec": info.Spec, "id": info.ID})
			info.Listen = addr
			if info.Kind == "remote" {
				info.RemoteListen, info.ListenOn = addr, info.Host
			}
			cl.out.Print("tunnel.start", info, nil)
			return nil
		}
		if i := strings.Index(s, "ERROR "); i >= 0 {
			_ = store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error { delete(s.Tunnels, info.ID); return nil })
			_ = os.Remove(info.Log) // the error says what it held
			return tunnelErr(strings.TrimSpace(strings.SplitN(s[i+6:], "\n", 2)[0]), info.Kind, info.Host, bind)
		}
		time.Sleep(150 * time.Millisecond)
	}
	undo()
	return tunnelTimeout(info.Host, info.Log)
}

// tunnelConn finds the conn a tunnel leads to. Only conns reached through
// --via need one; the others are already reachable from this computer.
func tunnelConn(cl *call, st *store.State, expr string) (*store.Conn, error) {
	sel, err := resolveSelection(cl, st, expr)
	if err != nil {
		return nil, err
	}
	if len(sel.Hosts) > 0 || len(sel.Conns) != 1 {
		return nil, out.Usage("give -L, -R or -D for a server, or the name of one conn")
	}
	c := sel.Conns[0]
	t, err := driver.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	if t.Kind.File {
		return nil, out.Usage("%s is a local file; it needs no tunnel", c.Name)
	}
	if c.Via == "" {
		return nil, out.Errf(out.ExitUsage, "NO_TUNNEL_NEEDED", "connect to "+t.Address+" directly",
			"%s has no --via, so it is reachable without a tunnel", c.Name)
	}
	return c, nil
}

type tunnelRow struct {
	*store.Tunnel
	Alive  bool   `json:"alive"`
	Listen string `json:"listen,omitempty"`
}

type tunnelList struct {
	Count   int         `json:"count"`
	Tunnels []tunnelRow `json:"tunnels"`
}

func (l tunnelList) Text() string {
	if len(l.Tunnels) == 0 {
		return term.NoneYet("tunnels", "host ssh tunnel start TARGET -L SPEC")
	}
	rows := [][]string{}
	for _, t := range l.Tunnels {
		state := "up"
		if !t.Alive {
			state = "dead (removed)"
		}
		listen, to := tunnelEnds(t)
		rows = append(rows, []string{t.ID, t.Host, t.Kind, listen, to, state, humanAge(time.Since(t.StartedAt))})
	}
	return textTable([]string{"id", "host", "kind", "listen", "to", "state", "age"}, rows)
}

// tunnelEnds is where a tunnel listens and where it leads, for text output.
func tunnelEnds(t tunnelRow) (listen, to string) {
	listen = t.Listen
	if t.Kind == "remote" && listen != "" {
		listen += " on " + t.Host
	}
	to = t.Spec
	if ts, err := parseTunnel(t.Kind, t.Spec); err == nil && ts.TargetAddr != "" {
		to = ts.TargetAddr
		if t.Conn != "" {
			to = t.Conn
		}
	}
	return listen, to
}

// tunnelListen is the address the tunnel's process said it listens on.
func tunnelListen(t *store.Tunnel) string {
	b, err := os.ReadFile(t.LogFile)
	if err != nil {
		return ""
	}
	i := strings.Index(string(b), "READY ")
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(string(b)[i+6:], "\n", 2)[0])
}

func tunnelListCmd() *cobra.Command {
	var limit int
	c := &cobra.Command{
		Use:   "list",
		Short: "List tunnels and whether each is up",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			rows := []tunnelRow{}
			var dead []string
			st, err := loadState()
			if err != nil {
				return err
			}
			for _, t := range st.Tunnels {
				r := tunnelRow{Tunnel: t, Alive: tunnelAlive(t), Listen: tunnelListen(t)}
				if !r.Alive {
					dead = append(dead, t.ID)
				}
				rows = append(rows, r)
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].StartedAt.Before(rows[j].StartedAt) })
			if len(dead) > 0 {
				_ = store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error {
					for _, id := range dead {
						delete(s.Tunnels, id)
					}
					return nil
				})
			}
			rows = cutRows(cl, rows, limit)
			cl.out.Print("tunnel.list", tunnelList{Count: len(rows), Tunnels: rows}, nil)
			return nil
		}),
	}
	limitFlag(c, &limit, 0, "tunnels")
	return c
}

func tunnelStopCmd() *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "stop [TUNNEL...]",
		Short: "Stop tunnels by ID (--all for every tunnel)",
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if !all && len(args) == 0 {
				return out.Usage("give tunnel IDs or --all")
			}
			if all && len(args) > 0 {
				return out.Errf(out.ExitUsage, "USAGE", "use `komando host ssh tunnel stop --all` or `komando host ssh tunnel stop "+strings.Join(args, " ")+"`", "--all stops every tunnel; give IDs or --all, not both")
			}
			stopped := []string{}
			err := store.UpdateRuntime(cl.storeWrite(), func(s *store.State) error {
				ids := args
				if all {
					ids = nil
					for id := range s.Tunnels {
						ids = append(ids, id)
					}
				}
				for _, id := range ids {
					t, ok := s.Tunnels[id]
					if !ok {
						return out.NotFound("tunnel", id)
					}
					if tunnelAlive(t) && !cl.dryRun() {
						_ = netx.Terminate(t.PID)
					}
					delete(s.Tunnels, id)
					stopped = append(stopped, id)
				}
				return nil
			})
			if err != nil {
				return err
			}
			if cl.dryRun() {
				cl.out.Print("tunnel.stop", textAs{map[string]any{"would_stop": stopped}, stoppedText(cl, stopped)}, nil)
				return nil
			}
			if len(stopped) > 0 {
				audit(cl, nil, "tunnel.stop", stopped, "", true, nil)
			}
			cl.out.Print("tunnel.stop", textAs{map[string]any{"stopped": stopped}, stoppedText(cl, stopped)}, nil)
			return nil
		}),
	}
	c.Flags().BoolVar(&all, "all", false, "stop all tunnels")
	return c
}

// tunnelServeCmd is the hidden daemon entry point.
func tunnelServeCmd() *cobra.Command {
	var passStdin, loginsStdin bool
	c := &cobra.Command{
		Use:    "serve ID",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			logger := log.New(cl.out.W, "", log.LstdFlags)
			fail := func(err error) error { return serveFail(cl, err) }
			st, err := serveState(cl, loginsStdin, passStdin)
			if err != nil {
				return fail(err)
			}
			t, ok := st.Tunnels[args[0]]
			if !ok {
				return fail(fmt.Errorf("tunnel %s not found", args[0]))
			}
			var h *store.Host
			var vpn *store.Vpn
			if t.Via != "" {
				h, vpn, err = resolveVia(st, t.Via)
			} else {
				h, err = singleHost(cl, st, t.Host)
			}
			if err != nil {
				return fail(err)
			}
			spec, err := parseTunnel(t.Kind, t.Spec)
			if err != nil {
				return fail(err)
			}
			ctx := cmd.Context()
			cm := &connMgr{cl: cl, ctx: ctx, st: st, h: h, proxy: proxySide{route: cmp.Or(t.Host, t.Via, t.ID), far: farEnd{sites: sitesThrough(st, h)}}}
			if vpn != nil {
				if netx.RestartUnguarded(ctx, vpn, spec.Kind == "dynamic") {
					logger.Printf("the session of VPN %s was started by an older komando, whose proxy does not check every destination a client asks for: it was stopped, and a new one starts now", vpn.Name)
				}
				d, closer, err := openRoute(ctx, vpn, sshOpts(cl, st).ConnectTimeout)
				if err != nil {
					return fail(err)
				}
				defer closer.Close()
				cm.vpnDial, cm.proxy.vpnClient = guardedRoute(vpn, d, closer)
			} else if _, err := cm.get(); err != nil {
				return fail(err)
			}
			var ln net.Listener
			if spec.Kind == "remote" {
				c, _ := cm.get()
				ln, err = c.Listen("tcp", spec.BindAddr)
			} else {
				ln, err = net.Listen("tcp", spec.BindAddr)
			}
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(cl.out.W, "READY %s\n", ln.Addr().String())
			go func() { <-ctx.Done(); ln.Close() }()
			for {
				conn, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return nil
					}
					if spec.Kind == "remote" {
						return fail(fmt.Errorf("remote listener closed: %v", err))
					}
					logger.Printf("accept: %v", err)
					time.Sleep(50 * time.Millisecond) // out of file descriptors: do not spin
					continue
				}
				go func(conn net.Conn) {
					defer conn.Close()
					switch spec.Kind {
					case "local":
						rc, err := cm.dial(spec.TargetAddr)
						if err != nil {
							logger.Printf("dial %s: %v", spec.TargetAddr, err)
							return
						}
						pipe(conn, rc)
					case "remote":
						lc, err := net.DialTimeout("tcp", spec.TargetAddr, 10*time.Second)
						if err != nil {
							logger.Printf("dial local %s: %v", spec.TargetAddr, err)
							return
						}
						pipe(conn, lc)
					case "dynamic":
						socks5(conn, cm, logger)
					}
				}(conn)
			}
		}),
	}
	c.Flags().BoolVar(&passStdin, strings.TrimPrefix(vault.PassStdinFlag, "--"), false, "read the vault passphrase from stdin (tunnel start passes it)")
	c.Flags().BoolVar(&loginsStdin, strings.TrimPrefix(loginsStdinFlag, "--"), false, "first read the passwords of login-ask servers from stdin (tunnel start passes them)")
	return c
}

// startTunnelServe starts the `tunnel serve ID` process (pargs) of
// tunnel start, logging to lf, with its ticket (guard_spawn.go) and the
// vault passphrase on its stdin, not in its environment: it runs for long.
func startTunnelServe(p *exec.Cmd, lf *os.File) (*exec.Cmd, error) {
	p.Stdout, p.Stderr = lf, lf
	p.SysProcAttr = detachAttr()
	vault.PassOnStdin(p)
	if err := sealTicket(p); err != nil {
		return nil, err
	}
	return p, p.Start()
}

// serveState is tunnel serve's inventory, after what tunnel start wrote
// on its stdin, in this order: its ticket, the passwords typed for the
// login-ask servers on the way (loginsStdin), and the vault passphrase
// when it sent one (vault.PassOnStdin). tunnel serve asks nobody.
func serveState(cl *call, loginsStdin, passStdin bool) (*store.State, error) {
	cl.logins.background = true
	in := bufio.NewReader(cl.stdin)
	ticket := readTicket(in)
	if loginsStdin {
		if err := readLogins(cl, in); err != nil {
			if terr := checkTicket(cl, ticket, "tunnel serve", "host ssh tunnel start"); terr != nil {
				return nil, terr // run by hand
			}
			return nil, err
		}
	}
	if passStdin {
		if err := vault.ReadPassStdin(in); err != nil {
			return nil, err
		}
	}
	if err := checkTicket(cl, ticket, "tunnel serve", "host ssh tunnel start"); err != nil {
		return nil, err
	}
	return loadState()
}

// connMgr reconnects the SSH client when it drops (local/dynamic forwards).
type connMgr struct {
	cl      *call // the call it works for
	mu      sync.Mutex
	ctx     context.Context
	st      *store.State
	h       *store.Host
	c       *sshx.Client
	vpnDial netx.Dialer // set when the path is only a VPN: what the person saved
	proxy   proxySide   // what the route's proxy judges a client by (vpn_serve.go)
}

func (m *connMgr) get() (*sshx.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.c != nil {
		return m.c, nil
	}
	c, err := sshx.Dial(m.ctx, m.st, m.h, sshOpts(m.cl, m.st))
	if err != nil {
		return nil, err
	}
	m.c = c
	return c, nil
}

func (m *connMgr) dial(addr string) (net.Conn, error) {
	if m.vpnDial != nil {
		ctx, cancel := context.WithTimeout(m.ctx, sshOpts(m.cl, m.st).ConnectTimeout)
		defer cancel()
		return m.vpnDial(ctx, "tcp", addr)
	}
	for attempt := 0; attempt < 2; attempt++ {
		c, err := m.get()
		if err != nil {
			return nil, err
		}
		conn, err := c.Dial("tcp", addr)
		if err == nil {
			return conn, nil
		}
		var oe *net.OpError
		if errors.As(err, &oe) || strings.Contains(err.Error(), "open failed") {
			return nil, err // remote refused: connection itself is fine
		}
		m.mu.Lock()
		if m.c == c {
			m.c.Close()
			m.c = nil
		}
		m.mu.Unlock()
	}
	return nil, errors.New("ssh reconnect failed")
}

func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	b.Close()
}

// socks5 implements the no-auth CONNECT subset of RFC 1928.
func socks5(conn net.Conn, cm *connMgr, logger *log.Logger) {
	socks5Auth(conn, cm, logger, "", "", nil)
}

// socksHandshake is how long a SOCKS5 client has to log in and say where
// it goes; one that stays silent must not hold a goroutine forever.
var socksHandshake = 30 * time.Second

// socks5Auth serves one SOCKS5 client; with user set it must log in
// (RFC 1929), so other users of this computer cannot use the port.
// loggedIn, if set, runs once the client has logged in, never before.
func socks5Auth(conn net.Conn, cm *connMgr, logger *log.Logger, user, pass string, loggedIn func()) {
	_ = conn.SetDeadline(time.Now().Add(socksHandshake))
	r := bufio.NewReader(conn)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	forward := false
	if user == "" {
		conn.Write([]byte{5, 0})
	} else {
		if !bytes.Contains(methods, []byte{2}) {
			conn.Write([]byte{5, 0xff})
			return
		}
		conn.Write([]byte{5, 2})
		v := make([]byte, 2)
		if _, err := io.ReadFull(r, v); err != nil || v[0] != 1 {
			return
		}
		u := make([]byte, v[1])
		if _, err := io.ReadFull(r, u); err != nil {
			return
		}
		pl, err := r.ReadByte()
		if err != nil {
			return
		}
		p := make([]byte, pl)
		if _, err := io.ReadFull(r, p); err != nil {
			return
		}
		forward = subtle.ConstantTimeCompare(u, []byte(user+netx.ForwardLogin)) == 1 // what the person saved (netx.ForwardLogin)
		if subtle.ConstantTimeCompare(u, []byte(user)) != 1 && !forward || subtle.ConstantTimeCompare(p, []byte(pass)) != 1 {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
	}
	if loggedIn != nil {
		loggedIn()
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil || req[1] != 1 {
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		l, err := r.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
	dial := cm.dialClient
	if forward {
		dial = cm.dial
	}
	rc, err := dial(addr)
	if err != nil {
		refuseClient(conn, cm, logger, addr, err)
		return
	}
	_ = conn.SetDeadline(time.Time{}) // the stream itself may stay idle
	conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	if n := r.Buffered(); n > 0 {
		b, _ := r.Peek(n)
		rc.Write(b)
	}
	pipe(conn, rc)
}

// stoppedText is tunnel stop's text: the tunnels it stopped, or none.
func stoppedText(cl *call, ids []string) out.Texter {
	return textFn(func() string {
		switch {
		case len(ids) == 0:
			return "no tunnels were running\n"
		case cl.dryRun():
			return "would stop " + term.JoinAnd(ids) + "\n"
		}
		return "stopped " + term.JoinAnd(ids) + "\n"
	})
}
