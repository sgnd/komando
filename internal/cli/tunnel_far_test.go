package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// farSSHD is an SSH server that stands in for the far end of a tunnel: its
// getent answers what a test says for each name (one output per lookup, the
// last repeats), and a forward (direct-tcpip) is recorded, not carried: the
// test reads where the proxy asked the server to connect.
type farSSHD struct {
	mu       sync.Mutex
	answers  map[string][]string // getent ahosts output per lookup
	missing  map[string]bool     // getent: the key is not found (exit 2)
	noGetent bool                // the server has no getent (exit 127)
	ipOut    string              // what `ip -o addr show` prints (none: exit 127)
	ifconfig string              // what `ifconfig -a` prints (none: exit 127)
	ipDelay  time.Duration       // how long `ip -o addr show` takes
	looked   []string            // the lookups that ran (getent)
	learned  []string            // the other commands that ran (the server's addresses)
	dialed   []string            // the forwards asked for, host:port
}

func startFarSSHD(t *testing.T) (*farSSHD, *connMgr) {
	t.Helper()
	f := &farSSHD{answers: map[string][]string{}, missing: map[string]bool{}}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cfg)
		}
	}()
	cc, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "t", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return f, &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, c: &sshx.Client{Client: cc}, proxy: proxySide{route: "web-1"}}
}

func (f *farSSHD) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() == "direct-tcpip" {
			var to struct {
				Host     string
				Port     uint32
				FromHost string
				FromPort uint32
			}
			_ = ssh.Unmarshal(nch.ExtraData(), &to)
			f.mu.Lock()
			f.dialed = append(f.dialed, net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
			f.mu.Unlock()
			ch, creqs, err := nch.Accept()
			if err == nil {
				go ssh.DiscardRequests(creqs)
				go func() { _, _ = io.Copy(io.Discard, ch); ch.Close() }()
			}
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				_ = r.Reply(true, nil)
				var p struct{ Cmd string }
				_ = ssh.Unmarshal(r.Payload, &p)
				f.mu.Lock()
				delay := f.ipDelay
				f.mu.Unlock()
				if p.Cmd == "ip -o addr show" {
					time.Sleep(delay)
				}
				said, status := f.answer(p.Cmd)
				_, _ = ch.Write([]byte(said))
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{status}))
				_ = ch.Close()
			}
		}()
	}
}

func (f *farSSHD) answer(cmd string) (string, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if out, ok := map[string]string{"ip -o addr show": f.ipOut, "ifconfig -a": f.ifconfig}[cmd]; ok {
		f.learned = append(f.learned, cmd)
		if out == "" {
			return "", 127
		}
		return out, 0
	}
	f.looked = append(f.looked, cmd)
	name, ok := strings.CutPrefix(cmd, "getent ahosts ")
	switch {
	case f.noGetent:
		return "", 127
	case !ok || f.missing[name]:
		return "", 2
	}
	outs := f.answers[name]
	if len(outs) == 0 {
		return "", 2
	}
	n := 0
	for _, c := range f.looked {
		if c == cmd {
			n++
		}
	}
	return outs[min(n, len(outs))-1], 0
}

func (f *farSSHD) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.looked, f.dialed, f.learned = nil, nil, nil
}

func (f *farSSHD) seen() (looked, dialed []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.looked...), append([]string(nil), f.dialed...)
}

func farCode(err error) string {
	if oe := (*out.Error)(nil); errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func farAsk(cm *connMgr, addr string) error {
	c, err := cm.dialClient(addr)
	if c != nil {
		c.Close()
	}
	return err
}

// A client of a tunnel's proxy never reaches the server's own addresses: not
// by an address in any spelling, and not by a name the server resolves there.
// The server is asked nothing and connects nowhere for those.
func TestTunnelProxyRefusesTheServersOwnAddresses(t *testing.T) {
	f, cm := startFarSSHD(t)
	for _, addr := range []string{
		"127.0.0.1:80", "127.8.9.10:80", "[::1]:80", "[::ffff:127.0.0.1]:80", "[::127.0.0.1]:80",
		"[64:ff9b::7f00:1]:80", "0.0.0.0:80", "[::]:80", "127.1:80", "0x7f000001:80", "2130706433:80",
		"0177.0.0.1:80", "localhost:80", "LOCALHOST.:80", "app.localhost:80", "169.254.169.254:80",
		"[fe80::1]:80", "[fe80::1%eth0]:80", "100.100.100.200:80", "[fd00:ec2::254]:80", "224.0.0.1:80",
		"255.255.255.255:80",
	} {
		f.reset()
		err := farAsk(cm, addr)
		looked, dialed := f.seen()
		if farCode(err) != netx.FarOwnAddressDenied || len(looked) != 0 || len(dialed) != 0 {
			t.Errorf("%s: %v, looked up %v, dialled %v; want refused before the server is asked", addr, err, looked, dialed)
		}
	}
	for name, said := range map[string]string{
		"loop.example.com":   "127.0.0.1       STREAM loop.example.com\n127.0.0.1       DGRAM\n127.0.0.1       RAW\n",
		"v6.example.com":     "::1             STREAM v6.example.com\n",
		"mapped.example.com": "::ffff:127.0.0.1 STREAM mapped.example.com\n",
		"any.example.com":    "0.0.0.0         STREAM any.example.com\n",
		"meta.example.com":   "169.254.169.254 STREAM meta.example.com\n",
		"ll.example.com":     "fe80::1%eth0    STREAM ll.example.com\n",
		"two.example.com":    "203.0.113.7     STREAM two.example.com\n127.0.0.1       STREAM\n",
	} {
		f.answers[name] = []string{said}
		f.reset()
		err := farAsk(cm, name+":8080")
		looked, dialed := f.seen()
		if farCode(err) != netx.FarOwnAddressDenied || len(dialed) != 0 {
			t.Errorf("%s: %v, dialled %v; want refused, nothing dialled", name, err, dialed)
		}
		if len(looked) != 1 || looked[0] != "getent ahosts "+name {
			t.Errorf("%s: the server ran %q, want one getent ahosts", name, looked)
		}
	}
}

// What a route is for stays: the far network's private addresses and public
// ones, and a name, which is dialled by the address the server answered, never
// by the name. A name whose answer changes between two lookups cannot win: the
// second answer is judged again before its connection.
func TestTunnelProxyDialsTheAnswerItJudged(t *testing.T) {
	f, cm := startFarSSHD(t)
	for _, addr := range []string{"10.0.0.5:5432", "192.168.1.1:80", "172.16.0.9:443", "[fd12::5]:80", "203.0.113.5:443"} {
		f.reset()
		if err := farAsk(cm, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
		if _, dialed := f.seen(); len(dialed) != 1 || dialed[0] != addr {
			t.Errorf("%s: dialled %v", addr, dialed)
		}
	}
	f.answers["app.example.com"] = []string{"Welcome to web-1\n203.0.113.7     STREAM app.example.com\n203.0.113.7     DGRAM\n2001:db8::7     STREAM\n"}
	f.reset()
	if err := farAsk(cm, "app.example.com:80"); err != nil {
		t.Fatal(err)
	}
	if _, dialed := f.seen(); len(dialed) != 1 || dialed[0] != "203.0.113.7:80" {
		t.Errorf("app.example.com: dialled %v, want the first answer as an address", dialed)
	}

	f.answers["flip.example.com"] = []string{"203.0.113.9 STREAM flip.example.com\n", "127.0.0.1 STREAM flip.example.com\n"}
	cm.proxy.far.init()
	cm.proxy.far.answers.TTL = 0 // every dial asks again: the second answer must be judged
	f.reset()
	if err := farAsk(cm, "flip.example.com:80"); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	err := farAsk(cm, "flip.example.com:80")
	looked, dialed := f.seen()
	if farCode(err) != netx.FarOwnAddressDenied || len(looked) != 2 || len(dialed) != 1 || dialed[0] != "203.0.113.9:80" {
		t.Errorf("a name whose answer changes: %v, looked up %v, dialled %v", err, looked, dialed)
	}
}

// A forward the person saved (-L) reaches the server's own loopback, as it
// always did: that is the one way there, and the person wrote it.
func TestTunnelForwardStillReachesTheServersLoopback(t *testing.T) {
	f, cm := startFarSSHD(t)
	c, err := cm.dial("127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if looked, dialed := f.seen(); len(looked) != 0 || len(dialed) != 1 || dialed[0] != "127.0.0.1:8080" {
		t.Errorf("a saved forward: looked up %v, dialled %v", looked, dialed)
	}
}

// A server without getent cannot say where a name leads: the name is refused,
// with the reason, and an address still works. A name that is not there is no
// refusal (SOCKS: host unreachable). A name that is not a host name never
// reaches the server's shell.
func TestTunnelProxyWithoutALookupOnTheServer(t *testing.T) {
	f, cm := startFarSSHD(t)
	f.noGetent = true
	err := farAsk(cm, "app.example.com:80")
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != netx.FarOwnAddressDenied || !strings.Contains(oe.Message, "no way to resolve a name") || !strings.Contains(oe.Hint, "getent") {
		t.Errorf("no getent: %v", err)
	}
	if _, dialed := f.seen(); len(dialed) != 0 {
		t.Errorf("no getent: dialled %v", dialed)
	}
	if err := farAsk(cm, "10.0.0.5:22"); err != nil {
		t.Errorf("an address without getent: %v", err)
	}

	f.noGetent = false
	f.missing["gone.example.com"] = true
	f.reset()
	err = farAsk(cm, "gone.example.com:80")
	var dns *net.DNSError
	if !errors.As(err, &dns) || farCode(err) != "" || socksFailure(err) != 4 {
		t.Errorf("a name that is not there: %v (reply %d)", err, socksFailure(err))
	}

	f.reset()
	for _, name := range []string{"x$(id).example.com", "a;b", "-n", ".x", "a b", strings.Repeat("a", 254)} {
		err := farAsk(cm, net.JoinHostPort(name, "80"))
		if !errors.As(err, &dns) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if looked, dialed := f.seen(); len(looked) != 0 || len(dialed) != 0 {
		t.Errorf("names that are not host names: ran %q, dialled %v", looked, dialed)
	}
}

// Through SOCKS: the client is told "not allowed" (2), the tunnel's log says
// why without the name a page chose, and the refusal is in the audit log once
// a minute at most.
func TestTunnelProxyRefusalReplyLogAndAudit(t *testing.T) {
	f, cm := startFarSSHD(t)
	f.answers["loop.example.com"] = []string{"127.0.0.1 STREAM loop.example.com\n"}
	var logged bytes.Buffer
	logger := log.New(&logged, "", 0)
	var notes []string
	saved := refusalNoted
	refusalNoted = func(_ *connMgr, code string, left int) { notes = append(notes, code+" "+strconv.Itoa(left)) }
	t.Cleanup(func() { refusalNoted = saved })

	for range 3 {
		client, server := net.Pipe()
		go func() { socks5Auth(server, cm, logger, "", "", nil); server.Close() }()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		client.Write([]byte{5, 1, 0})
		b := make([]byte, 2)
		io.ReadFull(client, b)
		name := "loop.example.com"
		client.Write(append(append([]byte{5, 1, 0, 3, byte(len(name))}, name...), 0, 80))
		rep := make([]byte, 10)
		if _, err := io.ReadFull(client, rep); err != nil || rep[1] != 2 {
			t.Fatalf("reply %v %v, want 2 (not allowed)", rep, err)
		}
		client.Close()
	}
	if strings.Contains(logged.String(), "loop.example.com") || !strings.Contains(logged.String(), "socks: refused: the proxy does not connect a client to the far end's own addresses") {
		t.Errorf("the tunnel's log: %q", logged.String())
	}
	if len(notes) != 1 || notes[0] != netx.FarOwnAddressDenied+" 0" {
		t.Errorf("audit notes %v, want one", notes)
	}
}

// The server's own other addresses (its LAN, a bridge, a public address, and
// their broadcast addresses) are refused too, as an address and by a name: a
// panel bound to every address behind the server's firewall stays closed. They
// are learned once per connection, not per dial. Another address of the same
// network stays reachable, and so does a site saved through the server.
func TestTunnelProxyRefusesTheServersOtherAddresses(t *testing.T) {
	f, cm := startFarSSHD(t)
	f.ipOut = "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n" +
		"2: eth0    inet6 2001:db8::5/64 scope global\n" +
		"3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
	f.answers["panel.example.com"] = []string{"10.0.0.5 STREAM panel.example.com\n"}
	f.answers["db.example.com"] = []string{"10.0.0.6 STREAM db.example.com\n"}
	for _, addr := range []string{"10.0.0.5:8080", "[::ffff:10.0.0.5]:8080", "[64:ff9b::a00:5]:8080", "172.17.0.1:2375", "10.0.0.255:80", "[2001:db8::5]:80", "panel.example.com:8080"} {
		f.reset()
		err := farAsk(cm, addr)
		if _, dialed := f.seen(); farCode(err) != netx.FarOwnAddressDenied || len(dialed) != 0 {
			t.Errorf("%s: %v, dialled %v; want refused", addr, err, dialed)
		}
	}
	for _, addr := range []string{"10.0.0.6:5432", "db.example.com:5432", "203.0.113.5:443"} {
		if err := farAsk(cm, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	f.mu.Lock()
	learned := len(f.learned)
	f.mu.Unlock()
	if learned != 0 {
		t.Errorf("the server's addresses were asked for again %d times within one connection", learned)
	}

	// a site the person saved through the server is reached, also on its own address
	cm.proxy.far.sites = []string{"10.0.0.5:8080", "panel.example.com:9000"}
	for _, addr := range []string{"10.0.0.5:8080", "PANEL.example.com.:9000"} {
		if err := farAsk(cm, addr); err != nil {
			t.Errorf("a saved site %s: %v", addr, err)
		}
	}
	if err := farAsk(cm, "10.0.0.5:8081"); farCode(err) != netx.FarOwnAddressDenied {
		t.Errorf("another port of a saved site's address: %v", err)
	}
	// a site on the server's loopback is no way there: a forward is
	cm.proxy.far.sites = append(cm.proxy.far.sites, "127.0.0.1:3000", "169.254.169.254:80")
	for _, addr := range []string{"127.0.0.1:3000", "169.254.169.254:80"} {
		if err := farAsk(cm, addr); farCode(err) != netx.FarOwnAddressDenied {
			t.Errorf("a saved site at %s: %v", addr, err)
		}
	}
}

// Where ip is missing, ifconfig is read (BusyBox and BSD spellings); where
// neither runs (no exec, a forced command), only the addresses every computer
// has for itself are judged: an address of the server's LAN goes through as
// before, and the server is not asked again on every dial.
func TestTunnelProxyLearnsTheServersAddressesWhereItCan(t *testing.T) {
	f, cm := startFarSSHD(t)
	f.ifconfig = "eth0      Link encap:Ethernet\n          inet addr:10.0.0.5  Bcast:10.0.0.255  Mask:255.255.255.0\n" +
		"en1: flags=8863<UP> mtu 1500\n\tinet 192.168.7.2 netmask 0xffffff00 broadcast 192.168.7.255\n\tinet6 fe80::1%en1 prefixlen 64\n"
	for _, addr := range []string{"10.0.0.5:80", "10.0.0.255:80", "192.168.7.2:80", "192.168.7.255:80"} {
		if err := farAsk(cm, addr); farCode(err) != netx.FarOwnAddressDenied {
			t.Errorf("ifconfig's %s: %v", addr, err)
		}
	}

	g, dm := startFarSSHD(t)
	for range 3 {
		if err := farAsk(dm, "10.0.0.5:80"); err != nil {
			t.Errorf("no way to read the addresses, a LAN address: %v", err)
		}
	}
	if err := farAsk(dm, "127.0.0.1:80"); farCode(err) != netx.FarOwnAddressDenied {
		t.Errorf("no way to read the addresses, loopback: %v", err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if want := []string{"ip -o addr show", "ifconfig -a"}; strings.Join(g.learned, "|") != strings.Join(want, "|") {
		t.Errorf("asked for the addresses %q, want once each way", g.learned)
	}
}

// A page's many connections to one name cost the server one lookup while the
// answer is fresh.
func TestTunnelProxyKeepsAnAnswerAShortTime(t *testing.T) {
	f, cm := startFarSSHD(t)
	f.answers["app.example.com"] = []string{"203.0.113.7 STREAM app.example.com\n"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = farAsk(cm, "app.example.com:443") }()
	}
	wg.Wait()
	if looked, dialed := f.seen(); len(looked) != 1 || len(dialed) != 8 {
		t.Errorf("eight dials of one name: looked up %d times, dialled %d", len(looked), len(dialed))
	}
}

// Sites saved with the server as the last step of their way are the proxy's
// saved destinations; others are not.
func TestSitesThrough(t *testing.T) {
	st := &store.State{Conns: map[string]*store.Conn{
		"panel": {Name: "panel", Kind: "web", URL: "http://10.0.0.5:8080/", Via: "bastion,web-1"},
		"wiki":  {Name: "wiki", Kind: "web", URL: "https://Wiki.Corp.Example/", Via: "WEB-1"},
		"other": {Name: "other", Kind: "web", URL: "https://x.example/", Via: "web-2"},
		"none":  {Name: "none", Kind: "web", URL: "https://y.example/"},
		"db":    {Name: "db", Kind: "postgres", URL: "postgres://10.0.0.5/app", Via: "web-1"},
	}}
	got := sitesThrough(st, &store.Host{Name: "web-1"})
	if want := "10.0.0.5:8080 wiki.corp.example:443"; strings.Join(got, " ") != want {
		t.Errorf("sites through web-1: %v, want %s", got, want)
	}
}

// A forward over a VPN goes to its target as the person saved it (a
// link-local address over WireGuard reaches the far network); a client of the
// proxy is judged. A session's closer gives the client's dialer.
func TestGuardedRouteForwardAndClient(t *testing.T) {
	var dialed []string
	d := func(_ context.Context, _, a string) (net.Conn, error) {
		dialed = append(dialed, a)
		c, _ := net.Pipe()
		return c, nil
	}
	look := stubResolver(func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil })
	target, client := guardedRoute(&store.Vpn{Kind: "wireguard"}, d, look)
	if c, err := target(context.Background(), "tcp", "169.254.10.5:80"); err != nil {
		t.Errorf("a forward to 169.254.10.5 over WireGuard: %v", err)
	} else {
		c.Close()
	}
	if _, err := client(context.Background(), "tcp", "169.254.10.5:80"); farCode(err) != netx.FarOwnAddressDenied {
		t.Errorf("a client to 169.254.10.5: %v", err)
	}
	if strings.Join(dialed, " ") != "169.254.10.5:80" {
		t.Errorf("dialled %v", dialed)
	}

	var viaClient bool
	cd := func(context.Context, string, string) (net.Conn, error) { viaClient = true; return nil, errors.New("x") }
	_, client = guardedRoute(&store.Vpn{Kind: "openvpn"}, d, sessionStub{cd})
	_, _ = client(context.Background(), "tcp", "10.1.0.5:80")
	if !viaClient {
		t.Error("a session's client dialer was not used for a client")
	}
}

type stubResolver func(context.Context, string) ([]net.IP, error)

func (s stubResolver) LookupIPs(ctx context.Context, h string) ([]net.IP, error) { return s(ctx, h) }
func (stubResolver) Close() error                                                { return nil }

type sessionStub struct{ d netx.Dialer }

func (s sessionStub) ClientDialer() netx.Dialer { return s.d }
func (sessionStub) Close() error                { return nil }

// The proxy of a session takes the forward's login for what the person saved
// (judged as GuardTarget does) and the plain login for a client.
func TestSessionProxyForwardLogin(t *testing.T) {
	var got []string
	mark := func(who string) netx.Dialer {
		return func(context.Context, string, string) (net.Conn, error) {
			got = append(got, who)
			c, _ := net.Pipe()
			return c, nil
		}
	}
	cm := &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, vpnDial: mark("target"), proxy: proxySide{vpnClient: mark("client")}}
	logger := log.New(io.Discard, "", 0)
	for _, user := range []string{"u" + netx.ForwardLogin, "u", "u+other"} {
		client, server := net.Pipe()
		go func() { socks5Auth(server, cm, logger, "u", "p", nil); server.Close() }()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		client.Write([]byte{5, 1, 2})
		b := make([]byte, 2)
		io.ReadFull(client, b)
		client.Write(append(append(append([]byte{1, byte(len(user))}, user...), 1), 'p'))
		io.ReadFull(client, b)
		if b[1] == 0 {
			client.Write([]byte{5, 1, 0, 1, 10, 1, 0, 5, 0, 80})
			rep := make([]byte, 10)
			io.ReadFull(client, rep)
		}
		client.Close()
	}
	if strings.Join(got, " ") != "target client" {
		t.Errorf("dials %v, want the forward's login to the target and the plain one to the client, another refused", got)
	}
}

// A server whose addresses cannot be read leaves one line in the tunnel's
// log; one that was too slow is asked again soon, one without the tools only
// after farOwnEvery.
func TestTunnelProxySaysWhenTheServersAddressesAreUnknown(t *testing.T) {
	savedLimit, savedRetry := farLookupLimit, farOwnRetry
	farLookupLimit, farOwnRetry = 200*time.Millisecond, 0
	t.Cleanup(func() { farLookupLimit, farOwnRetry = savedLimit, savedRetry })

	f, cm := startFarSSHD(t)
	var logged bytes.Buffer
	cm.proxy.far.log = log.New(&logged, "", 0)
	f.mu.Lock()
	f.ipOut, f.ipDelay = "2: eth0    inet 10.0.0.5/24 scope global eth0\n", time.Second
	f.mu.Unlock()
	if err := farAsk(cm, "10.0.0.5:80"); err != nil {
		t.Errorf("a slow server, its LAN address: %v", err)
	}
	if !strings.Contains(logged.String(), "did not answer within 200ms") {
		t.Errorf("the tunnel's log after a slow server: %q", logged.String())
	}
	f.mu.Lock()
	f.ipDelay = 0
	f.mu.Unlock()
	if err := farAsk(cm, "10.0.0.5:80"); farCode(err) != netx.FarOwnAddressDenied {
		t.Errorf("asked again soon after a slow answer: %v", err)
	}

	g, dm := startFarSSHD(t)
	logged.Reset()
	dm.proxy.far.log = log.New(&logged, "", 0)
	for range 2 {
		_ = farAsk(dm, "10.0.0.5:80")
	}
	if n := strings.Count(logged.String(), "neither ip nor ifconfig runs there"); n != 1 {
		t.Errorf("the tunnel's log without the tools: %q", logged.String())
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.learned) != 2 {
		t.Errorf("without the tools, asked %q; want once each way", g.learned)
	}
}

// The proxy's dial for a client fails, never panics, when the route has no
// client dialer or the server cannot be reached; a dial that gave up before
// the server's addresses were read leaves them to be read by the next one.
func TestTunnelProxyDialClientEdges(t *testing.T) {
	only := &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, vpnDial: func(context.Context, string, string) (net.Conn, error) { return nil, nil }}
	if _, err := only.dialClient("10.0.0.5:80"); err == nil {
		t.Error("a VPN route without a client dialer connected")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := ln.Addr().String()
	ln.Close()
	host, port, _ := net.SplitHostPort(gone)
	p, _ := strconv.Atoi(port)
	down := &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, h: &store.Host{Name: "web-1", Address: host, Port: p, User: "t"}}
	if _, err := down.dialClient("10.0.0.5:80"); err == nil {
		t.Error("a server that does not answer gave a connection")
	}

	f, cm := startFarSSHD(t)
	f.ipOut = "2: eth0    inet 10.0.0.5/24 scope global eth0\n"
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	cm.ctx = ended
	_ = farAsk(cm, "10.0.0.5:80")
	cm.ctx = context.Background()
	if err := farAsk(cm, "10.0.0.5:80"); farCode(err) != netx.FarOwnAddressDenied {
		t.Errorf("after a dial that gave up, the server's LAN address: %v", err)
	}
}
