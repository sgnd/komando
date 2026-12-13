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
	looked   []string            // the commands that ran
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
	return f, &connMgr{cl: tcl, ctx: context.Background(), st: &store.State{}, c: &sshx.Client{Client: cc}, route: "web-1"}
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
	f.looked, f.dialed = nil, nil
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
