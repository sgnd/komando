package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/netx"
)

// The addresses of ip and of ifconfig in their spellings (iproute2, the BSDs
// and macOS, BusyBox), each once, without a prefix length or a zone; words
// that are not an address after a keyword are skipped.
func TestInterfaceAddresses(t *testing.T) {
	out := "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n" +
		"2: eth0    inet6 fe80::1/64 scope link\n" +
		"en1: flags=8863<UP> mtu 1500\n\tinet 192.168.7.2 netmask 0xffffff00 broadcast 192.168.7.255\n\tinet6 fe80::2%en1 prefixlen 64\n" +
		"eth1      Link encap:Ethernet\n          inet addr:172.17.0.1  Bcast:172.17.255.255  Mask:255.255.0.0\n" +
		"3: odd    inet nonsense brd\n" +
		"4: eth0    inet 10.0.0.5/24\n"
	var got []string
	for _, ip := range interfaceAddresses([]byte(out)) {
		got = append(got, ip.String())
	}
	want := "127.0.0.1 10.0.0.5 10.0.0.255 fe80::1 192.168.7.2 192.168.7.255 fe80::2 172.17.0.1 172.17.255.255"
	if strings.Join(got, " ") != want {
		t.Errorf("addresses %v\nwant %s", got, want)
	}
	if ips := interfaceAddresses([]byte("Welcome\nnothing here\n")); len(ips) != 0 {
		t.Errorf("no address: %v", ips)
	}
}

// lookupSSHD answers each command with a fixed output; with hold set it
// answers a session's opening only once hold is closed.
func lookupSSHD(t *testing.T, outputs map[string]string, hold chan struct{}) *Client {
	t.Helper()
	return lookupStandIn(t, &standIn{out: outputs, hold: hold})
}

// standIn is a server for these tests: out and status answer a command (no
// output: exit 127), reject refuses every session, ran records the commands.
type standIn struct {
	out    map[string]string
	status map[string]uint32
	reject bool
	hold   chan struct{}
	mu     sync.Mutex
	ran    []string
}

func (s *standIn) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ran...)
}

func lookupStandIn(t *testing.T, sd *standIn) *Client {
	t.Helper()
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
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nch := range chans {
			go func(nch ssh.NewChannel) {
				if sd.hold != nil {
					<-sd.hold
				}
				if sd.reject {
					_ = nch.Reject(ssh.Prohibited, "no sessions")
					return
				}
				ch, creqs, err := nch.Accept()
				if err != nil {
					return
				}
				for r := range creqs {
					var p struct{ Cmd string }
					_ = ssh.Unmarshal(r.Payload, &p)
					_ = r.Reply(r.Type == "exec", nil)
					if r.Type != "exec" {
						continue
					}
					sd.mu.Lock()
					sd.ran = append(sd.ran, p.Cmd)
					sd.mu.Unlock()
					out, ok := sd.out[p.Cmd]
					status, set := sd.status[p.Cmd]
					if !ok && !set {
						status = 127
					}
					_, _ = ch.Write([]byte(out))
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{status}))
					_ = ch.Close()
				}
			}(nch)
		}
	}()
	cc, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "t", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return &Client{Client: cc}
}

// A server that lists more than the cap (a node with every service address)
// keeps the addresses before it, the line cut in two is not read, and the
// command still ends with its status; ifconfig is asked where ip is missing.
func TestOwnAddressesPastTheCap(t *testing.T) {
	long := "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n" +
		strings.Repeat("9: kube-ipvs0    inet 10.96.0.10/32 scope global kube-ipvs0\n", 3000)
	c := lookupSSHD(t, map[string]string{"ip -o addr show": long}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, cut, err := c.OwnAddresses(ctx)
	if err != nil || !cut || len(ips) < 3 || !ips[0].Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("past the cap: %v cut %v %v", ips, cut, err)
	}

	c = lookupSSHD(t, map[string]string{"ifconfig -a": "en0: flags=8863<UP>\n\tinet 192.168.7.2 netmask 0xffffff00 broadcast 192.168.7.255\n"}, nil)
	if ips, cut, err := c.OwnAddresses(ctx); err != nil || cut || len(ips) != 2 {
		t.Errorf("ifconfig: %v cut %v %v", ips, cut, err)
	}
	c = lookupSSHD(t, map[string]string{}, nil)
	if _, _, err := c.OwnAddresses(ctx); err == nil || !strings.Contains(err.Error(), "ip -o addr show") || !strings.Contains(err.Error(), "ifconfig -a") {
		t.Errorf("neither tool: %v", err)
	}
	// a lookup past the cap is refused, not read in part
	c = lookupSSHD(t, map[string]string{"getent ahosts big.example": strings.Repeat("203.0.113.7 STREAM big.example\n", 3000)}, nil)
	if _, err := c.LookupIPs(ctx, "big.example", nil); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("a lookup past the cap: %v", err)
	}
}

// The caller's slot is freed when the server has answered the session's
// opening, not when the caller gave up waiting for it: a server that never
// answers holds the slot, so a bound on slots bounds the openings waiting.
func TestLookupFreesItsSlotWhenTheOpeningIsAnswered(t *testing.T) {
	hold := make(chan struct{})
	c := lookupSSHD(t, map[string]string{"getent ahosts app.example": "203.0.113.7 STREAM app.example\n"}, hold)
	var freed atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := c.LookupIPs(ctx, "app.example", func() { freed.Add(1) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a server that does not answer: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if freed.Load() != 0 {
		t.Fatal("the slot was freed while the opening still waited")
	}
	close(hold)
	deadline := time.Now().Add(5 * time.Second)
	for freed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if freed.Load() != 1 {
		t.Errorf("the slot was freed %d times after the opening was answered, want once", freed.Load())
	}
	// a name that is no host name frees it at once
	if _, err := c.LookupIPs(context.Background(), "a b", func() { freed.Add(1) }); err == nil || freed.Load() != 2 {
		t.Errorf("not a host name: %v, freed %d", err, freed.Load())
	}
}

// getent's lines: each address once in order, other lines are no answers, an
// answer that is not an address or more than farAnswersMax of them refuse the
// name, and no answer at all refuses it.
func TestFarAnswers(t *testing.T) {
	got, err := farAnswers([]byte("Welcome to web-1\n203.0.113.7     STREAM app.example\n203.0.113.7     DGRAM\n203.0.113.7     RAW\nfe80::1%eth0    STREAM\n2001:db8::7     STREAM\n"))
	var s []string
	for _, ip := range got {
		s = append(s, ip.String())
	}
	if err != nil || strings.Join(s, " ") != "203.0.113.7 fe80::1 2001:db8::7" {
		t.Errorf("answers %v %v", s, err)
	}
	var many strings.Builder
	for i := range farAnswersMax + 1 {
		many.WriteString(net.IPv4(10, 0, byte(i/250), byte(i%250+1)).String() + " STREAM\n")
	}
	for name, out := range map[string]string{
		"not an address": "nonsense STREAM app.example\n",
		"too many":       many.String(),
		"no answer":      "Welcome\nonly words here\n",
		"empty":          "",
	} {
		if ips, err := farAnswers([]byte(out)); !errors.Is(err, netx.ErrNoFarLookup) {
			t.Errorf("%s: %v %v", name, ips, err)
		}
	}
	var exact strings.Builder
	for i := range farAnswersMax {
		exact.WriteString(net.IPv4(10, 1, 0, byte(i+1)).String() + " STREAM\n")
	}
	if ips, err := farAnswers([]byte(exact.String())); err != nil || len(ips) != farAnswersMax {
		t.Errorf("exactly %d answers: %d %v", farAnswersMax, len(ips), err)
	}
}

// A host name is one plain word the shell reads as it is.
func TestFarHostName(t *testing.T) {
	for h, ok := range map[string]bool{
		"app.example.com": true, "a_b-c.example": true, "x": true, strings.Repeat("a", 253): true,
		"": false, strings.Repeat("a", 254): false, "-n": false, ".x": false, "a b": false,
		"x$(id)": false, "a;b": false, "a`b`": false, "a/b": false,
	} {
		if farHostName(h) != ok {
			t.Errorf("%q: %v, want %v", h, !ok, ok)
		}
	}
}

// What the server says becomes the lookup's answer: getent's 2 is a name that
// is not there, any other failure (no getent, a refused session) a far end
// that cannot resolve; a name that is not a host name runs nothing, also
// without an opened callback.
func TestLookupIPsStatuses(t *testing.T) {
	ctx := context.Background()
	sd := &standIn{out: map[string]string{"getent ahosts app.example": "203.0.113.7 STREAM app.example\n"},
		status: map[string]uint32{"getent ahosts gone.example": 2}}
	c := lookupStandIn(t, sd)
	if ips, err := c.LookupIPs(ctx, "app.example", nil); err != nil || len(ips) != 1 {
		t.Errorf("app.example: %v %v", ips, err)
	}
	var dns *net.DNSError
	if _, err := c.LookupIPs(ctx, "gone.example", nil); !errors.As(err, &dns) || !dns.IsNotFound {
		t.Errorf("exit 2: %v", err)
	}
	if _, err := c.LookupIPs(ctx, "nogetent.example", nil); !errors.Is(err, netx.ErrNoFarLookup) {
		t.Errorf("exit 127: %v", err)
	}
	if _, err := c.LookupIPs(ctx, "a b", nil); !errors.As(err, &dns) {
		t.Errorf("not a host name: %v", err)
	}
	if ran := sd.commands(); len(ran) != 3 {
		t.Errorf("commands run %q, want the three host names only", ran)
	}

	r := lookupStandIn(t, &standIn{reject: true})
	if _, err := r.LookupIPs(ctx, "app.example", nil); !errors.Is(err, netx.ErrNoFarLookup) {
		t.Errorf("a refused session: %v", err)
	}
	if _, _, err := r.OwnAddresses(ctx); err == nil {
		t.Error("a refused session gave addresses")
	}
}

// The server's addresses: a tool that fails is not read even when it printed
// something, one that prints no address leads to the next, a last line
// without a newline is read unless the output was cut there, and a context
// that ended first is said as it is.
func TestOwnAddressesEdges(t *testing.T) {
	ctx := context.Background()
	names := func(ips []net.IP) string {
		var s []string
		for _, ip := range ips {
			s = append(s, ip.String())
		}
		return strings.Join(s, " ")
	}
	sd := &standIn{out: map[string]string{"ip -o addr show": "2: eth0    inet 10.0.0.5/24\n", "ifconfig -a": "en0: inet 192.168.7.2 netmask 0xffffff00"},
		status: map[string]uint32{"ip -o addr show": 1}}
	if ips, cut, err := lookupStandIn(t, sd).OwnAddresses(ctx); err != nil || cut || names(ips) != "192.168.7.2" {
		t.Errorf("ip failed, ifconfig without a final newline: %v %v %v", names(ips), cut, err)
	}
	sd = &standIn{out: map[string]string{"ip -o addr show": "Welcome\n", "ifconfig -a": "en0: inet 192.168.7.2\n"}}
	if ips, _, err := lookupStandIn(t, sd).OwnAddresses(ctx); err != nil || names(ips) != "192.168.7.2" {
		t.Errorf("ip printed no address: %v %v", names(ips), err)
	}
	sd = &standIn{out: map[string]string{"ip -o addr show": "Welcome\n"}}
	if ips, _, err := lookupStandIn(t, sd).OwnAddresses(ctx); err == nil {
		t.Errorf("no address anywhere: %v", names(ips))
	}

	// cut inside an address: 10.96.0.10 cut to 10.96.0.1 is not read
	head := "2: eth0    inet 10.0.0.5/24\n"
	pad := strings.Repeat("#", farOutputMax-len(head)-len("x inet 10.96.0.1"))
	sd = &standIn{out: map[string]string{"ip -o addr show": head + pad + "x inet 10.96.0.10/32\n"}}
	if ips, cut, err := lookupStandIn(t, sd).OwnAddresses(ctx); err != nil || !cut || names(ips) != "10.0.0.5" {
		t.Errorf("cut inside an address: %v %v %v", names(ips), cut, err)
	}
	// cut with no newline at all: nothing is read, nothing breaks
	sd = &standIn{out: map[string]string{"ip -o addr show": "inet 10.0.0.5 " + strings.Repeat("#", farOutputMax), "ifconfig -a": "inet 192.168.7.2\n"}}
	if ips, _, err := lookupStandIn(t, sd).OwnAddresses(ctx); err != nil || names(ips) != "192.168.7.2" {
		t.Errorf("one cut line: %v %v", names(ips), err)
	}

	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := lookupSSHD(t, map[string]string{"ip -o addr show": "inet 10.0.0.5\n"}, nil).OwnAddresses(done); err != context.Canceled {
		t.Errorf("an ended context: %v", err)
	}
}
