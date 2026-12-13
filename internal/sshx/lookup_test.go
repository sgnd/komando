package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
				if hold != nil {
					<-hold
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
					out, ok := outputs[p.Cmd]
					status := uint32(0)
					if !ok {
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
