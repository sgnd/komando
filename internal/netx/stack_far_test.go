package netx

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/sgnd/komando/internal/store"
)

// farStack is the user-space stack every kind with a network of its own runs
// (WireGuard, OpenVPN, the SSL and IPsec kinds all dial through
// netstack.CreateNetTUN), with a stand-in for the far side on its packet end:
// it answers the stack's DNS (any name: 127.0.0.1) and records every other
// packet's destination, so a test sees what the stack sends into the tunnel.
type farStack struct {
	tnet *netstack.Net
	mu   sync.Mutex
	sent []string // destinations of TCP packets sent into the tunnel
	dns  int      // DNS queries answered
}

func startFarStack(t *testing.T) *farStack {
	t.Helper()
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, []netip.Addr{netip.MustParseAddr("10.9.0.53")}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	f := &farStack{tnet: tnet}
	done := make(chan struct{})
	t.Cleanup(func() { dev.Close(); <-done })
	go func() {
		defer close(done)
		bufs, sizes := [][]byte{make([]byte, 65536)}, []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := range n {
				if reply := f.see(bufs[i][:sizes[i]]); reply != nil {
					_, _ = dev.Write([][]byte{reply}, 0)
				}
			}
		}
	}()
	return f
}

// see records an IPv4 packet the stack sent, and answers a DNS query.
func (f *farStack) see(p []byte) []byte {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil
	}
	ihl := int(p[0]&0x0f) * 4
	src, dst := net.IP(p[12:16]), net.IP(p[16:20])
	f.mu.Lock()
	defer f.mu.Unlock()
	switch p[9] {
	case 6:
		f.sent = append(f.sent, dst.String())
	case 17:
		if len(p) < ihl+8 || binary.BigEndian.Uint16(p[ihl+2:]) != 53 {
			return nil
		}
		ans := dnsAnswer(p[ihl+8:])
		if ans == nil {
			return nil
		}
		f.dns++
		return udp4(dst, src, 53, binary.BigEndian.Uint16(p[ihl:]), ans)
	}
	return nil
}

func (f *farStack) tcpSent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

// dnsAnswer answers an A query for any name with 127.0.0.1.
func dnsAnswer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(qs[0])
	_ = b.StartAnswers()
	if strings.HasPrefix(qs[0].Name.String(), "nx.") {
		b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeNameError})
		_ = b.StartQuestions()
		_ = b.Question(qs[0])
		raw, _ := b.Finish()
		return raw
	}
	if qs[0].Type == dnsmessage.TypeA {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
	}
	raw, _ := b.Finish()
	return raw
}

// udp4 is an IPv4 UDP packet (no UDP checksum, which IPv4 allows).
func udp4(src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

// Where a dial to the far end's loopback goes in a stack of its own, without
// the guard and with it. Without: the stack sends the connection into the
// tunnel, to the far side's 127.0.0.1, for the address and for a name its DNS
// answers with 127.0.0.1 alike; what the far side does with it is its own. With: GuardRoute, given the stack's own lookup (stackLookup, as every
// in-process closer offers it), refuses the address and the name before any
// TCP packet enters the tunnel.
func TestStackFarEndLoopback(t *testing.T) {
	f := startFarStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	got, err := stackLookup{f.tnet}.LookupIPs(ctx, "panel.example.com")
	if err != nil || len(got) != 1 || !got[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("the stack's lookup: %v %v, want 127.0.0.1 from the far side's DNS", got, err)
	}

	// a name the far side's DNS does not know is an error, never an empty answer
	if got, err := (stackLookup{f.tnet}).LookupIPs(ctx, "nx.example.com"); err == nil {
		t.Errorf("a name that is not there: %v, no error", got)
	}

	raw := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return f.tnet.DialContext(ctx, network, addr)
	}
	for _, addr := range []string{"127.0.0.1:8080", "panel.example.com:8080"} {
		dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := raw(dctx, "tcp", addr)
		dcancel()
		if c != nil {
			c.Close()
		}
		t.Logf("without the guard, %s: %v", addr, err)
	}
	// what the stack does: it sends the connection into the tunnel, to the far
	// side's 127.0.0.1, for the address and for the name alike
	sent := f.tcpSent()
	if len(sent) < 2 || sent[0] != "127.0.0.1" || sent[len(sent)-1] != "127.0.0.1" {
		t.Fatalf("without the guard, TCP packets into the tunnel: %v; want the stack to send both dials to 127.0.0.1", sent)
	}

	sentBefore := len(sent)
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := GuardRoute(&store.Vpn{Kind: "wireguard"}, raw, stackLookup{f.tnet}.LookupIPs)
	for _, addr := range []string{"127.0.0.1:8080", "[::ffff:127.0.0.1]:8080", "panel.example.com:8080"} {
		c, err := d(ctx, "tcp", addr)
		if c != nil {
			c.Close()
		}
		if !farRefused(err) {
			t.Errorf("with the guard, %s: %v", addr, err)
		}
	}
	if sent := f.tcpSent(); len(sent) != sentBefore {
		t.Errorf("with the guard, TCP packets went into the tunnel: %v", sent[sentBefore:])
	}
}
