package l2tp

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/ppp"
)

type pipe struct {
	out  chan []byte
	in   chan []byte
	done chan struct{}
}

func (p *pipe) Send(b []byte) error   { p.out <- append([]byte{}, b...); return nil }
func (p *pipe) Recv() <-chan []byte   { return p.in }
func (p *pipe) Done() <-chan struct{} { return p.done }

// fakeLNS answers the control exchange like xl2tpd and hands PPP frames
// to a fake PPP server.
func fakeLNS(t *testing.T, p *pipe, chap bool) {
	var ns, nr uint16
	ctrl := func(avps ...[]byte) []byte {
		var body []byte
		for _, a := range avps {
			body = append(body, a...)
		}
		b := u16(0xc802)
		b = append(b, u16(uint16(12+len(body)))...)
		b = append(b, u16(4242)...) // our id as the client's peer... any
		b = append(b, u16(0)...)
		b = append(b, u16(ns)...)
		b = append(b, u16(nr)...)
		ns++
		return append(b, body...)
	}
	pppOut := func(proto uint16, data []byte) []byte {
		b := append(u16(0x0002), u16(1)...)
		b = append(b, u16(1)...)
		b = append(b, 0xff, 0x03)
		b = append(b, u16(proto)...)
		return append(b, data...)
	}
	lcp := func(code, id byte, data []byte) []byte {
		b := []byte{code, id, 0, 0}
		b = append(b, data...)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		return b
	}
	for b := range p.out {
		flags := binary.BigEndian.Uint16(b)
		if flags&0x8000 != 0 {
			if len(b) <= 12 {
				continue // ZLB
			}
			nr = binary.BigEndian.Uint16(b[8:]) + 1
			as, _ := parseAVPs(b[12:])
			switch binary.BigEndian.Uint16(get(as, avpMsgType)) {
			case tSCCRQ:
				p.in <- ctrl(msgType(tSCCRP), encAVP(avpTunnelID, u16(77)))
			case tICRQ:
				p.in <- ctrl(msgType(tICRP), encAVP(avpSessionID, u16(88)))
			}
			continue
		}
		// data: PPP after flags, tunnel, session and ff 03
		f := b[8:]
		proto, d := binary.BigEndian.Uint16(f), f[2:]
		switch proto {
		case ppp.LCP:
			if d[0] == 1 {
				p.in <- pppOut(ppp.LCP, lcp(2, d[1], d[4:]))
				opts := []byte{5, 6, 1, 2, 3, 4}
				if chap {
					opts = append(opts, 3, 5, 0xc2, 0x23, 5)
				}
				p.in <- pppOut(ppp.LCP, lcp(1, 1, opts))
			} else if d[0] == 2 && chap {
				p.in <- pppOut(ppp.CHAP, lcp(1, 9, append([]byte{4}, "abcd"...)))
			} else if d[0] == 2 {
				p.in <- pppOut(ppp.IPCP, lcp(1, 1, []byte{3, 6, 10, 0, 0, 1}))
			}
		case ppp.CHAP:
			p.in <- pppOut(ppp.CHAP, lcp(3, d[1], nil))
			p.in <- pppOut(ppp.IPCP, lcp(1, 1, []byte{3, 6, 10, 0, 0, 1}))
		case ppp.IPCP:
			if d[0] == 1 && binary.BigEndian.Uint32(d[6:]) == 0 {
				p.in <- pppOut(ppp.IPCP, lcp(3, d[1], []byte{3, 6, 10, 0, 0, 9}))
			} else if d[0] == 1 {
				p.in <- pppOut(ppp.IPCP, lcp(2, d[1], d[4:]))
			}
		case ppp.IPv4:
			p.in <- pppOut(ppp.IPv4, append([]byte{}, d...))
		}
	}
}

func TestDialAgainstFakeLNS(t *testing.T) {
	for _, chap := range []bool{false, true} {
		p := &pipe{out: make(chan []byte, 64), in: make(chan []byte, 64), done: make(chan struct{})}
		go fakeLNS(t, p, chap)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		// the fake asks for no login or CHAP-MD5: weak logins, allowed here
		tun, err := Dial(ctx, p, "budi", "pw", true, nil)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if tun.Addresses()[0].String() != "10.0.0.9" {
			t.Fatalf("address %v", tun.Addresses())
		}
		tun.WritePacket([]byte{0x45, 1, 2, 3})
		select {
		case pkt := <-tun.Packets():
			if len(pkt) != 4 || pkt[0] != 0x45 {
				t.Fatalf("echo %x", pkt)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no packet back")
		}
		close(p.done)
	}
}

// testTunnel is a tunnel with no goroutine of its own, so what handle does
// with a datagram is all that happens to it.
func testTunnel() (*Tunnel, *pipe) {
	p := &pipe{out: make(chan []byte, 16), in: make(chan []byte), done: make(chan struct{})}
	tun := &Tunnel{link: p, log: func(string, ...any) {}, unacked: map[uint16][]byte{}, ctrl: make(chan []avp, 16),
		packets: make(chan []byte, 16), done: make(chan struct{}), lastData: time.Now()}
	tun.ppp = ppp.New(tun.sendPPP, "u", "p")
	return tun, p
}

// control is a control message from the server.
func control(ns, nr uint16, avps ...[]byte) []byte {
	body := bytes.Join(avps, nil)
	return bytes.Join([][]byte{u16(0xc802), u16(uint16(12 + len(body))), u16(1), u16(0), u16(ns), u16(nr), body}, nil)
}

// acks reads what the tunnel sent, which must be bare acknowledgements, and
// gives the Nr of each.
func acks(t *testing.T, p *pipe) []uint16 {
	t.Helper()
	var nrs []uint16
	for len(p.out) > 0 {
		b := <-p.out
		if len(b) != 12 {
			t.Fatalf("sent %x, want an acknowledgement of 12 bytes", b)
		}
		nrs = append(nrs, binary.BigEndian.Uint16(b[10:]))
	}
	return nrs
}

func TestControlNumbers(t *testing.T) {
	tun, p := testTunnel()
	hello := control(0, 0, msgType(tHELLO))
	tun.handle(hello)
	if got := acks(t, p); !slices.Equal(got, []uint16{1}) {
		t.Errorf("a keepalive: acknowledged %v, want 1", got)
	}
	tun.handle(hello) // sent again: our acknowledgement was lost
	if got := acks(t, p); !slices.Equal(got, []uint16{1}) {
		t.Errorf("a repeated message: acknowledged %v, want 1 again", got)
	}
	tun.handle(control(5, 0, msgType(tHELLO))) // 1 to 4 are missing
	if got := acks(t, p); len(got) != 0 || tun.nr != 1 {
		t.Errorf("a message from ahead: acknowledged %v, next %d, want none and 1", got, tun.nr)
	}
	tun.unacked = map[uint16][]byte{0: nil, 1: nil, 2: nil}
	tun.handle(control(1, 2)) // no message in it: it only acknowledges 0 and 1
	if _, kept := tun.unacked[2]; !kept || len(tun.unacked) != 1 {
		t.Errorf("still waiting for %v, want 2 alone", tun.unacked)
	}
	if got := acks(t, p); len(got) != 0 {
		t.Errorf("an acknowledgement was acknowledged: %v", got)
	}
	if len(tun.ctrl) != 0 {
		t.Error("a keepalive was handed on as an answer")
	}
}

func TestControlEndsTheTunnel(t *testing.T) {
	for _, c := range []struct {
		name, want string
		body       []byte
	}{
		{"stop", "the L2TP server ended the session (result 2: busy)", append(msgType(tStopCCN), encAVP(avpResult, append([]byte{0, 2, 0, 6}, "bu\x1bsy"...))...)},
		{"disconnect", "the L2TP server ended the session (result 3)", append(msgType(tCDN), encAVP(avpResult, []byte{0, 3})...)},
		{"vendor", "a mandatory vendor AVP (9/1)", []byte{0x80, 6, 0, 9, 0, 1}},
		{"hidden", "hides AVPs", []byte{0xc0, 6, 0, 0, 0, 1}},
		{"length", "length does not match", []byte{0x80, 60, 0, 0, 0, 0}},
	} {
		tun, _ := testTunnel()
		tun.handle(control(0, 0, c.body))
		select {
		case <-tun.Done():
			if !strings.Contains(tun.Err().Error(), c.want) {
				t.Errorf("%s: %v, want %q", c.name, tun.Err(), c.want)
			}
		default:
			t.Errorf("%s: the tunnel goes on", c.name)
		}
	}
}

// A data message with an offset and a one-byte protocol field, both of which
// a server may use, still gives its IPv4 packet.
func TestDataWithOffsetAndShortProtocol(t *testing.T) {
	tun, _ := testTunnel()
	tun.handle([]byte{0x02, 0x02, 0, 1, 0, 1, 0, 2, 0xaa, 0xaa, 0xff, 0x03, 0x21, 0x45, 7})
	select {
	case b := <-tun.Packets():
		if !bytes.Equal(b, []byte{0x45, 7}) {
			t.Errorf("packet %x, want 4507", b)
		}
	default:
		t.Error("no packet")
	}
}

// What a server answers the first message with can end the login at once,
// with the reason.
func TestDialSaysWhyTheServerRefused(t *testing.T) {
	for _, c := range []struct {
		name, want string
		answer     [][]byte
	}{
		{"stop", "(result 4)", [][]byte{msgType(tStopCCN), encAVP(avpResult, []byte{0, 4})}},
		{"tunnel secret", "asks for an L2TP tunnel secret", [][]byte{msgType(tSCCRP), encAVP(avpTunnelID, u16(77)), encAVP(avpChallenge, []byte("abcd"))}},
		{"no tunnel id", "gave no tunnel id", [][]byte{msgType(tSCCRP)}},
	} {
		p := &pipe{out: make(chan []byte, 64), in: make(chan []byte, 1), done: make(chan struct{})}
		p.in <- control(0, 1, c.answer...)
		_, err := Dial(context.Background(), p, "u", "p", false, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func FuzzHandle(f *testing.F) {
	f.Add([]byte{0xc8, 0x02, 0, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 8, 0, 0, 0, 0, 0, 2})
	f.Add([]byte{0x00, 0x02, 0, 1, 0, 1, 0xff, 0x03, 0xc0, 0x21, 1, 1, 0, 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		p := &pipe{out: make(chan []byte, 1024), in: make(chan []byte), done: make(chan struct{})}
		tun := &Tunnel{link: p, log: func(string, ...any) {}, unacked: map[uint16][]byte{}, ctrl: make(chan []avp, 16),
			packets: make(chan []byte, 16), done: make(chan struct{})}
		tun.ppp = ppp.New(tun.sendPPP, "u", "p")
		tun.handle(b)
	})
}
