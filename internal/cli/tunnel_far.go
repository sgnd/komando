package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
)

// The proxy of an SSH tunnel (-D) connects a client through the server, which
// would resolve a name itself: a name that resolves there to the server's own
// loopback would reach the services the server keeps to itself. So the proxy
// resolves the name on the server first, judges every answer
// (netx.GuardFar), and connects to the judged address, never to the name.
// A forward the person saves (-L) goes to its target as it is (connMgr.dial).

// dialClient connects a client of the proxy to addr. A VPN route's dialer
// judges for itself (guardedRoute); an SSH route's is judged here.
func (m *connMgr) dialClient(addr string) (net.Conn, error) {
	if m.vpnDial != nil {
		return m.dial(addr)
	}
	ctx, cancel := context.WithTimeout(m.ctx, sshOpts(m.cl, m.st).ConnectTimeout)
	defer cancel()
	through := func(_ context.Context, _, a string) (net.Conn, error) { return m.dial(a) }
	return netx.GuardFar(through, m.farLookup, "")(ctx, "tcp", addr)
}

// farLookupSlots bounds the lookups that run at once: sshd lets a connection
// hold ten sessions (MaxSessions), and a page opens many connections.
var farLookupSlots = make(chan struct{}, 4)

// farLookupMax bounds what one lookup may print, and farAnswersMax the
// addresses it may give.
const (
	farLookupMax  = 64 << 10
	farAnswersMax = 64
)

// farLookup resolves host on the server as sshd does for a forward:
// `getent ahosts` asks the C library's resolver (the hosts file, DNS and its
// search domains). host must be a host name, so nothing but that one word
// reaches the server's shell. A server without getent, or whose answer cannot
// be read, gives netx.ErrNoFarLookup: the name is refused, not dialled.
func (m *connMgr) farLookup(ctx context.Context, host string) ([]net.IP, error) {
	if !farHostName(host) {
		return nil, &net.DNSError{Err: "not a host name", Name: host, IsNotFound: true}
	}
	select {
	case farLookupSlots <- struct{}{}:
		defer func() { <-farLookupSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c, err := m.get()
	if err != nil {
		return nil, err
	}
	s, err := c.NewSession()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", netx.ErrNoFarLookup, err)
	}
	defer s.Close()
	buf := capBuffer{max: farLookupMax} // its error ends the copy
	s.Stdout = &buf
	done := make(chan error, 1)
	go func() { done <- s.Run("getent ahosts " + host) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		s.Close()
		<-done
		return nil, ctx.Err()
	}
	var exit *ssh.ExitError
	switch {
	case buf.over:
		return nil, fmt.Errorf("%w: the answer is longer than %d bytes", netx.ErrNoFarLookup, farLookupMax)
	case errors.As(err, &exit) && exit.ExitStatus() == 2: // getent: the key is not found
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	case err != nil:
		return nil, fmt.Errorf("%w: %v", netx.ErrNoFarLookup, err) // 127: no getent
	}
	return farAnswers(buf.Bytes())
}

// farAnswers reads getent's lines ("ADDRESS STREAM|DGRAM|RAW [name]"), each
// address once, in order. Other lines (a shell's start-up files may print)
// are not answers. An answer whose address cannot be read refuses the name.
func farAnswers(b []byte) ([]net.IP, error) {
	var ips []net.IP
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[1] != "STREAM" && f[1] != "DGRAM" && f[1] != "RAW" {
			continue
		}
		a, _, _ := strings.Cut(f[0], "%") // a zone: the address alone is judged (link-local)
		ip := net.ParseIP(a)
		if ip == nil {
			return nil, fmt.Errorf("%w: an answer that is not an address", netx.ErrNoFarLookup)
		}
		if !containsIP(ips, ip) {
			ips = append(ips, ip)
		}
		if len(ips) > farAnswersMax {
			return nil, fmt.Errorf("%w: more than %d addresses", netx.ErrNoFarLookup, farAnswersMax)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no answer", netx.ErrNoFarLookup)
	}
	return ips, nil
}

func containsIP(ips []net.IP, ip net.IP) bool {
	for _, x := range ips {
		if x.Equal(ip) {
			return true
		}
	}
	return false
}

// farHostName: h is a host name the server's shell reads as one plain word:
// letters, digits, '.', '-' and '_', at most 253, not starting with '-' or '.'.
func farHostName(h string) bool {
	if h == "" || len(h) > 253 || h[0] == '-' || h[0] == '.' {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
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

// refusalNoted writes one refusal down, with how many of the same code were
// left out since the last record; tests count the calls.
var refusalNoted = func(m *connMgr, code string, left int) {
	auditEvent(m.cl, m.st, "proxy.refused", []string{m.route}, "", false, map[string]any{"error_code": code, "left_out": left})
}
