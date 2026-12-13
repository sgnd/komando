package sshx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/netx"
)

// The proxy of an SSH tunnel (-D) connects a client through the server, which
// would resolve a name itself: a name that resolves there to the server's own
// loopback would reach the services the server keeps to itself. So the proxy
// resolves the name on the server first (LookupIPs), judges every answer
// (netx.GuardFar), and connects to the judged address, never to the name.

// farLookupSlots bounds the lookups that run at once: sshd lets a connection
// hold ten sessions (MaxSessions), and a page opens many connections.
var farLookupSlots = make(chan struct{}, 4)

// farLookupMax bounds what one lookup may print, and farAnswersMax the
// addresses it may give.
const (
	farLookupMax  = 64 << 10
	farAnswersMax = 64
)

// LookupIPs resolves host on the server as sshd does for a forward: `getent
// ahosts` asks the C library's resolver (the hosts file, DNS and its search
// domains). host must be a host name, so nothing but that one word reaches the
// server's shell. A server without getent, or whose answer cannot be read,
// gives netx.ErrNoFarLookup: the name is refused, not dialled. With it, c is
// a netx.Resolver: the far end of a tunnel's proxy (netx.GuardFar).
func (c *Client) LookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	if !farHostName(host) {
		return nil, &net.DNSError{Err: "not a host name", Name: host, IsNotFound: true}
	}
	select {
	case farLookupSlots <- struct{}{}:
		defer func() { <-farLookupSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s, err := c.NewSession()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", netx.ErrNoFarLookup, err)
	}
	defer s.Close()
	buf := capWriter{max: farLookupMax} // its error ends the copy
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

// capWriter keeps at most max bytes: past that it stops the copy (the
// writer's error ends the stream) and says so.
type capWriter struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *capWriter) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		b.over = true
		return 0, errors.New("too large")
	}
	return b.Buffer.Write(p)
}
