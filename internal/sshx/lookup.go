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
// against the server's own addresses (netx.SelfIP and OwnAddresses), and
// connects to the judged address, never to the name (netx.GuardFar).

// farOutputMax bounds what one command may print, and farAnswersMax the
// addresses an answer may hold.
const (
	farOutputMax  = 64 << 10
	farAnswersMax = 64
)

// LookupIPs resolves host on the server as sshd does for a forward: `getent
// ahosts` asks the C library's resolver (the hosts file, DNS and its search
// domains). host must be a host name, so nothing but that one word reaches the
// server's shell. A server without getent, or whose answer cannot be read,
// gives netx.ErrNoFarLookup: the name is refused, not dialled.
func (c *Client) LookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	if !farHostName(host) {
		return nil, &net.DNSError{Err: "not a host name", Name: host, IsNotFound: true}
	}
	out, err := c.runCapped(ctx, "getent ahosts "+host)
	var exit *ssh.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.As(err, &exit) && exit.ExitStatus() == 2: // getent: the key is not found
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	case err != nil:
		return nil, fmt.Errorf("%w: %v", netx.ErrNoFarLookup, err) // 127: no getent
	}
	return farAnswers(out)
}

// OwnAddresses are the server's own addresses: those of its interfaces and
// their broadcast addresses, as `ip -o addr show` (Linux) or else `ifconfig
// -a` (the BSDs, macOS, BusyBox) prints them. A server where neither runs or
// prints an address gives an error.
func (c *Client) OwnAddresses(ctx context.Context) ([]net.IP, error) {
	var errs []error
	for _, cmd := range []string{"ip -o addr show", "ifconfig -a"} {
		out, err := c.runCapped(ctx, cmd)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			if ips := interfaceAddresses(out); len(ips) > 0 {
				return ips, nil
			}
			err = errors.New("no address in its output")
		}
		errs = append(errs, fmt.Errorf("%s: %w", cmd, err))
	}
	return nil, errors.Join(errs...)
}

// interfaceAddresses reads the address after each "inet", "inet6", "brd" or
// "broadcast" (ip and ifconfig), and BusyBox's "addr:" and "Bcast:", each once;
// a prefix length or a zone after it is dropped.
func interfaceAddresses(b []byte) []net.IP {
	var ips []net.IP
	add := func(s string) {
		s, _, _ = strings.Cut(s, "/")
		s, _, _ = strings.Cut(s, "%")
		if ip := net.ParseIP(s); ip != nil && !containsIP(ips, ip) {
			ips = append(ips, ip)
		}
	}
	f := strings.Fields(string(b))
	for i, w := range f {
		switch {
		case (w == "inet" || w == "inet6" || w == "brd" || w == "broadcast") && i+1 < len(f):
			add(strings.TrimPrefix(f[i+1], "addr:"))
		case strings.HasPrefix(w, "addr:"):
			add(strings.TrimPrefix(w, "addr:"))
		case strings.HasPrefix(w, "Bcast:"):
			add(strings.TrimPrefix(w, "Bcast:"))
		}
	}
	return ips
}

// runCapped runs cmd on the server and returns what it printed, at most
// farOutputMax bytes. The session is opened and run in a goroutine that ctx
// stops: an end that does not answer the session's opening does not hold the
// caller past ctx.
func (c *Client) runCapped(ctx context.Context, cmd string) ([]byte, error) {
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := c.NewSession()
		if err != nil {
			done <- result{nil, err}
			return
		}
		defer s.Close()
		stop := context.AfterFunc(ctx, func() { s.Close() })
		defer stop()
		buf := capWriter{max: farOutputMax} // its error ends the copy
		s.Stdout = &buf
		err = s.Run(cmd)
		if buf.over {
			err = fmt.Errorf("it printed more than %d bytes", farOutputMax)
		}
		done <- result{buf.Bytes(), err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
