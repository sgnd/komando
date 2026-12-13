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
// server's shell. A server without getent, or whose answer cannot be read or
// is longer than farOutputMax, gives netx.ErrNoFarLookup: the name is
// refused, not dialled. opened, when set, is called once the server answered
// the session's opening (or it failed), never before: a caller that bounds the
// sessions being opened frees its slot there.
func (c *Client) LookupIPs(ctx context.Context, host string, opened func()) ([]net.IP, error) {
	if !farHostName(host) {
		if opened != nil {
			opened()
		}
		return nil, &net.DNSError{Err: "not a host name", Name: host, IsNotFound: true}
	}
	out, cut, err := c.runCapped(ctx, "getent ahosts "+host, opened)
	var exit *ssh.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case cut:
		return nil, fmt.Errorf("%w: the answer is longer than %d bytes", netx.ErrNoFarLookup, farOutputMax)
	case errors.As(err, &exit) && exit.ExitStatus() == 2: // getent: the key is not found
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	case err != nil:
		return nil, fmt.Errorf("%w: %v", netx.ErrNoFarLookup, err) // 127: no getent
	}
	return farAnswers(out)
}

// OwnAddresses are the server's own addresses: those of its interfaces and
// their broadcast addresses, as `ip -o addr show` (Linux) or else `ifconfig
// -a` (the BSDs, macOS, BusyBox) prints them. Output past farOutputMax is not
// read (a node with thousands of service addresses): the addresses before it
// are kept, and cut says so. A server where neither runs or prints an address
// gives an error; ctx's error when it ended first.
func (c *Client) OwnAddresses(ctx context.Context) (ips []net.IP, cut bool, err error) {
	var errs []error
	for _, cmd := range []string{"ip -o addr show", "ifconfig -a"} {
		out, over, err := c.runCapped(ctx, cmd, nil)
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if err == nil {
			if over { // the last line may be cut in two: it is not read
				if i := bytes.LastIndexByte(out, '\n'); i >= 0 {
					out = out[:i]
				}
			}
			if ips := interfaceAddresses(out); len(ips) > 0 {
				return ips, over, nil
			}
			err = errors.New("no address in its output")
		}
		errs = append(errs, fmt.Errorf("%s: %w", cmd, err))
	}
	return nil, false, errors.Join(errs...)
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
// farOutputMax bytes; cut says it printed more, which is then not an error.
// The session is opened and run in a goroutine that ctx stops: an end that
// does not answer the session's opening does not hold the caller past ctx.
// opened, when set, is called in that goroutine once the opening is answered
// or failed, so a caller's bound on sessions being opened holds also for one
// it gave up waiting for.
func (c *Client) runCapped(ctx context.Context, cmd string, opened func()) (out []byte, cut bool, err error) {
	type result struct {
		out []byte
		cut bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := c.NewSession()
		if opened != nil {
			opened()
		}
		if err != nil {
			done <- result{nil, false, err}
			return
		}
		defer s.Close()
		stop := context.AfterFunc(ctx, func() { s.Close() })
		defer stop()
		buf := capWriter{max: farOutputMax}
		s.Stdout = &buf
		err = s.Run(cmd)
		done <- result{buf.Bytes(), buf.over, err}
	}()
	select {
	case r := <-done:
		return r.out, r.cut, r.err
	case <-ctx.Done():
		return nil, false, ctx.Err()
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

// capWriter keeps the first max bytes and reads the rest without keeping it,
// so the command runs to its end and its exit status still comes; over says
// some were not kept. It does not embed bytes.Buffer: io.Copy would take the
// buffer's ReadFrom and pass the cap by.
type capWriter struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *capWriter) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		b.over = true
		b.buf.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *capWriter) Bytes() []byte { return b.buf.Bytes() }
