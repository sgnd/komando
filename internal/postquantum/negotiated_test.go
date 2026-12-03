package postquantum

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// serverGreeting is what the test server sends before TLS starts, like a
// database's own greeting.
const serverGreeting = "S\x16\x03\x03\x02"

// tlsServer serves TLS on a local port with cfg (a certificate is added),
// after serverGreeting, and answers each connection's handshake, then
// closes it.
func tlsServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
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
			go func() {
				defer c.Close()
				if _, err := io.WriteString(c, serverGreeting); err == nil {
					_ = tls.Server(c, cfg).Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// dialTLS makes one handshake with a client config komando would build
// (Go's defaults) over a dialer wrapped by Sniff, after the server's
// greeting (a protocol's own bytes before TLS, like Postgres's "S"), and
// returns what Seen kept.
func dialTLS(t *testing.T, addr string) *KeyExchange {
	t.Helper()
	ctx, seen := WithSeen(context.Background())
	dial := Sniff(ctx, (&net.Dialer{}).DialContext)
	nc, err := dial(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	greeting := make([]byte, len(serverGreeting))
	if _, err := io.ReadFull(nc, greeting); err != nil {
		t.Fatal(err)
	}
	c := tls.Client(nc, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) // #nosec G402 -- a test server's own certificate
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return seen.Get()
}

func TestTLSKeyExchange(t *testing.T) {
	for _, c := range []struct {
		name   string
		server *tls.Config
		want   string
		pq     bool
		hint   string
	}{
		{"hybrid offered by the server", &tls.Config{}, "X25519MLKEM768", true, ""},
		{"classical only", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, "x25519", false, "OpenSSL 3.5"},
		{"P-256 only", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, "secp256r1", false, "OpenSSL 3.5"},
		{"TLS 1.2 only", &tls.Config{MaxVersion: tls.VersionTLS12}, "ECDHE (TLS 1.2)", false, "TLS 1.2 only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := dialTLS(t, tlsServer(t, c.server))
			if k == nil || k.Protocol != TLS || k.Name != c.want || k.PostQuantum != c.pq {
				t.Fatalf("got %+v, want %s (post-quantum %v)", k, c.want, c.pq)
			}
			if c.hint == "" && k.Hint != "" || !strings.Contains(k.Hint, c.hint) {
				t.Errorf("hint %q, want one with %q", k.Hint, c.hint)
			}
		})
	}
}

// Without a Seen in the context, Sniff gives the dialer back as it was.
func TestSniffWithoutSeen(t *testing.T) {
	d := (&net.Dialer{}).DialContext
	if got := Sniff(context.Background(), d); reflect.ValueOf(got).Pointer() != reflect.ValueOf(d).Pointer() {
		t.Error("Sniff wrapped a dialer with no Seen to report to")
	}
	ctx, _ := WithSeen(context.Background())
	if Sniff(ctx, nil) != nil {
		t.Error("Sniff made a dialer out of nil")
	}
}

// Bytes that only look like the start of a ServerHello are not one; a
// ServerHello cut short is not taken until the rest arrives.
func TestFindServerHello(t *testing.T) {
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...) // TLS 1.2, random
	body = append(body, 0x00, 0xc0, 0x2f, 0x00)             // no session id, an ECDHE suite, no compression
	hello := append([]byte{0x16, 0x03, 0x03, 0x00, byte(4 + len(body)), 0x02, 0x00, 0x00, byte(len(body))}, body...)

	sh, ok := findServerHello(append([]byte("S\x16\x03\x03 not a record"), hello...))
	if !ok || sh.version != tls.VersionTLS12 || sh.suite != 0xc02f {
		t.Fatalf("got %+v %v", sh, ok)
	}
	if _, ok := findServerHello(hello[:len(hello)-1]); ok {
		t.Error("a ServerHello cut short was taken")
	}
	bad := slices.Clone(hello)
	bad[9+34] = 33 // a session id longer than 32 bytes
	if _, ok := findServerHello(bad); ok {
		t.Error("a ServerHello with a 33-byte session id was taken")
	}
}

func TestSeenKeepsTheWeakest(t *testing.T) {
	var s Seen
	s.Add(FromSSH(ssh.KeyExchangeMLKEM768X25519))
	s.Add(FromSSH(ssh.KeyExchangeCurve25519))
	s.Add(FromSSH(ssh.KeyExchangeMLKEM768X25519))
	if k := s.Get(); k == nil || k.PostQuantum || k.Name != ssh.KeyExchangeCurve25519 {
		t.Errorf("kept %+v, want the classical one", k)
	}
	var none *Seen
	none.Add(FromSSH("x"))
	if none.Get() != nil {
		t.Error("a nil Seen kept something")
	}
}

// sshServer serves SSH on a local port with only the key exchanges kex
// and lets anyone log in.
func sshServer(t *testing.T, kex []string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: kex}, NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					nc.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				go func() {
					for c := range chans {
						_ = c.Reject(ssh.Prohibited, "no")
					}
				}()
				_ = sc.Wait()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSHKeyExchange(t *testing.T) {
	for _, c := range []struct {
		name string
		kex  []string
		pq   bool
	}{
		{"hybrid", []string{ssh.KeyExchangeMLKEM768X25519}, true},
		{"classical only", []string{ssh.KeyExchangeCurve25519}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second} // #nosec G106 -- a test server made here
			cl, err := ssh.Dial("tcp", sshServer(t, c.kex), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			k := OfSSH(cl.Conn)
			if k == nil || k.Protocol != SSH || k.Name != c.kex[0] || k.PostQuantum != c.pq {
				t.Fatalf("got %+v, want %s (post-quantum %v)", k, c.kex[0], c.pq)
			}
			if c.pq != (k.Hint == "") || !c.pq && !strings.Contains(k.Hint, "OpenSSH 9.9") {
				t.Errorf("hint %q", k.Hint)
			}
		})
	}
}

func TestFromSSHUnknown(t *testing.T) {
	if FromSSH("") != nil {
		t.Error("an empty name gave a key exchange")
	}
}
