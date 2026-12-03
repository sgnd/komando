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
	"errors"
	"io"
	"math/big"
	"net"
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
	return tlsServerAfter(t, cfg, []byte(serverGreeting))
}

// tlsServerAfter is tlsServer with another greeting.
func tlsServerAfter(t *testing.T, cfg *tls.Config, greeting []byte) string {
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
				if _, err := c.Write(greeting); err == nil {
					_ = tls.Server(c, cfg).Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// dialTLS makes one handshake, after the server's greeting (a protocol's
// own bytes before TLS, like Postgres's "S"), with a client config komando
// would build (Go's defaults) passed through Watch, and returns what Seen
// kept.
func dialTLS(t *testing.T, addr string) *KeyExchange {
	t.Helper()
	return dialTLSAfter(t, addr, len(serverGreeting))
}

// dialTLSAfter is dialTLS after a greeting of n bytes.
func dialTLSAfter(t *testing.T, addr string, n int) *KeyExchange {
	t.Helper()
	ctx, seen := WithSeen(context.Background())
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	greeting := make([]byte, n)
	if _, err := io.ReadFull(nc, greeting); err != nil {
		t.Fatal(err)
	}
	c := tls.Client(nc, Watch(ctx, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})) // #nosec G402 -- a test server's own certificate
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
		// the client sends key shares for X25519MLKEM768 and x25519 only:
		// the server answers with a HelloRetryRequest for P-256
		{"P-256 only, after a HelloRetryRequest", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, "secp256r1", false, "OpenSSL 3.5"},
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

// Without a Seen, Watch leaves the config as it is; a nil config (no TLS)
// stays nil; WatchHTTP gives an HTTP client's nil config (Go's defaults)
// a hook only under a Seen.
func TestWatchWithoutSeen(t *testing.T) {
	c := &tls.Config{}
	if Watch(context.Background(), c) != c || c.VerifyConnection != nil {
		t.Error("Watch changed a config with no Seen to report to")
	}
	ctx, _ := WithSeen(context.Background())
	if Watch(ctx, nil) != nil || WatchHTTP(context.Background(), nil) != nil {
		t.Error("Watch made a config out of nil")
	}
	if w := WatchHTTP(ctx, nil); w == nil || w.VerifyConnection == nil || w.MinVersion != tls.VersionTLS12 {
		t.Errorf("WatchHTTP under a Seen: %+v", w)
	}
	if Watch(ctx, c) == c || c.VerifyConnection != nil {
		t.Error("Watch changed the caller's config instead of a copy")
	}
}

// A VerifyConnection the config had still runs, and a handshake it
// refuses is not kept.
func TestWatchKeepsTheConfigsOwnCheck(t *testing.T) {
	addr := tlsServerAfter(t, &tls.Config{}, nil)
	refused := errors.New("refused by the config's own check")
	ctx, seen := WithSeen(context.Background())
	cfg := Watch(ctx, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // #nosec G402 -- a test server's own certificate
		VerifyConnection: func(tls.ConnectionState) error { return refused }})
	c, err := tls.Dial("tcp", addr, cfg)
	if err == nil {
		c.Close()
	}
	if err == nil || !strings.Contains(err.Error(), refused.Error()) {
		t.Fatalf("the config's own check did not run: %v", err)
	}
	if k := seen.Get(); k != nil {
		t.Errorf("a refused handshake was kept: %+v", k)
	}
}

// The name the client asked for is kept with the exchange.
func TestTLSKeyExchangeNamesTheServer(t *testing.T) {
	addr := tlsServerAfter(t, &tls.Config{}, nil)
	ctx, seen := WithSeen(context.Background())
	c, err := tls.Dial("tcp", addr, Watch(ctx, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "localhost", RootCAs: nil, InsecureSkipVerify: true})) // #nosec G402 -- a test server's own certificate
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if k := seen.Get(); k == nil || k.Server != "localhost" {
		t.Errorf("got %+v, want server localhost", k)
	}
}

// A TLS 1.3 state without a group (a resumption without a key exchange)
// says nothing rather than guess.
func TestFromTLSWithoutAGroup(t *testing.T) {
	if k := FromTLS(tls.ConnectionState{Version: tls.VersionTLS13}); k != nil {
		t.Errorf("got %+v", k)
	}
}

// forgedHello is a TLS 1.3 ServerHello record that names X25519MLKEM768,
// as anyone on a plaintext path could put it in front of a handshake.
func forgedHello() []byte {
	ext := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
		0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00} // key_share: X25519MLKEM768
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x01, 0x00, 0x00, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x02, 0x00, 0x00, byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, 0x00, byte(len(hs))}, hs...)
}

// Bytes before the handshake that look like a post-quantum ServerHello do
// not count: the handshake that follows is classical, and that is what
// komando says.
func TestForgedHelloBeforeTLS(t *testing.T) {
	greeting := append([]byte("S"), forgedHello()...)
	k := dialTLSAfter(t, tlsServerAfter(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, greeting), len(greeting))
	if k == nil || k.PostQuantum || k.Name != "x25519" {
		t.Fatalf("got %+v, want the classical x25519 of the real handshake", k)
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
