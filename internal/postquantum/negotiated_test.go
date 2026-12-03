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
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// tlsServer serves TLS on a local port with cfg (a certificate is added)
// and answers each connection's handshake, then closes it.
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
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// dialTLS makes one handshake with a client config komando would build
// (Go's defaults, hooked by Watch) and returns what Seen kept.
func dialTLS(t *testing.T, addr string, verify func(tls.ConnectionState) error) (*KeyExchange, error) {
	t.Helper()
	ctx, seen := WithSeen(context.Background())
	cfg := Watch(ctx, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: verify}) // #nosec G402 -- a test server's own certificate
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return seen.Get(), err
	}
	c.Close()
	return seen.Get(), nil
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
			k, err := dialTLS(t, tlsServer(t, c.server), nil)
			if err != nil {
				t.Fatal(err)
			}
			if k == nil || k.Protocol != TLS || k.Name != c.want || k.PostQuantum != c.pq {
				t.Fatalf("got %+v, want %s (post-quantum %v)", k, c.want, c.pq)
			}
			if c.hint == "" && k.Hint != "" || !strings.Contains(k.Hint, c.hint) {
				t.Errorf("hint %q, want one with %q", k.Hint, c.hint)
			}
		})
	}
}

// A VerifyConnection the config had still runs, and a handshake it refuses
// is not kept.
func TestWatchKeepsTheConfigsOwnCheck(t *testing.T) {
	addr := tlsServer(t, &tls.Config{})
	refused := errors.New("refused by the config's own check")
	k, err := dialTLS(t, addr, func(tls.ConnectionState) error { return refused })
	if err == nil || !strings.Contains(err.Error(), refused.Error()) {
		t.Fatalf("the config's own check did not run: %v", err)
	}
	if k != nil {
		t.Errorf("a refused handshake was kept: %+v", k)
	}
}

// Without a Seen in the context, Watch leaves the config as it was.
func TestWatchWithoutSeen(t *testing.T) {
	c := &tls.Config{}
	if Watch(context.Background(), c).VerifyConnection != nil {
		t.Error("Watch hooked a config with no Seen to report to")
	}
	if Watch(context.Background(), nil) != nil {
		t.Error("Watch made a config out of nil")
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
