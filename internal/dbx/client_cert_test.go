package dbx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// testCert is a self-signed certificate for 127.0.0.1 and its key.
func testCert(t *testing.T, name string) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, leaf,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

// clientCertServer answers a Postgres SSLRequest with 'S', asks for a
// client certificate in the TLS handshake, and says on the channel how the
// handshake went: "refused" (the client did not accept the server),
// "no certificate" or "certificate"; then it hangs up.
func clientCertServer(t *testing.T, cert tls.Certificate) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sent := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req := make([]byte, 8)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				if _, err := c.Write([]byte("S")); err != nil {
					return
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert})
				switch {
				case tc.Handshake() != nil:
					sent <- "refused"
				case len(tc.ConnectionState().PeerCertificates) > 0:
					sent <- "certificate"
				default:
					sent <- "no certificate"
				}
			}()
		}
	}()
	return ln.Addr().String(), sent
}

// A Postgres conn's client certificate (sslcert, sslkey) still goes to the
// server when the conn has ?ca=: pgx finds the certificate by the TLS
// config it parsed, so pinCA changes that config in place instead of
// replacing it. It goes through pgx's Copy as well, which Open uses for a
// read-only connection. A server whose certificate is not under the CA is
// refused, and gets no client certificate.
func TestPinCAKeepsTheClientCertificate(t *testing.T) {
	srvCert, srvLeaf, _, _ := testCert(t, "server")
	otherCert, _, _, _ := testCert(t, "another CA's server")
	_, _, certPEM, keyPEM := testCert(t, "client")
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srvLeaf)
	for _, c := range []struct {
		name   string
		server tls.Certificate
		copy   bool
		want   string
	}{
		{"the server under ?ca=", srvCert, false, "certificate"},
		{"through Copy, as Open does", srvCert, true, "certificate"},
		{"a server under another CA", otherCert, false, "refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr, sent := clientCertServer(t, c.server)
			cfg, err := parsePostgres("postgres://app@" + addr + "/app?sslmode=require&sslcert=" + certFile + "&sslkey=" + keyFile)
			if err != nil {
				t.Fatal(err)
			}
			pinCA(cfg, pool)
			if c.copy {
				cfg = cfg.Copy()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if conn, err := pgx.ConnectConfig(ctx, cfg); err == nil {
				conn.Close(ctx)
			}
			select {
			case got := <-sent:
				if got != c.want {
					t.Errorf("the handshake: %s, want %s", got, c.want)
				}
			case <-ctx.Done():
				t.Fatal("no TLS handshake reached the server")
			}
		})
	}
}
