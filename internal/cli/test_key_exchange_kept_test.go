package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/postquantum"
	"github.com/sgnd/komando/internal/registry"
)

// pgMessage is one backend message: its type, then its length and body.
func pgMessage(typ byte, body ...byte) []byte {
	m := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(m[1:], uint32(4+len(body)))
	return append(m, body...)
}

// pgError is an ErrorResponse with the SQLSTATE code.
func pgError(code, msg string) []byte {
	var b []byte
	for _, f := range [][2]string{{"S", "FATAL"}, {"V", "FATAL"}, {"C", code}, {"M", msg}} {
		b = append(append(append(b, f[0][0]), f[1]...), 0)
	}
	return pgMessage('E', append(b, 0)...)
}

// pgServer is a fake Postgres. tlsLogin: a session over TLS logs in (else
// it is refused with 53300 after the startup message). plainLogin: a
// session without TLS logs in (else it is asked for its password in clear,
// then refused with 53300, as a server at its connection limit does).
type pgServer struct{ tlsLogin, plainLogin bool }

// fallbackPG is a Postgres server that finishes a TLS handshake when asked
// (a post-quantum one: Go's defaults), then refuses the login with 53300
// (too many connections), and lets a login without TLS in. pgx with
// sslmode=prefer, the default, then logs in without TLS.
func fallbackPG(t *testing.T) string {
	t.Helper()
	return startPG(t, pgServer{plainLogin: true})
}

func startPG(t *testing.T, s pgServer) string {
	t.Helper()
	cert, _ := evilCert(t)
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
			go s.serve(c, cert)
		}
	}()
	return ln.Addr().String()
}

// pgRead reads one length-prefixed startup-phase message.
func pgRead(r *bufio.Reader) []byte {
	var n int32
	if binary.Read(r, binary.BigEndian, &n) != nil || n < 8 {
		return nil
	}
	b := make([]byte, n-4)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil
	}
	return b
}

func (s pgServer) serve(c net.Conn, cert tls.Certificate) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		b := pgRead(r)
		if b == nil {
			return
		}
		switch binary.BigEndian.Uint32(b[:4]) {
		case 80877103: // SSLRequest
			_, _ = c.Write([]byte("S"))
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			if tc.Handshake() != nil {
				return
			}
			tr := bufio.NewReader(tc)
			if pgRead(tr) == nil {
				return
			}
			if !s.tlsLogin {
				_, _ = tc.Write(pgError("53300", "sorry, too many clients already"))
				return
			}
			pgSession(tc, tr)
			return
		case 80877104: // GSSENCRequest
			_, _ = c.Write([]byte("N"))
			continue
		}
		break // the startup message, without TLS
	}
	if !s.plainLogin {
		_, _ = c.Write(pgMessage('R', 0, 0, 0, 3)) // the password in clear, please
		if typ, _ := r.ReadByte(); typ == 'p' {
			_, _ = c.Write(pgError("53300", "too many connections for role"))
		}
		return
	}
	pgSession(c, r)
}

// pgSession logs the client in and answers just enough of the protocol for
// a ping, and for every query one text column with one row, "on" (SHOW
// standard_conforming_strings).
func pgSession(c net.Conn, r *bufio.Reader) {
	ready := pgMessage('Z', 'I')
	_, _ = c.Write(append(pgMessage('R', 0, 0, 0, 0), ready...))
	column := append([]byte{0, 1, 'v', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff}, 0xff, 0xff, 0xff, 0xff, 0, 0)
	for {
		typ, err := r.ReadByte()
		if err != nil {
			return
		}
		var n int32
		if binary.Read(r, binary.BigEndian, &n) != nil || n < 4 {
			return
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		switch typ {
		case 'Q':
			_, _ = c.Write(append(pgMessage('I'), ready...))
		case 'P':
			_, _ = c.Write(pgMessage('1'))
		case 'B':
			_, _ = c.Write(pgMessage('2'))
		case 'D':
			if len(body) > 0 && body[0] == 'S' {
				_, _ = c.Write(pgMessage('t', 0, 0))
			}
			_, _ = c.Write(pgMessage('T', column...))
		case 'E':
			_, _ = c.Write(append(pgMessage('D', 0, 1, 0, 0, 0, 2, 'o', 'n'), pgMessage('C', append([]byte("SELECT 1"), 0)...)...))
		case 'S':
			_, _ = c.Write(ready)
		case 'X':
			return
		}
	}
}

// The read's main case, through komando's own way to the server: a TLS
// handshake that is then refused, and a login without TLS that pgx makes
// next. The result is the connection that was kept: no TLS.
func TestTestPostgresFallbackHasNoTLS(t *testing.T) {
	invHome(t)
	addr := fallbackPG(t)
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@"+addr+"/app?sslmode=prefer")
	d, e := invRun(t, "test", "pg")
	if e != nil {
		t.Fatalf("%+v %v", e, d)
	}
	res := d["results"].([]any)[0].(map[string]any)
	det, _ := res["detail"].(map[string]any)
	k, ok := det["key_exchange"].(map[string]any)
	if !ok || k["protocol"] != "none" || k["post_quantum"] != false || k["server"] != addr {
		t.Fatalf("key_exchange %v, want no TLS to %s: the login went without it", det["key_exchange"], addr)
	}
}

// An earlier attempt counts too (audit read 3, L1): with sslmode=allow the
// first attempt goes without TLS and sends the password in clear; the
// server refuses it after that (53300), and the next attempt, over TLS,
// is kept. The password crossed in clear, so the answer is no TLS.
func TestTestPostgresEarlierAttemptWithoutTLS(t *testing.T) {
	invHome(t)
	t.Setenv("PW", "made-up-password")
	mustRun(t, "credential", "password", "add", "pgpw", "--from-env", "PW")
	addr := startPG(t, pgServer{tlsLogin: true})
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@"+addr+"/app?sslmode=allow", "--credential", "pgpw")
	d, e := invRun(t, "test", "pg")
	if e != nil {
		t.Fatalf("%+v %v", e, d)
	}
	det, _ := d["results"].([]any)[0].(map[string]any)["detail"].(map[string]any)
	k, ok := det["key_exchange"].(map[string]any)
	if !ok || k["protocol"] != "none" || k["post_quantum"] != false {
		t.Fatalf("key_exchange %v, want no TLS: an attempt sent the password without it", det["key_exchange"])
	}
}

// The read's second case: a registry over plain HTTP whose login sends
// the client to a token service over TLS. The token service's post-quantum
// handshake does not count: the password and the data crossed plain HTTP.
func TestPlainRegistryWithATLSTokenService(t *testing.T) {
	realm := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"token":"t1"}`)
	}))
	t.Cleanup(realm.Close)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t1" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm.URL+`/token",service="reg"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	pool := x509.NewCertPool()
	pool.AddCert(realm.Certificate())
	ctx, seen := postquantum.WithSeen(context.Background())
	if err := registry.New(ctx, host, registry.TLS{Plain: true, RootCAs: pool}, "u", "p", nil).Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if k := seen.Get(); k == nil || !k.PostQuantum {
		t.Fatalf("the token service's handshake was not seen: %+v", k)
	}
	tgt, err := driver.Parse("registry://" + host + "?tls=false")
	if err != nil {
		t.Fatal(err)
	}
	if k := connKeyExchange(tgt, "login", seen); k == nil || k.Protocol != postquantum.None || k.PostQuantum || k.Server != tgt.Address {
		t.Fatalf("got %+v, want no TLS to %s", k, tgt.Address)
	}
}

// Which conns send their traffic without TLS by their own settings.
func TestWithoutTLS(t *testing.T) {
	for url, want := range map[string]bool{
		"redis://10.0.0.5:6379/0":                        true,
		"rediss://10.0.0.5:6379/0":                       false,
		"mysql://app@10.0.0.5/app":                       true,
		"mysql://app@10.0.0.5/app?tls=true":              false,
		"mysql://app@10.0.0.5/app?tls=preferred":         false, // the kept connection says
		"sqlserver://sa@10.0.0.5/app":                    true,  // encrypts the login alone
		"sqlserver://sa@10.0.0.5/app?encrypt=true":       false,
		"postgres://app@10.0.0.5/app?sslmode=disable":    false, // the kept connection says
		"registry://10.0.0.5:5000?tls=false":             true,
		"registry://10.0.0.5:5000":                       false,
		"mongodb://app@10.0.0.5/app":                     true,
		"mongodb://app@10.0.0.5/app?tls=true":            false,
		"kafka://10.0.0.5:9092":                          true,
		"clickhouse://default@10.0.0.5:8443/db?tls=true": false,
		"sqlite:///tmp/app.db":                           false,
	} {
		tgt, err := driver.Parse(url)
		if err != nil {
			t.Errorf("%s: %v", url, err)
			continue
		}
		if got := withoutTLS(tgt); got != want {
			t.Errorf("%s: without TLS %v, want %v", url, got, want)
		}
	}
}
