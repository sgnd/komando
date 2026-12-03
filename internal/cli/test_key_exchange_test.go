package cli

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// `komando test` and the facts of a server say which key exchange the SSH
// connection used. A server that has the post-quantum hybrid gets it (komando
// asks for it first); one that has only a classical exchange is named, with
// a hint that the server is the limit and what to change on it.
func TestTestShowsKeyExchange(t *testing.T) {
	for _, c := range []struct {
		name string
		kex  string
		pq   bool
	}{
		{"hybrid", ssh.KeyExchangeMLKEM768X25519, true},
		{"classical only", ssh.KeyExchangeCurve25519, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := startFakeServerKex(t, []string{c.kex})
			srv.reply("deploy\ndev\nsudo-ok\n")
			res := mustRun(t, "test", "dev")["results"].([]any)[0].(map[string]any)
			det, _ := res["detail"].(map[string]any)
			wantKeyExchange(t, "test", det["key_exchange"], c.kex, c.pq)

			fr := mustRun(t, "snippet", "exec", "facts", "dev")
			facts, _ := fr["result"].(map[string]any)
			wantKeyExchange(t, "facts", facts["key_exchange"], c.kex, c.pq)
		})
	}
}

// The text of `komando test` says when a target's key exchange is not
// post-quantum, with the hint.
func TestTestTextNamesAClassicalKeyExchange(t *testing.T) {
	srv := startFakeServerKex(t, []string{ssh.KeyExchangeCurve25519})
	srv.reply("deploy\ndev\nsudo-ok\n")
	t.Setenv("KOMANDO_OUTPUT", "text")
	got := captureOutput(t, func() error { return runRoot(t, "test", "dev") })
	if !strings.Contains(got, "dev: key exchange curve25519-sha256 is not post-quantum") || !strings.Contains(got, "OpenSSH 9.9") {
		t.Errorf("the text does not name the classical key exchange and its hint:\n%s", got)
	}
}

// `komando test` of a conn says which TLS group its login check used,
// whichever library speaks TLS: here a registry that offers the hybrid,
// and one that offers only a classical group.
func TestTestShowsTLSKeyExchange(t *testing.T) {
	for _, c := range []struct {
		name   string
		curves []tls.CurveID
		want   string
		pq     bool
	}{
		{"hybrid", nil, "X25519MLKEM768", true},
		{"classical only", []tls.CurveID{tls.X25519}, "x25519", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
			srv.TLS = &tls.Config{CurvePreferences: c.curves}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			mustRun(t, "registry", "oci", "add", "reg", "registry://"+strings.TrimPrefix(srv.URL, "https://")+"?tls=skip-verify")
			res := mustRun(t, "test", "reg")["results"].([]any)[0].(map[string]any)
			det, _ := res["detail"].(map[string]any)
			k, ok := det["key_exchange"].(map[string]any)
			if !ok || k["protocol"] != "tls" || k["name"] != c.want || k["post_quantum"] != c.pq {
				t.Fatalf("key_exchange %v, want tls %s post_quantum %v", det["key_exchange"], c.want, c.pq)
			}
			// ?tls=skip-verify: the certificate is not checked, which the
			// field and, for a post-quantum exchange, the hint say
			if k["certificate_checked"] != false {
				t.Errorf("certificate_checked %v, want false under ?tls=skip-verify", k["certificate_checked"])
			}
			want := "OpenSSL 3.5"
			if c.pq {
				want = "person in the middle"
			}
			if hint, _ := k["hint"].(string); !strings.Contains(hint, want) {
				t.Errorf("hint %q, want one with %q", hint, want)
			}
		})
	}
}

// A conn without TLS says so, even when what the server sends looks like
// a post-quantum ServerHello, and the text names it.
func TestTestPlaintextSaysNoTLS(t *testing.T) {
	invHome(t)
	forged := []byte{0x16, 0x03, 0x03, 0x00, 0x56, 0x02, 0x00, 0x00, 0x52, 0x03, 0x03}
	forged = append(forged, make([]byte, 32)...)
	forged = append(forged, 0x00, 0x13, 0x01, 0x00, 0x00, 0x0e,
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00)
	forged[4], forged[8] = byte(len(forged)-5), byte(len(forged)-9)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(forged) }))
	t.Cleanup(srv.Close)
	mustRun(t, "registry", "oci", "add", "plain", "registry://"+strings.TrimPrefix(srv.URL, "http://")+"?tls=false")
	res := mustRun(t, "test", "plain")["results"].([]any)[0].(map[string]any)
	det, _ := res["detail"].(map[string]any)
	addr := strings.TrimPrefix(srv.URL, "http://")
	if k, _ := det["key_exchange"].(map[string]any); k["protocol"] != "none" || k["post_quantum"] != false || k["server"] != addr {
		t.Fatalf("key_exchange %v, want no TLS to %s", det["key_exchange"], addr)
	}
	t.Setenv("KOMANDO_OUTPUT", "text")
	got := captureOutput(t, func() error { return runRoot(t, "test", "plain") })
	if !strings.Contains(got, "plain: the connection to "+addr+" has no TLS") || !strings.Contains(got, "without TLS") {
		t.Errorf("the text does not say the conn has no TLS:\n%s", got)
	}
}

func wantKeyExchange(t *testing.T, where string, v any, name string, pq bool) {
	t.Helper()
	k, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: no key_exchange: %v", where, v)
	}
	if k["protocol"] != "ssh" || k["name"] != name || k["post_quantum"] != pq {
		t.Errorf("%s: key_exchange %v, want ssh %s post_quantum %v", where, k, name, pq)
	}
	hint, _ := k["hint"].(string)
	if pq != (hint == "") || !pq && !strings.Contains(hint, "OpenSSH 9.9") {
		t.Errorf("%s: hint %q", where, hint)
	}
}
