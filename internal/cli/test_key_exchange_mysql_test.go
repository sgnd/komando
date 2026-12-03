package cli

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

// classicalHello is a TLS 1.3 ServerHello record that names x25519, as a
// server can put any bytes into its plaintext greeting.
func classicalHello() []byte {
	ext := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
		0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20} // key_share: x25519, 32 bytes
	ext = append(ext, make([]byte, 32)...)
	body := append([]byte{0x03, 0x03}, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x01, 0x00, 0x00, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x02, 0x00, 0x00, byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, 0x00, byte(len(hs))}, hs...)
}

// myPacket is a MySQL packet: a 3-byte length, the sequence number, the
// payload.
func myPacket(seq byte, payload []byte) []byte {
	h := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
	return append(h, payload...)
}

func myRead(c io.Reader) ([]byte, bool) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, false
	}
	b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	_, err := io.ReadFull(c, b)
	return b, err == nil
}

// tlsMySQL is a MySQL server that greets in plaintext, with tail bytes
// after the plugin name that the client ignores (here a forged classical
// ServerHello), then speaks TLS (Go's defaults: post-quantum), takes any
// login, and answers every query with one row, utf8mb4.
func tlsMySQL(t *testing.T, tail []byte) string {
	t.Helper()
	return fakeMySQL(t, tail, true)
}

// fakeMySQL is tlsMySQL, or with withTLS false a server that has no TLS
// (its greeting does not offer SSL) and takes the login in plaintext.
func fakeMySQL(t *testing.T, tail []byte, withTLS bool) string {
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
			go serveMySQL(c, cert, tail, withTLS)
		}
	}()
	return ln.Addr().String()
}

func serveMySQL(c net.Conn, cert tls.Certificate, tail []byte, withTLS bool) {
	defer c.Close()
	flags := byte(0xaa) // with SSL (0x08 of the second byte)
	if !withTLS {
		flags = 0xa2
	}
	// protocol 41, SSL, secure connection, transactions, long password;
	// plugin auth in the upper flags
	g := append([]byte{10}, "8.0.40\x00"...)
	g = append(g, 1, 0, 0, 0)           // connection id
	g = append(g, "abcdefgh"...)        // auth data, part 1
	g = append(g, 0, 0x01, flags, 0xff) // filler, lower flags, utf8mb4
	g = append(g, 2, 0, 0x08, 0, 21)    // status, upper flags, auth data length
	g = append(g, make([]byte, 10)...)
	g = append(g, "ijklmnopqrst\x00"...) // auth data, part 2
	g = append(g, "mysql_native_password\x00"...)
	g = append(g, tail...)
	if _, err := c.Write(myPacket(0, g)); err != nil {
		return
	}
	var tc net.Conn = c
	okSeq := byte(2)
	if withTLS {
		if _, ok := myRead(c); !ok { // the SSL request
			return
		}
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		if s.Handshake() != nil {
			return
		}
		tc, okSeq = s, 3
	}
	if _, ok := myRead(tc); !ok { // the login
		return
	}
	_, _ = tc.Write(myPacket(okSeq, []byte{0, 0, 0, 2, 0, 0, 0}))
	for {
		p, ok := myRead(tc)
		if !ok || len(p) == 0 || p[0] == 1 { // COM_QUIT
			return
		}
		if p[0] != 3 { // not COM_QUERY (a ping): OK
			_, _ = tc.Write(myPacket(1, []byte{0, 0, 0, 2, 0, 0, 0}))
			continue
		}
		_, _ = tc.Write(myResult("utf8mb4"))
	}
}

// myResult is a text result set of one column and one row, value: a plain
// answer to komando's checks of sql_mode and character_set_client.
func myResult(value string) []byte {
	col := []byte{3, 'd', 'e', 'f', 0, 0, 0, 1, 'v', 0, 0x0c, 0x21, 0, 0, 1, 0, 0, 0xfd, 0, 0, 0, 0, 0}
	eof := []byte{0xfe, 0, 0, 2, 0}
	out := myPacket(1, []byte{1})
	out = append(out, myPacket(2, col)...)
	out = append(out, myPacket(3, eof)...)
	out = append(out, myPacket(4, append([]byte{byte(len(value))}, value...))...)
	return append(out, myPacket(5, eof)...)
}

// komando test reads the TLS group from Go's TLS stack, never from bytes
// on the wire: a greeting that holds a classical ServerHello ahead of a
// post-quantum handshake shows the post-quantum one. A byte sniffer, as
// komando once had, would take the forged one.
func TestTestMySQLGroupComesFromTheHandshake(t *testing.T) {
	invHome(t)
	addr := tlsMySQL(t, classicalHello())
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@"+addr+"/app?tls=skip-verify")
	d, e := invRun(t, "test", "my")
	if e != nil {
		t.Fatalf("%+v %v", e, d)
	}
	det, _ := d["results"].([]any)[0].(map[string]any)["detail"].(map[string]any)
	k, _ := det["key_exchange"].(map[string]any)
	if k["protocol"] != "tls" || k["name"] != "X25519MLKEM768" || k["post_quantum"] != true || k["certificate_checked"] != false {
		t.Fatalf("key_exchange %v, want the handshake's X25519MLKEM768, certificate not checked", det["key_exchange"])
	}
}

// MySQL with tls=preferred and a server without TLS: the driver goes on in
// plaintext, and komando test, which counts the connections against the
// TLS handshakes, says no TLS.
func TestTestMySQLPreferredWithoutTLS(t *testing.T) {
	invHome(t)
	addr := fakeMySQL(t, nil, false)
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@"+addr+"/app?tls=preferred")
	d, e := invRun(t, "test", "my")
	if e != nil {
		t.Fatalf("%+v %v", e, d)
	}
	det, _ := d["results"].([]any)[0].(map[string]any)["detail"].(map[string]any)
	k, _ := det["key_exchange"].(map[string]any)
	if k["protocol"] != "none" || k["post_quantum"] != false || k["server"] != addr {
		t.Fatalf("key_exchange %v, want no TLS to %s", det["key_exchange"], addr)
	}
}
