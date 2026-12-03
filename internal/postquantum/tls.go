package postquantum

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
)

// tlsNames are the IANA names of the TLS groups Go negotiates.
var tlsNames = map[tls.CurveID]string{
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	tls.MLKEM1024:          "MLKEM1024",
	tls.X25519:             "x25519",
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
}

// tlsPostQuantum are the TLS groups with ML-KEM in them.
var tlsPostQuantum = map[tls.CurveID]bool{
	tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true, tls.MLKEM1024: true,
}

// FromTLS is the key exchange of a TLS handshake: the version and cipher
// suite the server chose and, for TLS 1.3, its group. TLS 1.2 and older
// have no post-quantum group: the name says the exchange the cipher suite
// names (ECDHE or RSA) and the version.
func FromTLS(version, suite uint16, group tls.CurveID) *KeyExchange {
	if version < tls.VersionTLS13 {
		kind := "RSA"
		if strings.Contains(tls.CipherSuiteName(suite), "ECDHE") {
			kind = "ECDHE"
		}
		v := tls.VersionName(version)
		return &KeyExchange{Protocol: TLS, Name: kind + " (" + v + ")",
			Hint: "the server speaks " + v + " only, which has no post-quantum key exchange: " +
				"turn on TLS 1.3 with X25519MLKEM768 on the server (OpenSSL 3.5 or later offers it by default)"}
	}
	name, ok := tlsNames[group]
	if !ok {
		name = group.String()
	}
	k := &KeyExchange{Protocol: TLS, Name: name, PostQuantum: tlsPostQuantum[group]}
	if !k.PostQuantum {
		k.Hint = "the server chose " + name + " although komando offered X25519MLKEM768 first: " +
			"its TLS library is the limit; OpenSSL 3.5 or later offers it by default, older ones need an upgrade " +
			"(or a proxy in front that has it)"
	}
	return k
}

// maxSniff is how much of what a server sends first Sniff reads for a
// ServerHello: a protocol's own greeting (Postgres, MySQL, SQL Server)
// comes before it, and an X25519MLKEM768 ServerHello is over 1 KB.
const maxSniff = 64 << 10

// Sniff wraps dial so each connection it makes reports the server's TLS
// key exchange to the Seen of ctx (the context of the call, not of each
// dial: a library may dial with its own). Without a Seen, dial is returned
// as it is. The ServerHello is read from what the server sends, so it
// works whichever library speaks TLS on the connection and whatever comes
// before the handshake; the bytes pass through unchanged.
func Sniff(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	s := seenOf(ctx)
	if s == nil || dial == nil {
		return dial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &sniffConn{Conn: c, seen: s}, nil
	}
}

type sniffConn struct {
	net.Conn
	seen *Seen
	mu   sync.Mutex
	buf  []byte
	done bool
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.look(p[:n])
	}
	return n, err
}

func (c *sniffConn) look(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.buf = append(c.buf, b...)
	if sh, ok := findServerHello(c.buf); ok {
		c.seen.Add(FromTLS(sh.version, sh.suite, sh.group))
		c.done, c.buf = true, nil
		return
	}
	if len(c.buf) >= maxSniff {
		c.done, c.buf = true, nil
	}
}

type serverHello struct {
	version, suite uint16
	group          tls.CurveID
}

// findServerHello finds a whole TLS ServerHello record in b (RFC 8446
// 4.1.3): a handshake record whose message is a ServerHello that parses to
// its end. A HelloRetryRequest has the same form and names the group the
// handshake goes on with.
func findServerHello(b []byte) (serverHello, bool) {
	for i := 0; i+6 <= len(b); i++ {
		if b[i] != 0x16 || b[i+1] != 0x03 || b[i+2] > 0x04 || b[i+5] != 0x02 {
			continue
		}
		n := int(b[i+3])<<8 | int(b[i+4])
		if n < 4 || i+5+n > len(b) {
			continue
		}
		rec := b[i+5 : i+5+n]
		hl := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
		if 4+hl > n {
			continue
		}
		if sh, ok := parseServerHello(rec[4 : 4+hl]); ok {
			return sh, true
		}
	}
	return serverHello{}, false
}

func parseServerHello(m []byte) (serverHello, bool) {
	if len(m) < 35 || m[0] != 0x03 || m[1] < 0x01 || m[1] > 0x03 {
		return serverHello{}, false
	}
	sh := serverHello{version: u16(m[0:])}
	p := 35 + int(m[34])
	if m[34] > 32 || p+3 > len(m) || m[p+2] != 0 { // session id, suite, compression none
		return serverHello{}, false
	}
	sh.suite, p = u16(m[p:]), p+3
	if p == len(m) {
		return sh, sh.version < tls.VersionTLS13
	}
	if p+2 > len(m) || p+2+int(u16(m[p:])) != len(m) {
		return serverHello{}, false
	}
	for p += 2; p < len(m); {
		if p+4 > len(m) {
			return serverHello{}, false
		}
		typ, n := u16(m[p:]), int(u16(m[p+2:]))
		data := m[p+4:]
		if n > len(data) {
			return serverHello{}, false
		}
		switch {
		case typ == 0x002b && n == 2: // supported_versions
			sh.version = u16(data)
		case typ == 0x0033 && n >= 2: // key_share
			sh.group = tls.CurveID(u16(data))
		}
		p += 4 + n
	}
	if sh.version >= tls.VersionTLS13 && sh.group == 0 {
		return serverHello{}, false
	}
	return sh, true
}

func u16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
