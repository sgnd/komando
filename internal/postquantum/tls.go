package postquantum

import (
	"context"
	"crypto/tls"
	"strings"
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

// FromTLS is the key exchange of a TLS handshake, from the state Go's TLS
// stack keeps of it (ConnectionState.CurveID, set before VerifyConnection
// runs); checked says whether the client checked the server's certificate.
// TLS 1.2 and older have no post-quantum group. nil: the state names no
// key exchange (a TLS 1.3 resumption without one).
func FromTLS(cs tls.ConnectionState, checked bool) *KeyExchange {
	k := &KeyExchange{Protocol: TLS, Server: cs.ServerName, CertificateChecked: &checked}
	name := tlsNames[cs.CurveID]
	if name == "" && cs.CurveID != 0 {
		name = cs.CurveID.String()
	}
	if cs.Version < tls.VersionTLS13 {
		if name == "" {
			name = "RSA"
			if strings.Contains(tls.CipherSuiteName(cs.CipherSuite), "ECDHE") {
				name = "ECDHE"
			}
		}
		v := tls.VersionName(cs.Version)
		k.Name = name + " (" + v + ")"
		k.Hint = "the server speaks " + v + " only, which has no post-quantum key exchange: " +
			"turn on TLS 1.3 with X25519MLKEM768 on the server (OpenSSL 3.5 or later offers it by default)"
		return k
	}
	if name == "" {
		return nil
	}
	k.Name, k.PostQuantum = name, tlsPostQuantum[cs.CurveID]
	switch {
	case !k.PostQuantum:
		k.Hint = "the server chose " + name + " although komando offered X25519MLKEM768 first: " +
			"its TLS library is the limit; OpenSSL 3.5 or later offers it by default, older ones need an upgrade " +
			"(or a proxy in front that has it)"
	case !checked:
		k.Hint = uncheckedHint
	}
	return k
}

// uncheckedHint is the next step for a post-quantum exchange whose
// server certificate komando did not check.
const uncheckedHint = "the server's certificate was not checked: the post-quantum exchange keeps a recording " +
	"from being read later, but not a person in the middle, who would hold the key; make the conn check it " +
	"(`komando doctor` names the setting)"

// Checked says whether c checks the server's certificate: Go's own check,
// or a check of the config's own (pgx's verify-ca, go-mssqldb's name check).
func Checked(c *tls.Config) bool {
	return c != nil && (!c.InsecureSkipVerify || c.VerifyPeerCertificate != nil || c.VerifyConnection != nil)
}

// Watch returns a copy of c that reports each handshake it completes to
// the Seen of ctx (`komando test`). Without a Seen, or for a nil c (no
// TLS), c comes back as it is. A VerifyConnection c has runs first, and a
// handshake it refuses is not kept. Only a handshake Go's TLS stack made
// is reported: bytes that merely look like TLS never count.
func Watch(ctx context.Context, c *tls.Config) *tls.Config {
	s := seenOf(ctx)
	if c == nil || s == nil {
		return c
	}
	w := c.Clone()
	verify, checked := c.VerifyConnection, Checked(c)
	w.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		s.mu.Lock()
		s.handshakes++
		s.mu.Unlock()
		s.Add(FromTLS(cs, checked))
		return nil
	}
	return w
}

// WatchHTTP is Watch for an http.Transport's TLSClientConfig, where nil
// means Go's defaults rather than no TLS: under `komando test` a nil
// config becomes an empty one (the same defaults) so it can report.
func WatchHTTP(ctx context.Context, c *tls.Config) *tls.Config {
	if c == nil && Collecting(ctx) {
		c = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return Watch(ctx, c)
}
