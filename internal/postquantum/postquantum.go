// Package postquantum keeps komando's key exchange post-quantum hybrid
// first and says which key exchange a connection used. SSH offers
// mlkem768x25519-sha256 first; a TLS config offers X25519MLKEM768 first
// (Go's default order) and never caps the version below TLS 1.3. The tests
// of this package check that no code narrows either list.
//
// KeyExchange is the answer `komando test` and the facts of a server give:
// the exchange the server chose, whether it is post-quantum, and, when it
// is not, what to change on the server. Seen collects the TLS exchanges of
// one call: Watch hooks a TLS config so each handshake made with it under
// that context lands there.
package postquantum

import (
	"context"
	"crypto/tls"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// The protocols a KeyExchange names.
const (
	SSH = "ssh"
	TLS = "tls"
)

// KeyExchange is the key exchange a connection used.
type KeyExchange struct {
	Protocol    string `json:"protocol"`       // ssh or tls
	Name        string `json:"name"`           // mlkem768x25519-sha256, X25519MLKEM768, x25519, ...
	PostQuantum bool   `json:"post_quantum"`   // a hybrid with ML-KEM
	Hint        string `json:"hint,omitempty"` // not post-quantum: what to change on the server
}

// sshHybrid are the SSH key exchanges komando counts as post-quantum: the
// ones x/crypto/ssh can negotiate.
var sshHybrid = map[string]bool{ssh.KeyExchangeMLKEM768X25519: true}

// sshHint is the next step when an SSH server chose a classical exchange.
const sshHint = "the server has no " + ssh.KeyExchangeMLKEM768X25519 + ", which komando asks for first: " +
	"OpenSSH 9.9 or later offers it by default; on another SSH server, add it to the server's key exchanges"

// FromSSH is the key exchange an SSH connection negotiated: the
// Algorithms().KeyExchange of the connection. Empty: unknown (nil).
func FromSSH(name string) *KeyExchange {
	if name == "" {
		return nil
	}
	k := &KeyExchange{Protocol: SSH, Name: name, PostQuantum: sshHybrid[name]}
	if !k.PostQuantum {
		k.Hint = sshHint
	}
	return k
}

// OfSSH reads the negotiated key exchange of an SSH connection; nil when
// the connection does not say (a control connection, a test double).
func OfSSH(c ssh.Conn) *KeyExchange {
	m, ok := c.(ssh.AlgorithmsConnMetadata)
	if !ok {
		return nil
	}
	return FromSSH(m.Algorithms().KeyExchange)
}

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

// FromTLS is the key exchange of a TLS handshake, read from the state a
// tls.Config's VerifyConnection gets. TLS 1.2 has no post-quantum group,
// and its group is not known yet at that point: the name says the
// exchange the cipher suite names (ECDHE or RSA) and the version.
func FromTLS(cs tls.ConnectionState) *KeyExchange {
	if cs.Version < tls.VersionTLS13 {
		kind := "RSA"
		if strings.Contains(tls.CipherSuiteName(cs.CipherSuite), "ECDHE") {
			kind = "ECDHE"
		}
		return &KeyExchange{Protocol: TLS, Name: kind + " (" + tlsVersion(cs.Version) + ")",
			Hint: "the server speaks " + tlsVersion(cs.Version) + " only, which has no post-quantum key exchange: " +
				"turn on TLS 1.3 with X25519MLKEM768 on the server (OpenSSL 3.5 or later offers it by default)"}
	}
	name, ok := tlsNames[cs.CurveID]
	if !ok {
		name = cs.CurveID.String()
	}
	k := &KeyExchange{Protocol: TLS, Name: name, PostQuantum: tlsPostQuantum[cs.CurveID]}
	if !k.PostQuantum {
		k.Hint = "the server chose " + name + " although komando offered X25519MLKEM768 first: " +
			"its TLS library is the limit; OpenSSL 3.5 or later offers it by default, older ones need an upgrade " +
			"(or a proxy in front that has it)"
	}
	return k
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return tls.VersionName(v)
}

// Seen collects the key exchanges of one call. The weakest one stays: a
// target that answers one connection with a hybrid and the next with a
// classical exchange shows the classical one. Safe for several goroutines.
type Seen struct {
	mu  sync.Mutex
	kex *KeyExchange
}

// Add keeps k unless a classical exchange is already kept.
func (s *Seen) Add(k *KeyExchange) {
	if s == nil || k == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kex == nil || s.kex.PostQuantum && !k.PostQuantum {
		c := *k
		s.kex = &c
	}
}

// Get is the kept key exchange, or nil.
func (s *Seen) Get() *KeyExchange {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kex == nil {
		return nil
	}
	c := *s.kex
	return &c
}

type seenKey struct{}

// WithSeen returns a context whose TLS handshakes (made with a config
// passed to Watch) are kept in the returned Seen.
func WithSeen(ctx context.Context) (context.Context, *Seen) {
	s := &Seen{}
	return context.WithValue(ctx, seenKey{}, s), s
}

func seenOf(ctx context.Context) *Seen {
	s, _ := ctx.Value(seenKey{}).(*Seen)
	return s
}

// Watch makes c report each handshake that passes its checks to the Seen
// of ctx, if ctx has one. A VerifyConnection c already has runs first; a
// handshake it refuses is not kept. c is changed in place and returned.
func Watch(ctx context.Context, c *tls.Config) *tls.Config {
	s := seenOf(ctx)
	if c == nil || s == nil {
		return c
	}
	verify := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		s.Add(FromTLS(cs))
		return nil
	}
	return c
}
