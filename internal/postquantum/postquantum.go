// Package postquantum keeps komando's key exchange post-quantum hybrid
// first and says which key exchange a connection used. SSH offers
// mlkem768x25519-sha256 first; a TLS config offers X25519MLKEM768 first
// (Go's default order) and never caps the version below TLS 1.3. The tests
// of this package check that no code narrows either list.
//
// KeyExchange is the answer `komando test` and the facts of a server give:
// the exchange the server chose, whether it is post-quantum, and, when it
// is not, what to change on the server. Seen collects the key exchanges of
// one call: Watch hooks a TLS config so each handshake Go's TLS stack
// completes with it under that context lands there.
package postquantum

import (
	"context"
	"sync"

	"golang.org/x/crypto/ssh"
)

// The protocols a KeyExchange names. None: the connection had no TLS.
const (
	SSH  = "ssh"
	TLS  = "tls"
	None = "none"
)

// KeyExchange is the key exchange a connection used.
type KeyExchange struct {
	Protocol    string `json:"protocol"`       // ssh, tls or none
	Name        string `json:"name"`           // mlkem768x25519-sha256, X25519MLKEM768, x25519, no TLS, ...
	PostQuantum bool   `json:"post_quantum"`   // ML-KEM, alone or in a hybrid
	Hint        string `json:"hint,omitempty"` // what to change: on the server, or on the conn
	// CertificateChecked (TLS) says whether komando checked the server's
	// certificate. Without the check a post-quantum exchange still keeps a
	// recording from being read later, but not a person in the middle, who
	// would hold the key.
	CertificateChecked *bool  `json:"certificate_checked,omitempty"`
	Server             string `json:"server,omitempty"` // TLS and none: the server the connection went to (the target, or a token service)
}

// NoTLS is the answer for a connection to server that carried the login
// or the data without TLS: whatever else the check saw, it is not
// post-quantum.
func NoTLS(server string) *KeyExchange {
	return &KeyExchange{Protocol: None, Name: "no TLS", Server: server,
		Hint: "the login and the data cross the network without TLS, so nothing protects them now or later: " +
			"turn TLS on for this conn and on the server (`komando doctor` names the setting)"}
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

// Seen collects the key exchanges of one call. The weakest one stays: a
// check whose connections are all post-quantum but one (a registry's
// token service, one node of a cluster) shows that one, with its server
// name, since a password that crossed it is only as safe as it is. Safe
// for several goroutines.
type Seen struct {
	mu  sync.Mutex
	kex *KeyExchange
	// dials and handshakes count, for a client that reports its dials
	// (CountDial), the connections it made and the TLS handshakes Watch
	// saw: Go's TLS client makes one handshake per connection and never
	// another, so fewer handshakes than dials means a connection went on
	// without TLS (Unprotected)
	dials, handshakes int
}

// Add keeps k when it is weaker than the one kept (see strength).
func (s *Seen) Add(k *KeyExchange) {
	if s == nil || k == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kex == nil || strength(k) < strength(s.kex) {
		c := *k
		s.kex = &c
	}
}

// strength orders key exchanges from the weakest: none (no TLS), then
// classical, then post-quantum with an unchecked certificate, then
// post-quantum.
func strength(k *KeyExchange) int {
	switch {
	case k.Protocol == None:
		return 0
	case !k.PostQuantum:
		return 1
	case k.CertificateChecked != nil && !*k.CertificateChecked:
		return 2
	}
	return 3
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
// passed to Watch) keep their key exchange in the returned Seen.
func WithSeen(ctx context.Context) (context.Context, *Seen) {
	s := &Seen{}
	return context.WithValue(ctx, seenKey{}, s), s
}

// CountDial counts, in the Seen of ctx, a connection a client made (see
// Seen and Unprotected).
func CountDial(ctx context.Context) {
	if s := seenOf(ctx); s != nil {
		s.mu.Lock()
		s.dials++
		s.mu.Unlock()
	}
}

// Unprotected says whether a client that counts its dials made more
// connections than TLS handshakes under ctx: one of them, maybe the one it
// kept, had no TLS.
func Unprotected(ctx context.Context) bool {
	s := seenOf(ctx)
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials > s.handshakes
}

// MarkNoTLS records, in the Seen of ctx, a connection to server that went
// on without TLS. It wins over every other key exchange of the call.
func MarkNoTLS(ctx context.Context, server string) {
	seenOf(ctx).Add(NoTLS(server))
}

// Kept is k, the key exchange of the connection a call kept, unless the
// call's Seen holds a connection without TLS (MarkNoTLS): then that one,
// since the login may have crossed it in clear.
func Kept(ctx context.Context, k *KeyExchange) *KeyExchange {
	if s := seenOf(ctx).Get(); s != nil && s.Protocol == None {
		return s
	}
	return k
}

// Collecting says whether ctx has a Seen (see WithSeen).
func Collecting(ctx context.Context) bool { return seenOf(ctx) != nil }

func seenOf(ctx context.Context) *Seen {
	s, _ := ctx.Value(seenKey{}).(*Seen)
	return s
}
