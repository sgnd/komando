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

// The protocols a KeyExchange names.
const (
	SSH = "ssh"
	TLS = "tls"
)

// KeyExchange is the key exchange a connection used.
type KeyExchange struct {
	Protocol    string `json:"protocol"`         // ssh or tls
	Name        string `json:"name"`             // mlkem768x25519-sha256, X25519MLKEM768, x25519, ...
	PostQuantum bool   `json:"post_quantum"`     // a hybrid with ML-KEM
	Hint        string `json:"hint,omitempty"`   // not post-quantum: what to change on the server
	Server      string `json:"server,omitempty"` // TLS: the name the client asked for (the target, or a token service it was sent on to)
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
// passed to Watch) keep their key exchange in the returned Seen.
func WithSeen(ctx context.Context) (context.Context, *Seen) {
	s := &Seen{}
	return context.WithValue(ctx, seenKey{}, s), s
}

// Collecting says whether ctx has a Seen (see WithSeen).
func Collecting(ctx context.Context) bool { return seenOf(ctx) != nil }

func seenOf(ctx context.Context) *Seen {
	s, _ := ctx.Value(seenKey{}).(*Seen)
	return s
}
