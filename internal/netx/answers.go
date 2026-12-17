package netx

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// Answers keeps a route's lookups for a short time, so a page that opens many
// connections to one name costs the far end one lookup, and lookups of one
// name at once share one. What it keeps is the lookup's answer, not a
// judgement: GuardFar judges it again on every use, so an address that became
// the far end's own since is refused. An error is never kept.
type Answers struct {
	TTL time.Duration // how long an answer is kept
	Max int           // how many names are kept at most

	mu    sync.Mutex
	kept  map[string]answer
	calls map[string]*answerCall
	now   func() time.Time // tests set it
}

type answer struct {
	ips []net.IP
	at  time.Time
}

type answerCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// Lookup returns host's answer: a kept one still fresh, the one a lookup of
// the same name already under way gives, or what lookup says. ctx bounds the
// wait for a lookup under way; lookup gets its own context from the caller.
func (a *Answers) Lookup(ctx context.Context, host string, lookup func() ([]net.IP, error)) ([]net.IP, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	a.mu.Lock()
	if a.now == nil {
		a.now = time.Now
	}
	if k, ok := a.kept[key]; ok && a.now().Sub(k.at) < a.TTL {
		a.mu.Unlock()
		return clone(k.ips), nil
	}
	if c, ok := a.calls[key]; ok {
		a.mu.Unlock()
		select {
		case <-c.done:
			return clone(c.ips), c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &answerCall{done: make(chan struct{})}
	if a.calls == nil {
		a.calls, a.kept = map[string]*answerCall{}, map[string]answer{}
	}
	a.calls[key] = c
	a.mu.Unlock()

	c.ips, c.err = lookup()
	a.mu.Lock()
	delete(a.calls, key)
	if c.err == nil {
		if len(a.kept) >= a.Max {
			a.dropOldest()
		}
		a.kept[key] = answer{ips: clone(c.ips), at: a.now()}
	}
	a.mu.Unlock()
	close(c.done)
	return clone(c.ips), c.err
}

// dropOldest makes room for one answer; a.mu is held.
func (a *Answers) dropOldest() {
	var oldest string
	var at time.Time
	for k, v := range a.kept {
		if oldest == "" || v.at.Before(at) {
			oldest, at = k, v.at
		}
	}
	delete(a.kept, oldest)
}

func clone(ips []net.IP) []net.IP {
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}
