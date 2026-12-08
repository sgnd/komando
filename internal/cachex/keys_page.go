package cachex

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/redis/go-redis/v9"
)

// PageMax is the most keys one page may ask for (--count).
const PageMax = 1000

// DetailsMax is the most keys a page with details holds: each key's
// details are three more commands on the server (TYPE, PTTL, MEMORY USAGE)
// and its length.
const DetailsMax = 100

// scanHint is SCAN's COUNT: small batches keep a page close to --count and
// let the time box stop between them.
const scanHint = 100

// ErrCursor is a cursor komando did not give.
var ErrCursor = errors.New("not a cursor of this cache: give the next_cursor of the page before, or none for the first page")

// Page is one page of keys and where the next one starts ("" when the
// scan is done). Warning says when a Cluster changed under the cursor.
type Page struct {
	Items   []KeyInfo `json:"items"`
	Next    string    `json:"next_cursor,omitempty"`
	Warning string    `json:"-"`
}

// KeyPage lists about count keys matching pattern from cursor on, with
// SCAN (never KEYS) in whole batches, so on one server no key is lost
// between pages (in a Cluster, see clusterCursor and the docs).
// With details, each key's type, time to live, memory and length come in
// two pipelines for the whole page. It never reads a value. When ctx runs
// out, it returns what it has, with the cursor to go on from.
func KeyPage(ctx context.Context, c redis.UniversalClient, pattern string, count int, cursor string, details bool) (Page, error) {
	if pattern == "" {
		pattern = "*"
	}
	count = min(max(count, 1), PageMax)
	if details {
		count = min(count, DetailsMax)
	}
	if cc, ok := c.(*redis.ClusterClient); ok {
		return clusterPage(ctx, cc, pattern, count, cursor, details)
	}
	var cur uint64
	if cursor != "" {
		n, err := strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			return Page{}, ErrCursor
		}
		cur = n
	}
	names, next, err := scanBatches(ctx, c, pattern, count, cur)
	if err != nil {
		return Page{}, err
	}
	p := Page{Items: []KeyInfo{}}
	if next != 0 {
		p.Next = strconv.FormatUint(next, 10)
	}
	items, late, err := itemsOf(ctx, c, names, details)
	if err != nil {
		return Page{}, err
	}
	p.Items = items
	if late {
		p.Warning = detailsLate
	}
	return p, nil
}

// scanBatches scans whole SCAN batches from cur until it has count names,
// the scan ends (next 0) or ctx runs out (next is where to go on).
func scanBatches(ctx context.Context, c redis.Cmdable, pattern string, count int, cur uint64) (names []string, next uint64, err error) {
	names = []string{}
	for {
		if ctx.Err() != nil {
			return names, cur, nil
		}
		hint := int64(min(scanHint, max(count-len(names), 1))) // a whole batch, never much past --count
		batch, nx, err := c.Scan(ctx, cur, pattern, hint).Result()
		if err != nil {
			if ctx.Err() != nil {
				return names, cur, nil // the time box: the cursor before this batch
			}
			return nil, 0, cmdErr(err)
		}
		names = append(names, batch...)
		cur = nx
		if nx == 0 || len(names) >= count {
			return names, nx, nil
		}
	}
}

// detailsLate is the warning of a page whose time box ran out before its
// details could be read.
const detailsLate = "the time box ran out before the details were read: the page lists the keys it found without them; ask again with a longer --timeout or a smaller --count"

// itemsOf is the page's keys, with their details when asked and there is
// still time for them (late says when there was not).
func itemsOf(ctx context.Context, c redis.Cmdable, names []string, details bool) (items []KeyInfo, late bool, err error) {
	if details && ctx.Err() != nil {
		details, late = false, true
	}
	if !details {
		items := make([]KeyInfo, len(names))
		for i, n := range names {
			items[i].Key = n
		}
		return items, late, nil
	}
	err = noTouch(ctx, c, func(c redis.Cmdable) error {
		items, err = describePage(ctx, c, names)
		return err
	})
	return items, false, err
}

// noTouch runs fn on one connection of c that leaves the keys' LRU and LFU
// data as they were (CLIENT NO-TOUCH ON, Redis 7.2), so a scan with details
// does not change what the server evicts first; it says OFF again before
// the connection goes back to the pool. A server without NO-TOUCH answers
// with an error and is used as it is: there the details count as accesses.
func noTouch(ctx context.Context, c redis.Cmdable, fn func(redis.Cmdable) error) error {
	cl, ok := c.(*redis.Client)
	if !ok {
		return fn(c)
	}
	conn := cl.Conn()
	defer conn.Close()
	if conn.Do(ctx, "CLIENT", "NO-TOUCH", "ON").Err() == nil {
		defer conn.Do(context.WithoutCancel(ctx), "CLIENT", "NO-TOUCH", "OFF")
	}
	return fn(conn)
}

// describePage reads TYPE, PTTL and MEMORY USAGE of every key in one
// pipeline, then each key's length by its type in a second. A command the
// server refuses leaves that field out.
func describePage(ctx context.Context, c redis.Cmdable, names []string) ([]KeyInfo, error) {
	keys := make([]KeyInfo, len(names))
	if len(names) == 0 {
		return keys, nil
	}
	types := make([]*redis.StatusCmd, len(names))
	ttls := make([]*redis.DurationCmd, len(names))
	mems := make([]*redis.IntCmd, len(names))
	_, err := c.Pipelined(ctx, func(p redis.Pipeliner) error {
		for i, k := range names {
			types[i] = p.Type(ctx, k)
			ttls[i] = p.PTTL(ctx, k)
			mems[i] = p.MemoryUsage(ctx, k) // the server's default sampling: SAMPLES 0 walks every element
		}
		return nil
	})
	var re redis.Error
	if err != nil && !errors.As(err, &re) && !errors.Is(err, redis.Nil) {
		return nil, cmdErr(err)
	}
	lens := make([]*redis.IntCmd, len(names))
	_, err = c.Pipelined(ctx, func(p redis.Pipeliner) error {
		for i, k := range names {
			keys[i].Key = k
			if t, err := types[i].Result(); err == nil {
				keys[i].Type = &t
				lens[i] = lengthOf(ctx, p, t, k)
			}
			if d, err := ttls[i].Result(); err == nil {
				setTTL(&keys[i], d)
			}
			if m, err := mems[i].Result(); err == nil {
				keys[i].MemoryBytes = &m
			}
		}
		return nil
	})
	if err != nil && !errors.As(err, &re) && !errors.Is(err, redis.Nil) {
		return nil, cmdErr(err)
	}
	for i := range keys {
		if lens[i] != nil {
			if n, err := lens[i].Result(); err == nil {
				keys[i].Length = &n
			}
		}
	}
	return keys, nil
}

// lengthOf queues the length command of a key of type t, or nil for a
// type without one.
func lengthOf(ctx context.Context, p redis.Pipeliner, t, k string) *redis.IntCmd {
	switch t {
	case "string":
		return p.StrLen(ctx, k)
	case "hash":
		return p.HLen(ctx, k)
	case "list":
		return p.LLen(ctx, k)
	case "set":
		return p.SCard(ctx, k)
	case "zset":
		return p.ZCard(ctx, k)
	case "stream":
		return p.XLen(ctx, k)
	}
	return nil
}

// clusterPage scans the masters of a Cluster one after another, in the
// order of their addresses. Its cursor is "N.TAG:CURSOR": the master's
// place, a short tag of its address (a master that changed since the page
// before starts its scan again, with a warning) and SCAN's cursor there.
func clusterPage(ctx context.Context, cc *redis.ClusterClient, pattern string, count int, cursor string, details bool) (Page, error) {
	ms, err := masters(ctx, cc)
	if err != nil {
		return Page{}, err
	}
	node, cur, warn, err := clusterCursor(cursor, ms)
	if err != nil {
		return Page{}, err
	}
	p := Page{Items: []KeyInfo{}, Warning: warn}
	for node < len(ms) && len(p.Items) < count {
		names, next, err := scanBatches(ctx, ms[node], pattern, count-len(p.Items), cur)
		if err != nil {
			return Page{}, err
		}
		items, late, err := itemsOf(ctx, ms[node], names, details)
		if err != nil {
			return Page{}, err
		}
		if late {
			p.Warning = detailsLate
		}
		p.Items = append(p.Items, items...)
		if next != 0 {
			p.Next = clusterToken(node, ms[node], next)
			return p, nil
		}
		node, cur = node+1, 0
		if ctx.Err() != nil {
			break
		}
	}
	if node < len(ms) {
		p.Next = clusterToken(node, ms[node], 0)
	}
	return p, nil
}

// masters are the Cluster's masters, in the order of their addresses.
func masters(ctx context.Context, cc *redis.ClusterClient) ([]*redis.Client, error) {
	var mu sync.Mutex
	var ms []*redis.Client
	err := cc.ForEachMaster(ctx, func(_ context.Context, m *redis.Client) error {
		mu.Lock()
		ms = append(ms, m)
		mu.Unlock()
		return nil
	})
	if err != nil {
		return nil, cmdErr(err)
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].Options().Addr < ms[j].Options().Addr })
	return ms, nil
}

func addrTag(m *redis.Client) string {
	return fmt.Sprintf("%04x", crc32.ChecksumIEEE([]byte(m.Options().Addr))&0xffff)
}

func clusterToken(node int, m *redis.Client, cur uint64) string {
	return strconv.Itoa(node) + "." + addrTag(m) + ":" + strconv.FormatUint(cur, 10)
}

// clusterCursor reads a Cluster cursor against the masters now: a master
// whose address changed starts again at 0, with a warning.
func clusterCursor(cursor string, ms []*redis.Client) (node int, cur uint64, warn string, err error) {
	if cursor == "" {
		return 0, 0, "", nil
	}
	head, c, ok := strings.Cut(cursor, ":")
	n, tag, ok2 := strings.Cut(head, ".")
	if !ok || !ok2 {
		return 0, 0, "", ErrCursor
	}
	node, err1 := strconv.Atoi(n)
	cur, err2 := strconv.ParseUint(c, 10, 64)
	if err1 != nil || err2 != nil || node < 0 || node >= len(ms) {
		return 0, 0, "", ErrCursor
	}
	if addrTag(ms[node]) != tag {
		return node, 0, "the Cluster's masters changed since the page before: this master is scanned again from its start, so a key may show twice", nil
	}
	return node, cur, "", nil
}
