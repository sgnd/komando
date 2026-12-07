package cachex

import (
	"context"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"

	"github.com/sgnd/komando/internal/out"
)

// Value is a key with its type, time to live and (part of) its content.
type Value struct {
	Key       string `json:"key"`
	Type      string `json:"type"`
	TTL       *int64 `json:"ttl_seconds,omitempty"` // seconds left; absent when it never expires
	Expires   string `json:"expires,omitempty"`     // "never" when the key has no expiry: never -1
	Size      int64  `json:"length"`                // bytes for strings, items for collections
	Value     any    `json:"value"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReadBytesDefault is the byte budget of one read when none is given.
const ReadBytesDefault = 64 << 10

// Get reads one key of any type within one byte budget, maxBytes: a
// string's bytes, and for a collection its field names, values, members and
// entries together. A collection gives at most limit items. Before a fetch
// the size is checked where the server can tell it: STRLEN for a string,
// HSTRLEN for each field of a hash (with HSCAN NOVALUES, Redis 7.4), and
// the key's MEMORY USAGE (the server's default sampling) for the rest,
// which sets how many items one ranged read asks for. So a value bigger
// than the budget is never pulled whole: when the server cannot tell an
// item's size first, at most one item more than the budget is read. A cut
// value says truncated.
func Get(ctx context.Context, c redis.UniversalClient, key string, limit int64, maxBytes int) (*Value, error) {
	typ, err := c.Type(ctx, key).Result()
	if err != nil {
		return nil, cmdErr(err)
	}
	if typ == "none" {
		return nil, out.Errf(out.ExitNotFound, "CACHE_KEY_NOT_FOUND", "list keys with `komando cache redis key list NAME --pattern 'pattern*'`", "no cache key named %q", key)
	}
	v := &Value{Key: key, Type: typ}
	if d, err := c.PTTL(ctx, key).Result(); err == nil {
		var k KeyInfo
		setTTL(&k, d)
		v.TTL, v.Expires = k.TTL, k.Expires
	}
	if limit <= 0 {
		limit = 100
	}
	if maxBytes <= 0 {
		maxBytes = ReadBytesDefault
	}
	r := &valueReader{ctx: ctx, c: c, key: key, limit: limit, left: int64(maxBytes)}
	switch typ {
	case "string":
		err = r.str(v)
	case "hash":
		err = r.hash(v)
	case "list", "zset":
		err = r.ranged(v, typ)
	case "set":
		err = r.set(v)
	case "stream":
		err = r.stream(v)
	default:
		v.Value = nil // module types (JSON, time series...): read them with `cache redis raw`
	}
	if err != nil {
		return nil, cmdErr(err)
	}
	return v, nil
}

// valueReader reads one value within its byte budget (left).
type valueReader struct {
	ctx   context.Context
	c     redis.UniversalClient
	key   string
	limit int64
	left  int64
	cut   bool // an item did not fit the budget
	avg   int64
	whole bool
}

// take counts n bytes against the budget; false (and cut) when they do
// not fit, so the item is left out.
func (r *valueReader) take(n int) bool {
	if int64(n) > r.left {
		r.cut = true
		return false
	}
	r.left -= int64(n)
	return true
}

// estimate reads the key's size: whole when all of it fits what is left
// of the budget (one read is enough), else the average item, 0 when the
// server does not say (MEMORY refused).
func (r *valueReader) estimate(items int64) {
	est, err := r.c.MemoryUsage(r.ctx, r.key).Result()
	if err != nil || items <= 0 {
		return
	}
	r.whole = est <= r.left
	r.avg = est / items
}

// step is how many items the next read asks for, at most want and
// maxStepItems: all of them when the whole value fits, about what the
// budget left holds by the average item, one at a time without an average,
// and 0 when one average item is already more than is left (the read
// stops, cut).
func (r *valueReader) step(want int64) int64 {
	switch {
	case want <= 0:
		return 0
	case r.whole:
		return min(want, maxStepItems)
	case r.avg <= 0:
		return 1
	case r.avg > r.left:
		r.cut = true
		return 0
	}
	return min(max(r.left/r.avg, 1), want, maxStepItems)
}

// maxStepItems bounds the items of one read. MEMORY USAGE samples a few
// items of a collection, so its estimate can miss big ones; a read of at
// most this many items, stopped at the first that does not fit the
// budget, pulls a few big items at most, never all of them.
const maxStepItems = 16

func (r *valueReader) str(v *Value) error {
	// only the bytes shown are read: a big value stays on the server
	n, err := r.c.StrLen(r.ctx, r.key).Result()
	if err != nil {
		return err
	}
	v.Size = n
	var s string
	if n > r.left {
		s, err = r.c.GetRange(r.ctx, r.key, 0, r.left-1).Result()
		v.Truncated = true
	} else {
		s, err = r.c.Get(r.ctx, r.key).Result()
	}
	if err != nil {
		return err
	}
	v.Value = text(s)
	return nil
}

// ranged reads a list or a sorted set by index ranges.
func (r *valueReader) ranged(v *Value, typ string) error {
	var err error
	if typ == "list" {
		v.Size, err = r.c.LLen(r.ctx, r.key).Result()
	} else {
		v.Size, err = r.c.ZCard(r.ctx, r.key).Result()
	}
	if err != nil {
		return err
	}
	r.estimate(v.Size)
	items := []any{}
	for start := int64(0); start < v.Size && int64(len(items)) < r.limit && !r.cut; {
		n := r.step(min(r.limit-int64(len(items)), v.Size-start))
		if n == 0 {
			break
		}
		got := 0
		if typ == "list" {
			page, err := r.c.LRange(r.ctx, r.key, start, start+n-1).Result()
			if err != nil {
				return err
			}
			for _, s := range page {
				if !r.take(len(s)) {
					break
				}
				items, got = append(items, text(s)), got+1
			}
			if len(page) == 0 {
				break
			}
		} else {
			page, err := r.c.ZRangeWithScores(r.ctx, r.key, start, start+n-1).Result()
			if err != nil {
				return err
			}
			for _, z := range page {
				m := fmt.Sprint(z.Member)
				if !r.take(len(m) + 8) {
					break
				}
				items, got = append(items, map[string]any{"member": text(m), "score": z.Score}), got+1
			}
			if len(page) == 0 {
				break
			}
		}
		start += int64(got)
	}
	v.Value, v.Truncated = items, r.cut || int64(len(items)) < v.Size
	return nil
}

// set reads a set with SSCAN, about as many members a step as the budget
// holds.
func (r *valueReader) set(v *Value) error {
	var err error
	if v.Size, err = r.c.SCard(r.ctx, r.key).Result(); err != nil {
		return err
	}
	r.estimate(v.Size)
	items := []any{}
	for cur := uint64(0); int64(len(items)) < r.limit && !r.cut; {
		n := r.step(r.limit - int64(len(items)))
		if n == 0 {
			break
		}
		page, next, err := r.c.SScan(r.ctx, r.key, cur, "*", n).Result()
		if err != nil {
			return err
		}
		for _, s := range page {
			if int64(len(items)) >= r.limit || !r.take(len(s)) {
				break
			}
			items = append(items, text(s))
		}
		if next == 0 {
			break
		}
		cur = next
	}
	v.Value, v.Truncated = items, r.cut || int64(len(items)) < v.Size
	return nil
}

// stream reads a stream's entries in ID order, COUNT a step.
func (r *valueReader) stream(v *Value) error {
	var err error
	if v.Size, err = r.c.XLen(r.ctx, r.key).Result(); err != nil {
		return err
	}
	r.estimate(v.Size)
	items := []any{}
	from := "-"
	for int64(len(items)) < r.limit && !r.cut {
		n := r.step(r.limit - int64(len(items)))
		if n == 0 {
			break
		}
		msgs, err := r.c.XRangeN(r.ctx, r.key, from, "+", n).Result()
		if err != nil {
			return err
		}
		for _, m := range msgs {
			size := len(m.ID)
			for f, val := range m.Values {
				size += len(f) + len(fmt.Sprint(val))
			}
			if !r.take(size) {
				break
			}
			items = append(items, map[string]any{"id": m.ID, "fields": m.Values})
			from = "(" + m.ID
		}
		if len(msgs) == 0 {
			break
		}
	}
	v.Value, v.Truncated = items, r.cut || int64(len(items)) < v.Size
	return nil
}

// hash reads a hash. Where the server lists the fields without their values
// (HSCAN NOVALUES, Redis 7.4), each value's size (HSTRLEN) is checked before
// it is read; else HSCAN reads about as many fields a step as the budget
// holds.
func (r *valueReader) hash(v *Value) error {
	var err error
	if v.Size, err = r.c.HLen(r.ctx, r.key).Result(); err != nil {
		return err
	}
	r.estimate(v.Size)
	m := map[string]any{}
	if !r.whole {
		done, err := r.hashByField(m)
		if err != nil {
			return err
		}
		if done {
			v.Value, v.Truncated = m, r.cut || int64(len(m)) < v.Size
			return nil
		}
	}
	for cur := uint64(0); int64(len(m)) < r.limit && !r.cut; {
		n := r.step(r.limit - int64(len(m)))
		if n == 0 {
			break
		}
		page, next, err := r.c.HScan(r.ctx, r.key, cur, "*", n).Result()
		if err != nil {
			return err
		}
		for i := 0; i+1 < len(page) && int64(len(m)) < r.limit; i += 2 {
			if !r.take(len(page[i]) + len(page[i+1])) {
				break
			}
			m[page[i]] = text(page[i+1])
		}
		if next == 0 {
			break
		}
		cur = next
	}
	v.Value, v.Truncated = m, r.cut || int64(len(m)) < v.Size
	return nil
}

// hashByField reads a hash field by field, the size of each value checked
// (HSTRLEN) before it is read. false when the server cannot list the fields
// alone (before Redis 7.4): nothing was read then.
func (r *valueReader) hashByField(m map[string]any) (bool, error) {
	for cur := uint64(0); int64(len(m)) < r.limit; {
		fields, next, err := r.c.HScanNoValues(r.ctx, r.key, cur, "*", min(r.limit-int64(len(m)), 100)).Result()
		var re redis.Error
		if err != nil && cur == 0 && len(m) == 0 && errors.As(err, &re) {
			return false, nil // no NOVALUES: read with HSCAN instead
		}
		if err != nil {
			return true, err
		}
		for _, f := range fields {
			if int64(len(m)) >= r.limit {
				break
			}
			n, err := r.c.HStrLen(r.ctx, r.key, f).Result()
			if err != nil {
				return true, err
			}
			if int64(len(f))+n > r.left {
				r.cut = true
				return true, nil
			}
			val, err := r.c.HGet(r.ctx, r.key, f).Result()
			if errors.Is(err, redis.Nil) {
				continue // deleted since the scan
			}
			if err != nil {
				return true, err
			}
			r.take(len(f) + len(val))
			m[f] = text(val)
		}
		if next == 0 {
			break
		}
		cur = next
	}
	return true, nil
}
