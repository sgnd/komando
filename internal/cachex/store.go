package cachex

import (
	"context"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/sgnd/komando/internal/driver"
)

// Store is what the cache commands need from a cache server: Redis (and
// Valkey) or memcached.
type Store interface {
	Get(ctx context.Context, key string, limit int64, maxBytes int) (*Value, error)
	Keys(ctx context.Context, pattern string, limit int) ([]KeyInfo, bool, error)
	KeyPage(ctx context.Context, pattern string, count int, cursor string, details bool) (Page, error)
	Info(ctx context.Context, section string) (map[string]map[string]string, error)
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Exists(ctx context.Context, key string) (bool, error)
	Del(ctx context.Context, keys ...string) (int64, error)
	Run(ctx context.Context, args []string) (any, error)
	Close() error
}

// OpenStore connects to a cache conn of either kind.
func OpenStore(ctx context.Context, t driver.Target, password string, dial DialFunc, timeout time.Duration) (Store, error) {
	if t.Kind.Name == "memcached" {
		return openMemcache(ctx, t, password, dial, timeout)
	}
	c, err := Open(ctx, t, password, dial, timeout)
	if err != nil {
		return nil, err
	}
	return redisStore{c}, nil
}

// ClassifyFor rates a raw command for the conn's kind.
func ClassifyFor(kind string, args []string) driver.Verdict {
	if kind == "memcached" {
		return ClassifyMemcache(args)
	}
	return Classify(args)
}

// SummarizeFor is Summarize for the kind.
func SummarizeFor(kind string, info map[string]map[string]string) Summary {
	if kind == "memcached" {
		return memcacheSummary(info)
	}
	return Summarize(info)
}

type redisStore struct{ c redis.UniversalClient }

func (r redisStore) Get(ctx context.Context, key string, limit int64, maxBytes int) (*Value, error) {
	return Get(ctx, r.c, key, limit, maxBytes)
}
func (r redisStore) Keys(ctx context.Context, pattern string, limit int) ([]KeyInfo, bool, error) {
	return Keys(ctx, r.c, pattern, limit)
}
func (r redisStore) KeyPage(ctx context.Context, pattern string, count int, cursor string, details bool) (Page, error) {
	return KeyPage(ctx, r.c, pattern, count, cursor, details)
}
func (r redisStore) Info(ctx context.Context, section string) (map[string]map[string]string, error) {
	return Info(ctx, r.c, section)
}
func (r redisStore) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return cmdErr0(r.c.Set(ctx, key, value, ttl).Err())
}
func (r redisStore) Exists(ctx context.Context, key string) (bool, error) {
	n, err := r.c.Exists(ctx, key).Result()
	return n > 0, cmdErr0(err)
}
func (r redisStore) Del(ctx context.Context, keys ...string) (int64, error) {
	if _, ok := r.c.(*redis.ClusterClient); ok {
		// a Cluster refuses one DEL over keys in different slots (CROSSSLOT)
		var n int64
		for _, k := range keys {
			d, err := r.c.Del(ctx, k).Result()
			if err != nil {
				return n, cmdErr(err)
			}
			n += d
		}
		return n, nil
	}
	n, err := r.c.Del(ctx, keys...).Result()
	return n, cmdErr0(err)
}
func (r redisStore) Run(ctx context.Context, args []string) (any, error) { return Run(ctx, r.c, args) }
func (r redisStore) Close() error                                        { return r.c.Close() }

func cmdErr0(err error) error {
	if err == nil {
		return nil
	}
	return cmdErr(err)
}

// metadataReads are the Redis reads that return sizes and state, never a
// key's name or value or another client's data. A read that answers 0 for a
// missing field or member (HSTRLEN) is not one: it confirms a guess.
var metadataReads = set(`PING ECHO INFO DBSIZE TIME LASTSAVE ROLE COMMAND TYPE TTL PTTL EXPIRETIME
PEXPIRETIME EXISTS STRLEN LLEN HLEN SCARD ZCARD XLEN`)

var metadataSub = map[string]map[string]bool{
	"MEMORY":  set("USAGE STATS DOCTOR MALLOC-STATS HELP"),
	"OBJECT":  set("ENCODING FREQ IDLETIME REFCOUNT HELP"),
	"LATENCY": set("LATEST HISTORY DOCTOR GRAPH HISTOGRAM HELP"),
	"CLUSTER": set("INFO SLOTS SHARDS MYID MYSHARDID KEYSLOT COUNTKEYSINSLOT HELP"),
}

// noDataWrites are the Redis writes whose reply is OK, a length or an ID,
// or the count of keys they touched, never stored data: SET only without
// GET or a condition on the stored value (RepliesWithData). A write whose
// count says whether a guessed member, field, value or ID was there (SADD,
// SREM, SMOVE, LREM, HSET, HSETNX, HDEL, ZADD, ZREM, the ZREMRANGE family,
// XDEL, XACK, PFADD), or how many clients listen on a guessed channel
// (PUBLISH, SPUBLISH, which PUBSUB NUMSUB asks for), is not on the list:
// such a reply confirms a guess, so it asks like a read.
// The count of a key command (DEL, EXPIRE, TOUCH, SETNX and the like) says
// only whether a key exists, which EXISTS says for free.
var noDataWrites = set(`SET SETEX PSETEX SETNX MSET MSETNX SETRANGE APPEND DEL UNLINK EXPIRE PEXPIRE
EXPIREAT PEXPIREAT PERSIST TOUCH RENAME RENAMENX COPY LPUSH RPUSH LPUSHX RPUSHX LSET LTRIM HMSET
XADD XTRIM FLUSHALL FLUSHDB`)

// memcacheNoData are the memcached commands whose reply holds no stored
// data: the stores and deletes answer STORED, DELETED, TOUCHED and the like.
var memcacheNoData = set(`version mn set add replace append prepend cas delete touch md`)

// memcacheCounters are the `stats` groups that hold counters and settings
// only, never a key or a client's address. The docs and the changelog name
// the same seven.
var memcacheCounters = set(`slabs items sizes settings extstore proxy reset`)

// RepliesWithData says the reply to args, sent to a cache of kind, can hold
// stored data: key names, values or other clients' data. For an AI agent
// such a raw command asks a person, as key read does. It is true unless
// args is a named read of sizes and state or a named write that answers
// only OK, a count or an ID, so a command added later, and a write that
// also returns the value (GETEX, SET ... GET, a pop), ask by default.
func RepliesWithData(kind string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	if kind == "memcached" {
		cmd := strings.ToLower(args[0])
		if cmd == "stats" {
			// plain stats and its counters stay free; cachedump and detail
			// dump name keys, conns names the clients' addresses, and a
			// stats group added later asks by default
			return len(args) > 1 && !memcacheCounters[strings.ToLower(args[1])]
		}
		return !memcacheNoData[cmd]
	}
	cmd, sub := strings.ToUpper(args[0]), ""
	if len(args) > 1 {
		sub = strings.ToUpper(args[1])
	}
	if metadataReads[cmd] || metadataSub[cmd][sub] {
		return false
	}
	if !noDataWrites[cmd] {
		return true
	}
	if cmd == "SET" {
		for _, a := range args[1:] {
			// GET returns the old value; IFEQ, IFNE, IFDEQ and IFDNE answer
			// whether a guessed value is the stored one
			switch strings.ToUpper(a) {
			case "GET", "IFEQ", "IFNE", "IFDEQ", "IFDNE":
				return true
			}
		}
	}
	return false
}
