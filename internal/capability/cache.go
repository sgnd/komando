package capability

// cache: Redis-compatible caches and memcached. raw (today's cache run)
// does everything the removed get, keys, set, rm and info did.

var cacheProviders = []provider{
	{name: "redis", connect: []Option{credentialOpt}, url: "redis://default@10.0.0.7:6379/0", entry: "prod-redis", rawExample: "HGETALL user:42", writeExample: "EXPIRE session:42 3600"},
	{name: "valkey", state: New, connect: []Option{credentialOpt}, url: "redis://default@10.0.0.7:6379/0", entry: "prod-redis", rawExample: "HGETALL user:42", writeExample: "EXPIRE session:42 3600"},
	{name: "memcached", connect: []Option{credentialOpt}, url: "memcached://cache.internal:11211", entry: "app", rawExample: "stats", writeExample: "flush_all"},
}

// The options of the key reads: key list pages through
// keys with SCAN; key read prints one value by its type.
var (
	keyPattern = Option{Name: "pattern", Kind: String, Default: "*", Help: "only keys that match this pattern (SCAN's MATCH: * ? [abc])"}
	keyLimit   = Option{Name: "limit", Short: "n", Kind: Int, Default: "100", Help: "about this many keys in the page, 1 to 1000, at most 100 with --details (whole SCAN batches, so no key is lost between pages)"}
	keyCursor  = Option{Name: "cursor", Kind: String, Help: "go on from this cursor: next_cursor of the page before"}
	keyDetails = Option{Name: "details", Kind: Bool, Help: "also each key's type, time to live, memory and length (two round trips per page, at most 100 keys)"}
	readCount  = Option{Name: "count", Kind: Int, Default: "100", Help: "the most items of a hash, list, set, sorted set or stream"}
	readBytes  = Option{Name: "max-bytes", Kind: Bytes, Default: "65536", Help: "the most bytes read for the value: a string's bytes, or all of a collection's items together (at most 16 MiB)"}
)

// keyLeaves are the key reads of a Redis-like provider: memcached has no
// cursor to page with, so it has none.
func keyLeaves(p provider) []Leaf {
	if p.name == "memcached" {
		return nil
	}
	return []Leaf{{
		Key: Key{Type: "cache", Provider: p.name, Area: "key", Verb: "list"}, Args: []Arg{{Name: "NAME"}},
		Options: []Option{keyPattern, keyLimit, keyCursor, keyDetails}, Output: TargetData, State: p.state, Synonyms: []string{"ls"},
		Short:   "List keys a page at a time, with type, time to live and size",
		Example: "  komando cache " + p.name + " key list " + p.entry + " --pattern 'session:*' --details\n  komando cache " + p.name + " key list " + p.entry + " --pattern 'session:*' --details --cursor CURSOR",
	}, {
		Key: Key{Type: "cache", Provider: p.name, Area: "key", Verb: "read"}, Args: []Arg{{Name: "NAME"}, {Name: "KEY"}},
		Options: []Option{readCount, readBytes}, Output: TargetData, State: p.state,
		Short:   "Print one key's value by its type",
		Example: "  komando cache " + p.name + " key read " + p.entry + " user:42\n  komando cache " + p.name + " key read " + p.entry + " leaderboard --count 10",
	}}
}

var cacheLeaves = each(cacheProviders, func(p provider) []Leaf {
	return append(append(conns("cache", "cache.add").leaves(p), keyLeaves(p)...), Leaf{
		Key:  Key{Type: "cache", Provider: p.name, Verb: "raw"},
		Args: []Arg{{Name: "NAME"}, {Name: "COMMAND", Many: true, Dash: true}}, Options: []Option{writeOpt},
		Output: TargetData, State: p.state,
		Short:   "Send one " + p.name + " command and show the reply",
		Example: "  komando cache " + p.name + " raw " + p.entry + " -- " + p.rawExample + "\n  komando cache " + p.name + " raw " + p.entry + " --write -- " + p.writeExample + " --dry-run",
		Today:   []string{"cache.run"}, Carries: idsOf("cache", "get", "info", "keys", "rm", "set"),
	})
})
