# Caches

Read and change keys in Redis-compatible caches (Redis, Valkey, KeyDB,
Dragonfly) and memcached safely. [All docs](README.md)

## Add a cache

```bash
komando cache redis add prod-redis redis://default@10.0.0.7:6379/0 --via web1 --ask-password
komando test prod-redis                       # can komando reach it and log in?
```

Typed alone, `komando cache redis add` asks for each part step by step.

The URL is `redis://USER@HOST:PORT/DB`; use `rediss://` for TLS. The
password goes in the vault, never in the URL: `--ask-password` asks for it
(hidden), or store it first and point at it:

```bash
komando credential password add prod-redis-pass            # each password once, typed hidden
komando cache redis add prod-redis redis://default@10.0.0.7:6379/0 --via web1 --credential prod-redis-pass
```

`--via` reaches a cache through a bastion or a VPN, like any other conn (see
[Tunnels](tunnels.md) and [VPNs](vpn.md)).

At a terminal, a command with the cache left out asks for just that, with a
list of your caches to pick from, then shows the full command. An AI agent,
a script or a pipe never gets a question: the same command stops with
`USAGE` (exit 2) and a hint with an example
(`komando cache redis raw prod-redis -- GET session:42`).

### Encryption (TLS)

`redis://` straight over the network (no `--via`, not to this computer)
sends the password and the data unencrypted, so `cache redis add` (and
`cache redis edit --url`) refuses it with `INSECURE_PROTOCOL`: use `rediss://` or
`--via`, or add `?insecure=1` to accept that the traffic is readable on the
way (for an AI agent that needs a person's yes). The same goes for
`memcached://`. A conn like that that is already in your list keeps
working; `komando doctor` warns about it and prints the line that changes
it.

`rediss://` and `memcacheds://` check the server's certificate against your
computer's trusted CAs, or against your own with `?ca=credential:NAME` (a
private CA, or a cloud's own):

```bash
komando credential token add prod-redis-ca < ca.pem
komando cache redis add prod-redis 'rediss://default@cache.internal:6380/1?ca=credential:prod-redis-ca' --credential prod-redis-pass
```

### Redis Cluster and Sentinel

Add a Redis Cluster (or a Valkey cluster, or ElastiCache and MemoryDB in
cluster mode) by one node's address with `?cluster=1`: komando finds the
other nodes from it. Behind Sentinels, add a Sentinel's address with
`?sentinel=` and the master's name: komando asks the Sentinels where the
master is now, so a failover needs no change.

```bash
komando cache redis add sessions 'rediss://default@clustercfg.sessions.abc123.cache.amazonaws.com:6379?cluster=1' --credential sessions-pass
komando cache redis add jobs-redis 'redis://default@sentinel1:26379/0?sentinel=mymaster&sentinels=sentinel2,sentinel3' --via web1 --credential jobs-redis-pass
```

- In a Cluster, a command for one key goes to the node that holds it, and
  `DEL` of keys in different slots goes one by one. `cache redis raw -- DBSIZE`
  adds up every master.
- Sentinels listen on 26379 when the URL names no port. More Sentinels go
  in `sentinels=HOST[:PORT],...`. The password is for Redis; when the
  Sentinels want it too, add `&sentinel_auth=same`.
- Through `--via`, every node and Sentinel is reached through the same
  bastion or VPN, with TLS for `rediss://`.

What a Cluster cannot do is under [Limits](#limits).

## List keys and read a value (Redis)

`cache redis key list` lists keys a page at a time, and `key read` prints
one key's value. Both only read. For an AI agent they are as strict as a
destructive query (below):

```bash
komando cache redis key list prod-redis --pattern 'session:*' --details
komando cache redis key list prod-redis --pattern 'session:*' --details --cursor 48213
komando cache redis key read prod-redis user:42
komando cache redis key read prod-redis leaderboard --count 10
```

```text
session:041  string  expires in 3600s  length 64  112 bytes
session:042  hash  expires never  length 3  160 bytes
more: komando cache redis key list prod-redis --cursor 48213
```

- `key list` uses SCAN, never KEYS, so a big cache is not blocked. A page
  holds about `--limit` keys (100 by default, at most 1000), in whole SCAN
  batches, so on one server no key is lost between pages. `next_cursor`
  (`--cursor`) goes on where the page stopped; the last page has none.
- `--details` adds each key's type, time to live, memory (`MEMORY
  USAGE`, with the server's default sampling) and length, in two round
  trips for the whole page, and holds at most 100 keys a page. On Redis
  7.2 and later the details leave the keys' LRU and LFU data as they were
  (`CLIENT NO-TOUCH`); an older server counts them as accesses, so a scan
  with details can change which keys it evicts first. A key that
  never expires says `expires: never`, never -1. A field the server
  refuses (an ACL without `MEMORY`, a Redis before 4.0) is left out; a key
  deleted since the scan has the type `none`.
- A page is time-boxed: `--timeout`, else 10 seconds. A page that runs
  out returns the keys it has, with the cursor to go on from; when the
  time ran out before the details, it lists the keys without them and says
  so in a warning.
- `key list` never reads a value. `key read` reads one, by its type, at
  most `--count` items (100, at most 10000) of a hash, list, set, sorted
  set (with scores) or stream, within one byte budget, `--max-bytes`
  (64 KiB, at most 16 MiB): a string's bytes, or a collection's fields,
  values, members and entries together. The size is checked before each
  read where the server can tell it: `STRLEN` for a string, `HSTRLEN` for
  each field of a hash (Redis 7.4 and later, with `HSCAN ... NOVALUES`),
  and the key's `MEMORY USAGE` for the rest, which sets how many items one
  ranged read asks for. For lists, sets, sorted sets, streams and hashes
  before Redis 7.4 the budget is best effort: Redis cannot tell one item's
  size before it sends it, and `MEMORY USAGE` samples a few items, so it
  can miss a big one. A read asks for at most 16 items and stops at the
  first that does not fit; where the server cannot tell any size (no
  `MEMORY` in the ACL), it reads one item at a time. A cut value says
  `truncated`; read a bigger one in parts with `raw` (`GETRANGE`, `LRANGE`,
  `HSCAN`), which asks the same of an AI agent.
- In a Cluster, `key list` scans one master after another; the cursor
  names the master. If the masters changed between pages, that master is
  scanned again from its start, with a warning. A key whose slot moves
  to a master already scanned while you page (a resharding) is not
  listed, and nothing says so: list again from the start after one.
  Sentinel reads the current master. Valkey answers the same way.
- JSON holds text only: in `-o json` a byte of a key name or a value that
  is not UTF-8 shows as U+FFFD, so such a name may not be the key's exact
  name.
- For an AI agent both commands are as strict as a destructive query: key
  names and values can hold live session tokens and personal data that no
  name or shape tells apart, so the agent adds `--allow-dangerous` and you
  say yes in the approval window; on a protected conn it also adds
  `--yes`, asked in the same window. An agent's `--dry-run` sends nothing
  to the cache and opens no window, whatever flags it adds: it shows what
  the real run would ask. For you, and for the Mac app acting for you,
  they are reads.
- What the output still hides is what komando can recognize: the values
  of its vault, for everyone; for an AI agent also what has the name or
  the shape of a secret (a hash field named `password` or `token`, a value
  that looks like a key). An opaque session ID has neither, which is why
  an agent asks first.
- memcached has no way to list keys a page at a time: use
  `cache memcached raw NAME -- lru_crawler metadump all` (below).

## Look at data and change it

Every other cache command is `cache redis raw` (or `cache memcached raw`)
with the native command after `--`. It only reads unless you add `--write`:

```bash
komando cache redis raw prod-redis -- GET session:42
komando cache redis raw prod-redis -- HGETALL user:42
komando cache redis raw prod-redis -- INFO memory
komando cache redis raw prod-redis -- SCAN 0 MATCH 'session:*' COUNT 100
komando cache redis raw prod-redis --write -- SET maintenance on EX 1800
```

- A protected conn asks a person at a terminal before every change; an AI
  agent or a script adds `--yes` after a person agrees
  (`PROTECTED_TARGET`, exit 6, without it).
- Redis cannot undo, so `--dry-run` sends no change at all: it shows what
  would be sent.
- Never use `KEYS`: it blocks the server on a big cache. Use `SCAN`.
- A command that deletes keys (`DEL`, `UNLINK`, `FLUSHALL`, ...) needs
  `--allow-dangerous` as well, and a deleted key cannot come back. At your
  terminal komando does not ask you to type the key's name any more: the
  `--allow-dangerous` flag is the person's extra yes. See
  [Safety](safety.md#what-needs-a-yes).

## Any other Redis command

`cache redis raw` sends any command. It only reads unless you add `--write`:

```bash
komando cache redis raw prod-redis -- HGETALL user:42
komando cache redis raw prod-redis -- ZREVRANGE leaderboard 0 9 WITHSCORES
komando cache redis raw prod-redis --write -- EXPIRE session:42 3600
komando cache redis raw prod-redis -- "GET feature:dark-mode"   # one quoted line, split like redis-cli
```

For an AI agent a command whose reply can hold key names, values or
other clients' data asks the same as `key read`: `--allow-dangerous` and
your yes in the approval window, and `--yes` too on a protected conn. That
is every read of values, and every write that also returns the value
(`GETEX`, `GETSET`, `SET ... GET`, the pops and moves, memcached `gat`).
Free for it are only:

- the reads of sizes and state: `PING`, `ECHO`, `INFO`, `DBSIZE`, `TIME`,
  `LASTSAVE`, `ROLE`, `COMMAND`, `TYPE`, `TTL`, `PTTL`, `EXPIRETIME`,
  `PEXPIRETIME`, `EXISTS`, `STRLEN`, `LLEN`, `HLEN`, `SCARD`,
  `ZCARD`, `XLEN`, `MEMORY USAGE` and `STATS`, `OBJECT ENCODING` and
  `FREQ`, `LATENCY`, and `CLUSTER INFO`, `SLOTS` and `SHARDS`; for
  memcached `version` and `stats` with its counters (`stats slabs`, `items`,
  `sizes`, `settings`, `extstore`, `proxy` and `reset`, which needs `--write`);
  `stats conns` names the clients' addresses, and `stats cachedump` and
  `stats detail dump` name keys, so they ask.
  `EXISTS` and `TYPE` on a key name the agent guesses tell it whether that
  key exists;
- the writes that answer only OK, a length, an ID or the number of keys they
  touched, with `--write`: `SET` (without `GET` or a condition on the stored
  value), `EXPIRE` and the other `EXPIRE` commands, `PERSIST`, the pushes,
  `XADD` and the like; for memcached `set`, `add`, `replace`, `append`, `prepend`, `cas` and `touch`.
  A write whose count says whether a guessed member, field, value or ID was
  there asks like a read: `SADD`, `SREM`, `SMOVE`, `LREM`, `HSET`, `HSETNX`,
  `HDEL`, `ZADD`, `ZREM`, `ZREMRANGEBYSCORE`, `ZREMRANGEBYRANK`,
  `ZREMRANGEBYLEX`, `XDEL`, `XACK` and `PFADD`; so do `PUBLISH` and `SPUBLISH`
  (they answer how many clients listen on a guessed channel), `HSTRLEN` (it
  answers 0 for a field that is not there) and `SET` with `IFEQ`, `IFNE`,
  `IFDEQ` or `IFDNE` (it answers whether a guessed value is the stored one).

`DEL` and `UNLINK`, and memcached `delete`, are not free: they delete a key,
so they ask a person for an AI agent like the other deletes below.

For you, every read is a read.

Commands that delete, wipe, block, run scripts or reconfigure the server
(`DEL`, `FLUSHALL`, `KEYS`, `EVAL`, `CONFIG SET`, `SHUTDOWN`, ...) are
destructive, so they need `--allow-dangerous`. The error tells you the safer
command to use instead (`SCAN` for `KEYS`).

- Read-only scripts (`EVAL_RO`, `EVALSHA_RO`, `FCALL_RO`) count as scripts:
  they cannot write, but one that loops makes Redis answer `BUSY` to every
  client until someone sends `SCRIPT KILL` (`FUNCTION KILL` for `FCALL_RO`).
- Module code counts too: Redis Stack functions (`TFCALL`, `TFCALLASYNC`)
  and RedisGears (`RG.PYEXECUTE`, `RG.TRIGGER`).
- Cluster and Sentinel administration counts too: `CLUSTER MEET`,
  `ADDSLOTS`, `FLUSHSLOTS`, `REPLICATE` (the node drops its own data),
  `SENTINEL SET`, `FAILOVER`, `REMOVE`, `CONFIG SET` and the like.
  `CLUSTER NODES`, `CLUSTER REPLICAS`, `SENTINEL MASTERS`,
  `SENTINEL GET-MASTER-ADDR-BY-NAME` and `SENTINEL CONFIG GET` only read.
- So do commands that delete keys another way: `FT.DROPINDEX ... DD`,
  `FT.DROP` without `KEEPDOCS`, and `SET` or `GETEX` with an `EXAT` or
  `PXAT` time already past.
- `FUNCTION LOAD REPLACE` and `TFUNCTION LOAD REPLACE` count too: they swap
  the code behind functions the application already calls. A plain
  `FUNCTION LOAD` only needs `--write`.
- `CONFIG GET` only reads. For AI agents, the values of password settings
  (`requirepass`, `masterauth`, `tls-key-file-pass`, ...) and the password
  hashes in `ACL LIST` and `ACL GETUSER` show as `[hidden]`, even when a
  password is a word like `yes`. A hash field named like a secret
  (`password`, `token`, ...) is hidden the same over RESP2 and RESP3.

## Check, change, rename or remove a cache

A cache is a conn, and its provider has the same commands for it (`cache redis` here):

```bash
komando test prod-redis                       # can komando reach it and log in?
komando cache redis show prod-redis           # its URL, way in and password reference
komando cache redis edit prod-redis --via web2 # reach it another way
komando cache redis edit prod-redis --protected # every change then needs a person's yes
komando cache redis rename prod-redis sessions-redis
komando cache redis remove prod-redis          # remove it from your list (the cache is untouched)
```

### Back up a cache

komando has no backup command for caches. Redis saves its own snapshot,
which you can then fetch from its server:

```bash
komando cache redis raw prod-redis --write -- BGSAVE
komando copy web1:/var/lib/redis/dump.rdb ./ --sudo
```

## memcached

The same commands work with memcached. The URL is
`memcached://HOST:11211`; use `memcacheds://` for TLS. For a server started
with `memcached -Y`, give a user in the URL and the password as a reference:

```bash
komando cache memcached add prod-memcached memcached://cache.internal:11211 --via web1
komando cache memcached add app-memcached memcached://app@cache.internal:11211 --via web1 --credential app-memcached-pass
komando cache memcached raw prod-memcached -- get session:42
komando cache memcached raw prod-memcached -- lru_crawler metadump all   # the keys, through memcached's LRU crawler
komando cache memcached raw prod-memcached -- stats slabs
```

- `cache redis raw` and `cache memcached raw` each take one cache of their own
  kind: a name, group or label that picks a cache of the other kind stops
  with `WRONG_KIND`, and the hint names the command that fits. So does the
  name of a conn that is no cache (a database, a queue). Servers and
  databases in the same group are skipped.
- `cache memcached raw` sends one command line and only reads unless
  `--write`. `flush_all` and commands that change or stop the server are
  destructive.
- A store command (`set`, `add`, `replace`, `append`, `cas`, ...) needs a data
  block, which raw does not send: komando cannot store a memcached value
  (a known loss: the typed store commands are gone). Redis `SET` works.
- The line is split at spaces the way memcached reads it, and the command
  word is sent in lower case.

## Limits

- `cache redis raw` prints one reply, so commands that never stop sending
  (`MONITOR`, `SUBSCRIBE`, `PSUBSCRIBE`, `XREAD ... BLOCK`) stop with
  `NOT_SUPPORTED`. On memcached, `watch` never returns, so it stops the
  same way.
- Streaming stays out of komando on purpose. An answer is one JSON document
  that ends, and a stream has no end to wait for. It does not go into a
  background session of `host ssh exec` either: every client's commands,
  values included, would then be kept in that session's output. To watch a
  cache, a person opens `komando host ssh shell` on a server that reaches it
  and runs `redis-cli` there. To read a stream without waiting, leave `BLOCK`
  out of `XREAD`.
- On memcached, a newline or other control character in a `cache memcached raw`
  line stops with `USAGE` (it would start a second command).
- A Cluster has only database 0.
- In a Cluster, `SCAN`, `RANDOMKEY`, `KEYS`, `FLUSHALL`, `FLUSHDB` and
  `SWAPDB` would reach one master only, so they stop with `NOT_SUPPORTED`
  (to scan or flush, add each master as its own conn). A command
  over several keys of different slots (`MGET a b`) fails with
  `CROSSSLOT`: use one command per key, or a common `{tag}` in the key
  names.
- Listing keys on memcached needs the LRU crawler (on by default since
  memcached 1.5).
- komando has no backup command for caches (see
  [Back up a cache](#back-up-a-cache)).

## Troubleshooting

| Error | What it means | What to do |
|-------|---------------|------------|
| `CACHE_CONNECT` | komando cannot reach the cache, or cannot check its certificate | `komando test prod-redis`; for a private CA add `?ca=credential:NAME`, or reach it `--via` a server |
| `CACHE_AUTH` | the cache refused the login | check the user in the URL and the password reference (`komando cache redis show prod-redis`) |
| `CACHE_ERROR` | memcached cannot list keys | start memcached with the LRU crawler on; `get KEY` works without it |
| `INSECURE_PROTOCOL` | `redis://` or `memcached://` crosses the network unencrypted | use `rediss://` or `memcacheds://`, or `--via`, or add `?insecure=1` |
| `NOT_SUPPORTED` | a command that never returns, or one a Cluster cannot run on all masters | the hint says what to use instead |
| `POLICY_BLOCKED` | a destructive command without `--allow-dangerous` (exit 6) | run it at a terminal, or add the flag after a person agrees |
| `PROTECTED_TARGET` | a change on a protected cache without `--yes` (exit 6) | run it at a terminal, or add the flag after a person agrees |
| `USAGE` | an argument is missing or wrong (exit 2) | the hint shows a full example |

Every code is in [Error codes](error-codes.md).

## Reference

### Output

Text output (`-o text`) looks like `redis-cli`: one item per line,
numbered, nested replies indented. Strings are quoted when they hold
spaces, quotes or control characters (a newline shows as `\n`), so a value
never breaks the layout. A hash or map entry shows as `name: value`.

JSON keeps values exactly as they are; binary values come as
`{"base64": "..."}`.
