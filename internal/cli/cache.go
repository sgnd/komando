package cli

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cachex"
	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// `cache redis raw` is read-only unless --write. Redis has no read-only
// mode, so without --write only commands known to be reads are sent.

func cacheCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "cache",
		Aliases: []string{"redis"},
		Short:   "Caches (Redis, Valkey, memcached): save them, run commands",
		Long: `Save a cache with ` + "`komando cache redis add`" + `, then run its native commands with
` + "`cache redis raw`" + `. raw only reads unless --write (a protected cache asks first);
commands that flush, block, run scripts, delete keys or reconfigure the server
also need --allow-dangerous.`,
		Example: `  komando cache redis add prod-redis redis://default@10.0.0.7:6379/0 --via web1 --ask-password
  komando cache redis raw prod-redis -- GET session:42
  komando cache redis raw prod-redis --write -- SET maintenance on`,
	}
}

type cacheFn func(st *store.State, c *store.Conn, rc cachex.Store) (any, error)

// withCachePreview opens the conn's client, runs fn and audits the action.
// For a change, --dry-run runs preview (which only reads) instead of fn. gate, when
// set, may stop the command once the conn is known, before anything is
// sent to it.
func withCachePreview(cl *call, ctx context.Context, name, connExpr string, v driver.Verdict, rec map[string]any, fn, preview cacheFn, gate func(*store.Conn) error) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	c, err := singleConn(cl, st, connExpr, "cache")
	if err != nil {
		return err
	}
	if rec == nil {
		rec = map[string]any{}
	}
	rec["conns"], rec["risk"] = []string{c.Name}, v.Risk.String()
	fail := func(err error) error {
		rec["error"] = toErr(err).Code
		audit(cl, st, name, nil, "", false, rec)
		return err
	}
	if gate != nil {
		if err := gate(c); err != nil {
			return fail(err)
		}
	}
	if v.Risk > driver.RiskRead {
		if err := GuardConns(cl, st, []*store.Conn{c}, v); err != nil {
			return fail(err)
		}
		if cl.dryRun() {
			if preview == nil {
				audit(cl, st, name, nil, "", true, rec)
				cl.out.Print(name, map[string]any{"conn": c.Name, "risk": v.Risk.String(), "dry_run": true, "note": "nothing sent: redis cannot roll back"}, nil)
				return nil
			}
			fn = preview
		}
	}
	if cl.dryRunHeld() {
		audit(cl, st, name, nil, "", true, rec)
		cl.out.Print(name, heldPlan(c, v.Risk), nil)
		return nil
	}
	a, err := openAccess(cl, ctx, st, c)
	if err != nil {
		return fail(err)
	}
	defer a.Close()
	timeout := dbTimeout(cl)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rc, err := cachex.OpenStore(cctx, a.Target, a.Password, a.Dial, timeout)
	if err != nil {
		return fail(err)
	}
	defer rc.Close()
	data, err := fn(st, c, rc)
	if err != nil {
		return fail(err)
	}
	audit(cl, st, name, nil, "", true, rec)
	cl.out.Print(name, data, nil)
	return nil
}

// connKind is the conn's kind name (redis, memcached, ...), or "".
func connKind(c *store.Conn) string {
	t, err := driver.Parse(c.URL)
	if err != nil {
		return ""
	}
	return t.Kind.Name
}

// cacheKind is the kind of the cache conn expr names, before connecting
// (to check a section or rate a command); "" when it is not known yet.
func cacheKind(cl *call, expr string) string {
	st, err := loadState()
	if err != nil {
		return ""
	}
	c, err := singleConn(cl, st, expr, "cache")
	if err != nil {
		return ""
	}
	return connKind(c)
}

// cacheIsCluster: the cache conn expr names is a Redis Cluster (?cluster=1).
func cacheIsCluster(cl *call, expr string) bool {
	st, err := loadState()
	if err != nil {
		return false
	}
	c, err := singleConn(cl, st, expr, "cache")
	if err != nil {
		return false
	}
	t, err := driver.Parse(c.URL)
	return err == nil && t.Cluster
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func cacheRunCmd() *cobra.Command {
	var write bool
	c := &cobra.Command{
		Use:   "run CONN -- COMMAND...",
		Short: "Send any Redis or memcached command (read only by default)",
		Example: `  komando cache redis raw prod-redis -- HGETALL user:42
  komando cache redis raw prod-redis -- ZREVRANGE leaderboard 0 9 WITHSCORES
  komando cache redis raw prod-redis --write -- EXPIRE session:42 3600
  komando cache redis raw prod-redis -- "GET feature:dark-mode"   # one quoted line works too`,
		Args: cobra.MinimumNArgs(2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			command, err := cachex.SplitCommand(args[1:])
			if err != nil {
				return err
			}
			kind := cacheKind(cl, args[0])
			if kind == "memcached" {
				if command, err = cachex.MemcacheWords(command); err != nil {
					return err
				}
			} else {
				if err := cachex.OneReply(command); err != nil {
					return err
				}
				if cacheIsCluster(cl, args[0]) {
					if err := cachex.ClusterWideProblem(command); err != nil {
						return err
					}
				}
			}
			v := cachex.ClassifyFor(kind, command)
			rec := map[string]any{"cache_command": strings.ToUpper(command[0])} // arguments may be personal data
			if v.Risk > driver.RiskRead && !write {
				st, _ := loadState()
				e := out.Errf(out.ExitPolicy, "WRITE_REQUIRES_FLAG",
					"this command may change data (or is not known to be a read); run it again with --write",
					"%s needs --write", strings.ToUpper(command[0]))
				if len(v.RuleIDs) > 0 {
					e.Message += " and --allow-dangerous: " + strings.Join(v.Reasons, "; ")
					e.Hint = runHint(strings.ToUpper(command[0]), v)
				}
				rec["error"], rec["conns"] = e.Code, []string{args[0]}
				audit(cl, st, "cache.run", nil, "", false, rec)
				return e
			}
			if write {
				if err := refuseHiddenWrite(command...); err != nil {
					return err
				}
			}
			// a command whose reply can hold key names, values or other
			// clients' data asks a person for an AI agent, as key read does,
			// also a write that returns the value (GETEX, SET ... GET, a pop).
			// A destructive command (GETDEL, FLUSHALL) asks a person for an
			// agent already, with its own reason (GuardConns).
			var gate func(*store.Conn) error
			if v.Risk < driver.RiskDestructive && cachex.RepliesWithData(kind, command) {
				gate = keyReadsGate(cl, "a raw "+strings.ToUpper(command[0]))
			}
			v = withReplyNote(kind, command, v)
			return withCachePreview(cl, cmd.Context(), "cache.run", args[0], v, rec,
				func(_ *store.State, c *store.Conn, rc cachex.Store) (any, error) {
					res, err := rc.Run(cmd.Context(), command)
					if err != nil {
						return nil, err
					}
					if cl.out.Mask {
						// CONFIG GET requirepass, ACL LIST ...: reads that show
						// passwords the output masking cannot recognize
						res = cachex.HideSecrets(command, res)
					}
					return cacheReply{Conn: c.Name, Risk: v.Risk.String(), Reply: res}, nil
				}, nil, gate)
		}),
	}
	c.Flags().BoolVar(&write, "write", false, "allow commands that change data")
	return c
}

// replyNote is what the window of a destructive raw command adds when its
// reply can hold stored data: the person allowing a GETDEL or an EVAL then
// knows the agent reads what comes back, not only that something is deleted.
const replyNote = "its reply can hold stored data, which the agent then reads"

// withReplyNote adds replyNote to the reasons of a destructive raw command
// whose reply can hold stored data (cachex.RepliesWithData). A read or a
// write that is not destructive asks through its own gate (keyReadsGate).
func withReplyNote(kind string, command []string, v driver.Verdict) driver.Verdict {
	if v.Risk >= driver.RiskDestructive && cachex.RepliesWithData(kind, command) {
		v.Reasons = append(slices.Clone(v.Reasons), replyNote)
	}
	return v
}

// runHint says what to do about a flagged command, from the rule it hit.
func runHint(cmd string, v driver.Verdict) string {
	switch {
	case cmd == "KEYS":
		return "list keys with SCAN instead of KEYS (safe on big caches): `komando cache redis raw NAME -- SCAN 0 MATCH 'pattern*'`"
	case slices.Contains(v.RuleIDs, "data-delete"):
		return "to delete keys, confirm with the user first, then run it again with --write --allow-dangerous (try --dry-run first)"
	}
	return "only if that is intended: confirm with the user first, then run it again with --write --allow-dangerous"
}

type cacheReply struct {
	Conn  string `json:"conn"`
	Risk  string `json:"risk"`
	Reply any    `json:"reply"`
}

func (r cacheReply) Text() string { return cachex.ReplyText(r.Reply) }

// The cache type of the table: komando cache redis|memcached VERB. The
// inventory verbs are the shared ones (inventoryHandlers); raw is today's
// `cache run`; its entry in personalCmds and the ssh-gate list moved with it (moveType).

func init() {
	inventoryHandlers("cache", "redis", "memcached")
	for _, p := range []string{"redis", "memcached"} {
		leafBodies[capability.Key{Type: "cache", Provider: p, Verb: "raw"}] = cacheRunCmd
		handlers[capability.Key{Type: "cache", Provider: p, Verb: "raw"}] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := rawCacheIsOf(cl, in.Args[0], p); err != nil {
				return err
			}
			return runBody(cl, ctx, cacheRunCmd(), in, nil)
		}
	}
	handlers[capability.Key{Type: "cache", Provider: "redis", Area: "key", Verb: "list"}] = cacheKeyList
	handlers[capability.Key{Type: "cache", Provider: "redis", Area: "key", Verb: "read"}] = cacheKeyRead
	moveType("cache")
	groupShorts["cache redis"] = "Redis caches: save them, read their keys, and send them a command"
	groupShorts["cache redis key"] = "A Redis cache's keys: list them with type, expiry and size, and read one"
	details["komando cache redis key list"] = keyListLong
	details["komando cache redis key read"] = keyReadLong
	groupShorts["cache memcached"] = "Memcached caches: save them, and send them a command"
}

// rawCacheIsOf is nil when the one cache that target picks is of this
// provider; other entries of a group are skipped, as every cache command
// does. The name of an entry that is no cache is WRONG_KIND with the
// commands that work on it. A target that picks no cache, or several, is
// left to the body, which says so after the checks it makes first.
func rawCacheIsOf(cl *call, target, provider string) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	if c := st.Conns[target]; c != nil && inventory.ConnFamily(c) != "cache" {
		return out.Errf(out.ExitUsage, "WRONG_KIND", "use `komando "+connCommand(c)+"`",
			"%s is a %s conn, not a cache", c.Name, c.Kind)
	}
	c, err := singleConn(cl, st, target, "cache")
	if err != nil {
		return nil
	}
	return connIsOf(c, "cache", provider, "raw")
}

// keyPageTimeout is the time box of one page of keys: --timeout, else 10 s.
// A page that runs out returns what it has, with the cursor to go on from.
func keyPageTimeout(cl *call) time.Duration {
	if cl.flags.timeout > 0 {
		return cl.flags.timeout
	}
	return 10 * time.Second
}

// cacheKeyList is `cache redis key list NAME`: a page of
// keys with SCAN, never KEYS; with --details their type, time to live,
// memory and length. It never reads a value.
func cacheKeyList(cl *call, ctx context.Context, in leafInput) error {
	count := in.Int("limit")
	if count < 1 || count > cachex.PageMax {
		return out.Usage("--limit takes 1 to %d keys a page, not %d", cachex.PageMax, count)
	}
	if in.Bool("details") && count > cachex.DetailsMax {
		// each key's details are more commands on the server: a page of them stays small
		return out.Usage("--details takes at most %d keys a page (--limit), not %d", cachex.DetailsMax, count)
	}
	v := driver.Verdict{Risk: driver.RiskRead}
	rec := map[string]any{"cache_command": "SCAN"} // the pattern may be personal data
	return withCachePreview(cl, ctx, in.ID, in.Args[0], v, rec, func(_ *store.State, c *store.Conn, rc cachex.Store) (any, error) {
		pctx, cancel := context.WithTimeout(ctx, keyPageTimeout(cl))
		defer cancel()
		p, err := rc.KeyPage(pctx, in.String("pattern"), count, in.String("cursor"), in.Bool("details"))
		switch {
		case errors.Is(err, cachex.ErrCursor):
			return nil, out.Usage("--cursor %q: %v", in.String("cursor"), err)
		case errors.Is(err, errors.ErrUnsupported):
			return nil, out.Errf(out.ExitUsage, "NOT_SUPPORTED", "list memcached keys with `komando cache memcached raw NAME -- lru_crawler metadump all`", "%s cannot list keys a page at a time", c.Name)
		case err != nil:
			return nil, err
		}
		if p.Warning != "" {
			cl.out.Warn(c.Name + ": " + p.Warning)
		}
		return cacheKeyPage{Conn: c.Name, Items: p.Items, Next: p.Next}, nil
	}, nil, keyReadsGate(cl, "key list"))
}

// cacheKeyPage is one page of `cache redis key list`.
type cacheKeyPage struct {
	Conn  string           `json:"conn"`
	Items []cachex.KeyInfo `json:"items"`
	Next  string           `json:"next_cursor,omitempty"`
}

func (p cacheKeyPage) Text() string {
	var b strings.Builder
	if len(p.Items) == 0 {
		b.WriteString("no keys in this page\n")
	}
	for _, k := range p.Items {
		b.WriteString(cachex.Quote(k.Key)) // a line break in a name is shown as \n, never as a line of its own
		if k.Type != nil {
			b.WriteString("  " + *k.Type)
		}
		switch {
		case k.Expires != "":
			b.WriteString("  expires " + k.Expires)
		case k.TTL != nil:
			b.WriteString("  expires in " + strconv.FormatInt(*k.TTL, 10) + "s")
		}
		if k.Length != nil {
			b.WriteString("  length " + strconv.FormatInt(*k.Length, 10))
		}
		if k.MemoryBytes != nil {
			b.WriteString("  " + strconv.FormatInt(*k.MemoryBytes, 10) + " bytes")
		}
		b.WriteString("\n")
	}
	if p.Next != "" {
		b.WriteString("more: komando cache redis key list " + p.Conn + " --cursor " + p.Next + "\n")
	}
	return b.String()
}

// The bounds of one key read: --count items, and one byte budget
// (--max-bytes) for the whole value that cachex.Get keeps before each fetch
// where the server can tell a size. A bigger value is read in parts with raw
// (GETRANGE, LRANGE ...).
const (
	keyReadMaxItems = 10000
	keyReadMaxBytes = 16 << 20
)

// cacheKeyRead is `cache redis key read NAME KEY`: one
// value by its type, at most --count items or --max-bytes of a string,
// marked truncated when cut.
func cacheKeyRead(cl *call, ctx context.Context, in leafInput) error {
	count, maxBytes := in.Int("count"), in.Bytes("max-bytes")
	if count < 1 || count > keyReadMaxItems {
		return out.Usage("--count takes 1 to %d items, not %d", keyReadMaxItems, count)
	}
	if maxBytes < 1 || maxBytes > keyReadMaxBytes {
		return out.Usage("--max-bytes takes 1 byte to 16 MiB, not %d", maxBytes)
	}
	v := driver.Verdict{Risk: driver.RiskRead}
	rec := map[string]any{"cache_command": "READ"} // the key name may be personal data
	return withCachePreview(cl, ctx, in.ID, in.Args[0], v, rec, func(_ *store.State, c *store.Conn, rc cachex.Store) (any, error) {
		if h := keyNameHash(in.Args[1]); h != "" {
			rec["key_hash"] = h // traces the key; the name may be personal data
		}
		val, err := rc.Get(ctx, in.Args[1], int64(count), int(maxBytes))
		if err != nil {
			return nil, err
		}
		return cacheKeyValue{Conn: c.Name, Value: val}, nil
	}, nil, keyReadsGate(cl, "key read"))
}

// cacheKeyValue is the answer of `cache redis key read`: the value's
// fields beside the conn.
type cacheKeyValue struct {
	Conn string `json:"conn"`
	*cachex.Value
}

func (v cacheKeyValue) Text() string {
	head := cachex.Quote(v.Key) + " (" + v.Type + ", length " + strconv.FormatInt(v.Size, 10)
	switch {
	case v.Expires != "":
		head += ", expires " + v.Expires
	case v.TTL != nil:
		head += ", expires in " + strconv.FormatInt(*v.TTL, 10) + "s"
	}
	head += ")"
	if v.Truncated {
		head += ", cut: raise --count or --max-bytes for more"
	}
	return head + "\n" + cachex.ReplyText(v.Value.Value)
}

// keyReadsGate stops an AI agent's key list, key read or raw value read
// until a person allows it (valueReadsGate): a cache's key names and values
// can hold live session tokens and personal data.
func keyReadsGate(cl *call, what string) func(*store.Conn) error {
	return valueReadsGate(cl, what, "key names and values can hold live session tokens and personal data that komando cannot recognize")
}

// valueReadsGate stops an AI agent's read of data that no name or shape
// tells apart from a secret (holds says what) until a person allows it, as
// for a destructive query, so the output masking is not what guards it. The
// agent adds --allow-dangerous and a person says yes in the window; a
// protected conn also needs --yes, asked in the same window. A person, and
// the Mac app acting as the person, read freely: for them these are reads.
func valueReadsGate(cl *call, what, holds string) func(*store.Conn) error {
	return func(c *store.Conn) error {
		if !cl.isAgent() {
			return nil
		}
		why := what + " of " + c.Name + ": " + holds
		if c.Protected {
			// both flags in one window; without --yes no window opens
			if cl.gate().yes && cl.dangerAndYesOK("reads protected conn "+c.Name, why) {
				return nil
			}
			return cl.policyStop(approvalErr(cl, "POLICY_BLOCKED", why, "--yes"))
		}
		if cl.dangerOK(why) {
			return nil
		}
		return cl.policyStop(approvalErr(cl, "POLICY_BLOCKED", why))
	}
}

// keyAgentNote is what key list and key read ask of an AI agent
// (keyReadsGate).
const keyAgentNote = `For an AI agent it is as strict as a destructive query: key names and
values can hold live session tokens and personal data that komando cannot
recognize, so the agent adds --allow-dangerous and you say yes in the
approval window; on a protected conn it also adds --yes, asked in the same
window. For you, and for the Mac app, it is a read.`

const keyListLong = `Lists a Redis cache's keys a page at a time with SCAN, never KEYS, so a
big cache is not blocked. next_cursor goes on where the page stopped; the
last page has none. --details adds each key's type, time to live, memory
and length, for at most 100 keys a page. It never reads a value.

` + keyAgentNote

const keyReadLong = `Prints one key's value by its type: a string, or the first items of a
hash, list, set, sorted set or stream. --max-bytes is one budget for the
whole value (a string's bytes, or a collection's fields, values, members
and entries together). It is checked before each read where the server can
tell the size: a string, and a hash on Redis 7.4 and later. For lists,
sets, sorted sets, streams and older hashes it is best effort: one read
takes at most 16 items, whatever their size. A value cut at --count or
--max-bytes says truncated; read a bigger one in parts with raw (GETRANGE,
LRANGE, HSCAN), which asks the same of an AI agent.

` + keyAgentNote

// keyNameHash is a keyed hash of a cache key's name for the audit record: a
// read can be traced to its key (the same name gives the same hash in this
// store) while the record never holds the name, which may be personal data.
// Its key is made from the store's master key under a label of its own.
// "" when there is no store to key it with.
func keyNameHash(name string) string {
	master, err := store.MasterKey()
	if err != nil {
		return ""
	}
	sub := hmac.New(sha256.New, master)
	sub.Write([]byte("komando audit: cache key name"))
	h := hmac.New(sha256.New, sub.Sum(nil))
	h.Write([]byte(name))
	return "hmac-sha256:" + hex.EncodeToString(h.Sum(nil)[:16])
}
