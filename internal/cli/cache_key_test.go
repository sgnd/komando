package cli

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// redisKeys is a Redis stand-in for `cache redis key list` and `key read`:
// SCAN by cursor and COUNT over the keys in name order, TYPE, PTTL,
// MEMORY USAGE, the length commands, and the reads of a value by type. It
// counts KEYS (never to be sent).
type redisKeys struct {
	addr string
	mu   sync.Mutex
	keys int        // KEYS commands seen
	sent [][]string // every command, as received
	vals map[string]redisVal
	// valueBytes counts the bytes of values, members, fields and entries
	// sent, the part a byte budget bounds
	valueBytes int
	noMemory   bool // MEMORY answers NOPERM, as under an ACL without it
	noNoValues bool // HSCAN refuses NOVALUES, as before Redis 7.4
	// sampled: MEMORY USAGE answers from the first five items only, as
	// Redis's sampling can, so one big item later is not in the estimate
	sampled bool
}

// dataSent is how many commands reached the server besides a connection's
// setup (HELLO, PING, CLIENT, SELECT, AUTH).
func (s *redisKeys) dataSent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.sent {
		switch strings.ToUpper(a[0]) {
		case "HELLO", "PING", "CLIENT", "SELECT", "AUTH":
		default:
			n++
		}
	}
	return n
}

type redisVal struct {
	typ   string
	pttl  int64
	str   string
	hash  [][2]string
	items []string // a list's, a set's, a sorted set's members (score: the place) or a stream's values (field v, ID n-0)
}

func startRedisKeys(t *testing.T, vals map[string]redisVal) *redisKeys {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &redisKeys{addr: ln.Addr().String(), vals: vals}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func respBulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }

func (s *redisKeys) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
		if err != nil {
			continue
		}
		args := make([]string, n)
		for i := range args {
			l, _ := r.ReadString('\n')
			size, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "$")))
			b := make([]byte, size+2)
			io.ReadFull(r, b)
			args[i] = string(b[:size])
		}
		cmd := strings.ToUpper(args[0])
		s.mu.Lock()
		s.sent = append(s.sent, args)
		s.mu.Unlock()
		v, ok := redisVal{}, false
		if len(args) > 1 {
			v, ok = s.vals[args[1]]
		}
		switch cmd {
		case "HELLO":
			io.WriteString(c, "-ERR unknown command 'HELLO'\r\n")
		case "PING":
			io.WriteString(c, "+PONG\r\n")
		case "KEYS":
			s.mu.Lock()
			s.keys++
			s.mu.Unlock()
			io.WriteString(c, "-ERR KEYS is not for this test\r\n")
		case "SCAN":
			var names []string
			for k := range s.vals {
				names = append(names, k)
			}
			sort.Strings(names)
			cur, _ := strconv.Atoi(args[1])
			count := 10
			for i := 2; i+1 < len(args); i += 2 {
				if strings.EqualFold(args[i], "COUNT") {
					count, _ = strconv.Atoi(args[i+1])
				}
			}
			end := min(cur+count, len(names))
			next := strconv.Itoa(end)
			if end >= len(names) {
				next = "0"
			}
			var b strings.Builder
			for _, k := range names[cur:end] {
				b.WriteString(respBulk(k))
			}
			fmt.Fprintf(c, "*2\r\n%s*%d\r\n%s", respBulk(next), end-cur, b.String())
		case "TYPE":
			if !ok {
				io.WriteString(c, "+none\r\n")
			} else {
				io.WriteString(c, "+"+v.typ+"\r\n")
			}
		case "PTTL":
			if !ok {
				io.WriteString(c, ":-2\r\n")
			} else {
				fmt.Fprintf(c, ":%d\r\n", v.pttl)
			}
		default:
			if !s.answerValue(c, cmd, args, v, ok) {
				io.WriteString(c, "+OK\r\n")
			}
		}
	}
}

func redisKeysConn(t *testing.T, vals map[string]redisVal) *redisKeys {
	t.Helper()
	invHome(t)
	s := startRedisKeys(t, vals)
	if _, e := invRun(t, "cache", "redis", "add", "c", "redis://"+s.addr+"/0"); e != nil {
		t.Fatal(e)
	}
	return s
}

func sessionVals(n int) map[string]redisVal {
	m := map[string]redisVal{}
	for i := range n {
		m[fmt.Sprintf("session:%03d", i)] = redisVal{typ: "string", pttl: -1, str: "made-up"}
	}
	return m
}

// key list pages through every key once with next_cursor, never KEYS.
func TestCacheKeyListPages(t *testing.T) {
	s := redisKeysConn(t, sessionVals(250))
	seen := map[string]bool{}
	cursor := ""
	for pages := 0; pages < 20; pages++ {
		args := []string{"cache", "redis", "key", "list", "c", "--limit", "100"}
		if cursor != "" {
			args = append(args, "--cursor", cursor)
		}
		d, e := invRun(t, args...)
		if e != nil {
			t.Fatal(e)
		}
		items, _ := d["items"].([]any)
		for _, it := range items {
			seen[it.(map[string]any)["key"].(string)] = true
		}
		next, _ := d["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	if len(seen) != 250 {
		t.Errorf("saw %d of 250 keys", len(seen))
	}
	if s.keys != 0 {
		t.Errorf("KEYS sent %d times", s.keys)
	}
}

// --details: type, expires never (no -1), memory and length per key.
func TestCacheKeyListDetails(t *testing.T) {
	redisKeysConn(t, map[string]redisVal{
		"a": {typ: "string", pttl: -1, str: "hello"},
		"b": {typ: "hash", pttl: 90400, hash: [][2]string{{"f", "v"}, {"g", "w"}}},
	})
	d, e := invRun(t, "cache", "redis", "key", "list", "c", "--details")
	if e != nil {
		t.Fatal(e)
	}
	items, _ := d["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items %v", items)
	}
	a, b := items[0].(map[string]any), items[1].(map[string]any)
	if a["type"] != "string" || a["expires"] != "never" || a["ttl_seconds"] != nil || a["length"] != float64(5) || a["memory_bytes"] == nil {
		t.Errorf("a: %v", a)
	}
	if b["type"] != "hash" || b["expires"] != nil || b["ttl_seconds"] != float64(90) || b["length"] != float64(2) {
		t.Errorf("b: %v", b)
	}
	if _, has := d["next_cursor"]; has {
		t.Errorf("a finished scan gives a next_cursor: %v", d)
	}
}

// --count is 1 to 1000, and a cursor komando did not give is refused.
func TestCacheKeyListLimits(t *testing.T) {
	redisKeysConn(t, sessionVals(3))
	for _, args := range [][]string{{"--limit", "0"}, {"--limit", "1001"}, {"--cursor", "x"}, {"--details", "--limit", "101"}} {
		_, e := invRun(t, append([]string{"cache", "redis", "key", "list", "c"}, args...)...)
		if e == nil || e.Code != "USAGE" {
			t.Errorf("%v: %v, want USAGE", args, e)
		}
	}
}

// key read gives the value by type, cut by --count with truncated.
func TestCacheKeyRead(t *testing.T) {
	redisKeysConn(t, map[string]redisVal{
		"s": {typ: "string", pttl: -1, str: "hello"},
		"l": {typ: "list", pttl: 5000, items: []string{"a", "b", "c", "d"}},
	})
	d, e := invRun(t, "cache", "redis", "key", "read", "c", "s")
	if e != nil {
		t.Fatal(e)
	}
	if d["type"] != "string" || d["value"] != "hello" || d["truncated"] == true || d["expires"] != "never" {
		t.Errorf("string: %v", d)
	}
	d, e = invRun(t, "cache", "redis", "key", "read", "c", "l", "--count", "2")
	if e != nil {
		t.Fatal(e)
	}
	if vals, _ := d["value"].([]any); len(vals) != 2 || d["truncated"] != true || d["type"] != "list" {
		t.Errorf("list cut at 2: %v", d)
	}
}

// key list and key read are reads: no --write, and a read-only conn's
// rules let them run.
func TestCacheKeyCommandsAreReads(t *testing.T) {
	redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "hello"}})
	root := newRoot(tcl)
	t.Cleanup(endCommand)
	for _, path := range [][]string{{"cache", "redis", "key", "list"}, {"cache", "redis", "key", "read"}} {
		c, _, err := root.Find(path)
		if err != nil || c == nil {
			t.Fatalf("%v: %v", path, err)
		}
		if k, ok := kindOf(c); !ok || k.Kind != kindRead {
			t.Errorf("%v: kind %+v %v, want read", path, k, ok)
		}
	}
}

// key read is bounded: --count at most 10000 items, --max-bytes at most
// 16 MiB, so one call cannot pull a whole big value into memory.
func TestCacheKeyReadLimits(t *testing.T) {
	redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "hello"}})
	for _, args := range [][]string{{"--count", "0"}, {"--count", "10001"}, {"--max-bytes", "0"}, {"--max-bytes", "16777217"}} {
		_, e := invRun(t, append([]string{"cache", "redis", "key", "read", "c", "s"}, args...)...)
		if e == nil || e.Code != "USAGE" {
			t.Errorf("%v: %v, want USAGE", args, e)
		}
	}
}

// key read of a key that is not there says so: CACHE_KEY_NOT_FOUND, exit 3.
func TestCacheKeyReadNotFound(t *testing.T) {
	redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "hello"}})
	if _, e := invRun(t, "cache", "redis", "key", "read", "c", "missing"); e == nil || e.Code != "CACHE_KEY_NOT_FOUND" || e.Exit != 3 {
		t.Errorf("a missing key: %v", e)
	}
}

// key list and key read hide a vault value, in a key's name and in a value,
// as raw does.
func TestCacheKeysHideVaultValues(t *testing.T) {
	const secret = "made-up-vault-value-77"
	redisKeysConn(t, map[string]redisVal{
		"user:" + secret: {typ: "string", pttl: -1, str: "x"},
		"s":              {typ: "string", pttl: -1, str: "token=" + secret},
	})
	if err := vault.Set(store.Save(), "app-pass", secret); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		rest string // what stays around the hidden value: the command really answered
	}{
		{[]string{"cache", "redis", "key", "list", "c", "--details"}, "user:"},
		{[]string{"cache", "redis", "key", "read", "c", "s"}, "token="},
	} {
		d, e := invRun(t, c.args...)
		if e != nil {
			t.Fatal(e)
		}
		if got := fmt.Sprint(d); strings.Contains(got, secret) || !strings.Contains(got, c.rest) {
			t.Errorf("%v: %v", c.args, d)
		}
	}
}

// For an AI agent, key read hides a hash field named like a secret, as raw
// does; the other fields show, and a person sees the field.
func TestCacheKeyReadHidesSecretFieldsFromAgents(t *testing.T) {
	const pw = "made-up-hunter-pass-9"
	redisKeysConn(t, map[string]redisVal{
		"user:1": {typ: "hash", pttl: -1, hash: [][2]string{{"name", "ana"}, {"password", pw}, {"api_token", pw + "-t"}}},
	})
	d, e := invRun(t, "cache", "redis", "key", "read", "c", "user:1")
	if e != nil || !strings.Contains(fmt.Sprint(d), pw) {
		t.Fatalf("a person reads the field: %v, %v", d, e)
	}
	asAgent(t, true, true) // the person allows the read in the window: the field stays hidden
	d, e = invRun(t, "cache", "redis", "key", "read", "c", "user:1", "--allow-dangerous")
	if e != nil {
		t.Fatal(e)
	}
	if got := fmt.Sprint(d); strings.Contains(got, pw) || !strings.Contains(got, "ana") {
		t.Errorf("an agent's key read: %v", d)
	}
}

// For an AI agent, key list and key read are as strict as a destructive
// query: a cache's key names and values can hold live session tokens that
// no name or shape tells apart, so the agent adds --allow-dangerous and a
// person says yes in the window; a protected conn also needs --yes, in the
// same window. Until then nothing reaches the server. A person (and the Mac
// app acting as the person) reads freely, also a protected conn.
func TestCacheKeyCommandsAskForAgents(t *testing.T) {
	for _, c := range []struct {
		name      string
		protected bool
		allow     bool // the person's answer in the window
		flags     []string
		code      string // "" = it runs
		windows   int
	}{
		{"no flag", false, true, nil, "POLICY_BLOCKED", 0},
		{"the person says no", false, false, []string{"--allow-dangerous"}, "POLICY_BLOCKED", 1},
		{"the person says yes", false, true, []string{"--allow-dangerous"}, "", 1},
		{"protected, no --yes", true, true, []string{"--allow-dangerous"}, "POLICY_BLOCKED", 0},
		{"protected, both flags, yes", true, true, []string{"--allow-dangerous", "--yes"}, "", 1},
	} {
		for _, cmd := range [][]string{{"key", "list", "c"}, {"key", "read", "c", "s"}} {
			t.Run(c.name+"/"+cmd[1], func(t *testing.T) {
				s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
				if c.protected {
					if _, e := invRun(t, "cache", "redis", "edit", "c", "--protected"); e != nil {
						t.Fatal(e)
					}
				}
				before := s.dataSent()
				n := asAgent(t, c.allow, true)
				args := append(append([]string{"cache", "redis"}, cmd...), c.flags...)
				_, e := invRun(t, args...)
				sent := s.dataSent() - before
				switch {
				case c.code == "" && (e != nil || sent == 0):
					t.Errorf("want a run: %v, %d commands sent", e, sent)
				case c.code != "" && (e == nil || e.Code != c.code || sent != 0):
					t.Errorf("want %s and nothing sent: %v, %d commands sent", c.code, e, sent)
				}
				if *n != c.windows {
					t.Errorf("%d windows, want %d", *n, c.windows)
				}
			})
		}
	}
	t.Run("a person", func(t *testing.T) {
		s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
		if _, e := invRun(t, "cache", "redis", "edit", "c", "--protected"); e != nil {
			t.Fatal(e)
		}
		noAgent(t)
		for _, cmd := range [][]string{{"key", "list", "c"}, {"key", "read", "c", "s"}} {
			if _, e := invRun(t, append([]string{"cache", "redis"}, cmd...)...); e != nil || s.dataSent() == 0 {
				t.Errorf("a person's %s on a protected conn: %v", cmd[1], e)
			}
		}
	})
}

// A dry run of key list or key read by an AI agent sends nothing to the
// cache and opens no window, with or without the flags a real run needs,
// also on a protected conn: a dry run never returns data the same call
// without --dry-run would have needed a person for. It says the real run
// would stop or ask.
func TestCacheKeyCommandsDryRunSendsNothingForAnAgent(t *testing.T) {
	for _, c := range []struct {
		name      string
		protected bool
		flags     []string
	}{
		{"--dry-run", false, []string{"--dry-run"}},
		{"--allow-dangerous --dry-run", false, []string{"--allow-dangerous", "--dry-run"}},
		{"protected, --yes --dry-run", true, []string{"--yes", "--dry-run"}},
		{"protected, both flags, --dry-run", true, []string{"--allow-dangerous", "--yes", "--dry-run"}},
	} {
		for _, cmd := range [][]string{{"key", "list", "c"}, {"key", "read", "c", "s"}} {
			t.Run(c.name+"/"+cmd[1], func(t *testing.T) {
				s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
				if c.protected {
					if _, e := invRun(t, "cache", "redis", "edit", "c", "--protected"); e != nil {
						t.Fatal(e)
					}
				}
				before := s.dataSent()
				n := asAgent(t, true, true)
				d, e := invRun(t, append(append([]string{"cache", "redis"}, cmd...), c.flags...)...)
				if sent := s.dataSent() - before; sent != 0 {
					t.Errorf("%d commands sent in a dry run", sent)
				}
				if *n != 0 {
					t.Errorf("%d windows in a dry run", *n)
				}
				if strings.Contains(fmt.Sprint(d, e), "sess-made-up") {
					t.Errorf("the value came out: %v %v", d, e)
				}
				if e != nil && e.Code != "POLICY_BLOCKED" {
					t.Errorf("the dry run: %v", e)
				}
			})
		}
	}
}

// A raw read of a key's value asks a person for an AI agent, as key read
// does, and its dry run sends nothing; a read of sizes and state (TYPE)
// stays free; for a person every read is a read.
func TestCacheRawValueReadsAskForAgents(t *testing.T) {
	for _, c := range []struct {
		name    string
		allow   bool
		args    []string
		code    string // "" = it runs and sends
		sends   bool
		windows int
	}{
		{"a value read, no flag", true, []string{"GET", "s"}, "POLICY_BLOCKED", false, 0},
		{"a value read, the person says no", false, []string{"--allow-dangerous", "--", "GET", "s"}, "POLICY_BLOCKED", false, 1},
		{"a value read, the person says yes", true, []string{"--allow-dangerous", "--", "GET", "s"}, "", true, 1},
		{"a value read, --dry-run", true, []string{"--allow-dangerous", "--dry-run", "--", "GET", "s"}, "", false, 0},
		{"a read of state", true, []string{"TYPE", "s"}, "", true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
			before := s.dataSent()
			n := asAgent(t, c.allow, true)
			args := append([]string{"cache", "redis", "raw", "c"}, c.args...)
			if args[4] != "--allow-dangerous" {
				args = append([]string{"cache", "redis", "raw", "c", "--"}, c.args...)
			}
			d, e := invRun(t, args...)
			sent := s.dataSent() - before
			switch {
			case c.code != "" && (e == nil || e.Code != c.code):
				t.Errorf("want %s: %v", c.code, e)
			case c.code == "" && e != nil:
				t.Errorf("want a run: %v", e)
			}
			if (sent > 0) != c.sends {
				t.Errorf("%d commands sent, want sends=%v", sent, c.sends)
			}
			if *n != c.windows {
				t.Errorf("%d windows, want %d", *n, c.windows)
			}
			if !c.sends && strings.Contains(fmt.Sprint(d, e), "sess-made-up") {
				t.Errorf("the value came out: %v", d)
			}
		})
	}
	t.Run("a person", func(t *testing.T) {
		s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
		noAgent(t)
		if _, e := invRun(t, "cache", "redis", "raw", "c", "--", "GET", "s"); e != nil || s.dataSent() == 0 {
			t.Errorf("a person's GET: %v", e)
		}
	})
}

// A write whose reply holds the stored value (GETEX, SET ... GET, a pop)
// asks a person for an AI agent, as a value read does, also on a conn that
// is not protected; a write that answers only OK or a count does not.
func TestCacheRawWritesThatReturnDataAskForAgents(t *testing.T) {
	for _, c := range []struct {
		cmd     []string
		blocked bool
	}{
		{[]string{"GETEX", "s"}, true},
		{[]string{"SET", "x", "v", "GET"}, true},
		{[]string{"LPOP", "s"}, true},
		{[]string{"GETDEL", "s"}, true}, // destructive: its own gate asks
		{[]string{"SET", "x", "v"}, false},
		{[]string{"EXPIRE", "s", "60"}, false},
	} {
		t.Run(strings.Join(c.cmd, " "), func(t *testing.T) {
			s := redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
			before := s.dataSent()
			n := asAgent(t, true, true)
			_, e := invRun(t, append([]string{"cache", "redis", "raw", "c", "--write", "--"}, c.cmd...)...)
			sent := s.dataSent() - before
			if c.blocked && (e == nil || e.Code != "POLICY_BLOCKED" || sent != 0) {
				t.Errorf("want POLICY_BLOCKED and nothing sent: %v, %d sent", e, sent)
			}
			if !c.blocked && (e != nil && e.Code == "POLICY_BLOCKED" || sent == 0) {
				t.Errorf("want it sent: %v, %d sent", e, sent)
			}
			if *n != 0 {
				t.Errorf("%d windows without --allow-dangerous", *n)
			}
		})
	}
}

// The window of a destructive raw command whose reply can hold stored data
// (GETDEL, EVAL) says so: the person allowing it then knows the agent reads
// the value that comes back. A destructive command that answers OK or a
// count (FLUSHALL, DEL) does not claim it.
func TestCacheRawDestructiveReplyNoteInTheStop(t *testing.T) {
	for _, c := range []struct {
		cmd  []string
		note bool
	}{
		{[]string{"GETDEL", "s"}, true},
		{[]string{"EVAL", "return redis.call('GET', KEYS[1])", "1", "s"}, true},
		{[]string{"FLUSHALL"}, false},
		{[]string{"DEL", "s"}, false},
	} {
		t.Run(strings.Join(c.cmd[:1], " "), func(t *testing.T) {
			redisKeysConn(t, map[string]redisVal{"s": {typ: "string", pttl: -1, str: "sess-made-up"}})
			asAgent(t, false, false)
			_, e := invRun(t, append([]string{"cache", "redis", "raw", "c", "--write", "--"}, c.cmd...)...)
			if e == nil || e.Code != "POLICY_BLOCKED" {
				t.Fatalf("want POLICY_BLOCKED: %v", e)
			}
			if got := strings.Contains(e.Message, replyNote); got != c.note {
				t.Errorf("the stop says the reply comes back: %v, want %v: %s", got, c.note, e.Message)
			}
		})
	}
}
