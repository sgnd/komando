package cachex

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// keyspace is a Redis stand-in for paging: SCAN walks the keys in name
// order by cursor and COUNT, TYPE, PTTL, MEMORY USAGE and the length
// commands answer per key. It counts round trips (a burst of commands the
// client sent before reading), KEYS and every command that reads a value.
type keyspace struct {
	ln       net.Listener
	keys     map[string]spaceKey
	noMemory bool // MEMORY answers NOPERM, as under an ACL without it
	mu       sync.Mutex
	trips    int
	keysCmd  int
	reads    int
	slow     time.Duration   // each SCAN waits this long
	gone     map[string]bool // listed by SCAN, then deleted: TYPE says none
	sent     [][]string      // every command but a connection's setup, as received
	conns    int             // connections accepted
	byConn   []connCmd       // every command, with its connection
}

type connCmd struct {
	conn int
	args []string
}

type spaceKey struct {
	typ    string
	pttl   int64 // -1 no expiry
	memory int64
	length int64
}

func newKeyspace(t *testing.T, keys map[string]spaceKey) *keyspace {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	k := &keyspace{ln: ln, keys: keys}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go k.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return k
}

func (k *keyspace) names() []string {
	var n []string
	for name := range k.keys {
		n = append(n, name)
	}
	sort.Strings(n)
	return n
}

func (k *keyspace) serve(c net.Conn) {
	defer c.Close()
	k.mu.Lock()
	k.conns++
	id := k.conns
	k.mu.Unlock()
	r := bufio.NewReader(c)
	burst := false
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		cmd := strings.ToUpper(args[0])
		k.mu.Lock()
		k.byConn = append(k.byConn, connCmd{id, args})
		k.mu.Unlock()
		// a connection's setup (HELLO, PING, CLIENT) is no round trip of the page
		setup := cmd == "HELLO" || cmd == "PING" || cmd == "CLIENT"
		if !burst && !setup {
			k.mu.Lock()
			k.trips++
			k.mu.Unlock()
		}
		burst = r.Buffered() > 0 && !setup // more of the same burst already read
		if !setup {
			k.mu.Lock()
			k.sent = append(k.sent, args)
			k.mu.Unlock()
		}
		key := ""
		if len(args) > 1 {
			key = args[1]
		}
		if cmd == "MEMORY" && len(args) > 2 {
			key = args[2] // MEMORY USAGE key [SAMPLES n]
		}
		sk, ok := k.keys[key]
		ok = ok && !k.gone[key]
		switch cmd {
		case "HELLO":
			io.WriteString(c, "-ERR unknown command 'HELLO'\r\n")
		case "PING":
			io.WriteString(c, "+PONG\r\n")
		case "KEYS":
			k.mu.Lock()
			k.keysCmd++
			k.mu.Unlock()
			io.WriteString(c, "-ERR KEYS is not for this test\r\n")
		case "SCAN":
			if k.slow > 0 {
				time.Sleep(k.slow)
			}
			cur, _ := strconv.Atoi(args[1])
			match, count := "*", 10
			for i := 2; i+1 < len(args); i += 2 {
				switch strings.ToUpper(args[i]) {
				case "MATCH":
					match = args[i+1]
				case "COUNT":
					count, _ = strconv.Atoi(args[i+1])
				}
			}
			all := k.names()
			end := min(cur+count, len(all))
			var b strings.Builder
			n := 0
			for _, name := range all[cur:end] {
				if ok, _ := path.Match(match, name); ok {
					b.WriteString(bulk(name))
					n++
				}
			}
			next := strconv.Itoa(end)
			if end >= len(all) {
				next = "0"
			}
			fmt.Fprintf(c, "*2\r\n%s*%d\r\n%s", bulk(next), n, b.String())
		case "TYPE":
			if !ok {
				io.WriteString(c, "+none\r\n")
			} else {
				io.WriteString(c, "+"+sk.typ+"\r\n")
			}
		case "PTTL":
			switch {
			case !ok:
				io.WriteString(c, ":-2\r\n")
			default:
				fmt.Fprintf(c, ":%d\r\n", sk.pttl)
			}
		case "MEMORY":
			switch {
			case k.noMemory:
				io.WriteString(c, "-NOPERM this user has no permissions to run the 'memory|usage' command\r\n")
			case !ok:
				io.WriteString(c, "$-1\r\n")
			default:
				fmt.Fprintf(c, ":%d\r\n", sk.memory)
			}
		case "STRLEN", "HLEN", "LLEN", "SCARD", "ZCARD", "XLEN":
			fmt.Fprintf(c, ":%d\r\n", sk.length)
		case "GET", "HGETALL", "HSCAN", "LRANGE", "SMEMBERS", "SSCAN", "ZRANGE", "XRANGE", "DUMP", "GETRANGE":
			k.mu.Lock()
			k.reads++
			k.mu.Unlock()
			io.WriteString(c, "$-1\r\n")
		default:
			io.WriteString(c, "+OK\r\n")
		}
	}
}

func (k *keyspace) counts() (trips, keysCmd, reads int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.trips, k.keysCmd, k.reads
}

func (k *keyspace) resetTrips() {
	k.mu.Lock()
	k.trips = 0
	k.mu.Unlock()
}

func spaceOf(n int) map[string]spaceKey {
	m := map[string]spaceKey{}
	types := []string{"string", "hash", "list", "set", "zset", "stream"}
	for i := range n {
		m[fmt.Sprintf("session:%03d", i)] = spaceKey{typ: types[i%len(types)], pttl: int64(i%3-1) * 1000 * 60, memory: int64(64 + i), length: int64(i + 1)}
	}
	m["other:1"] = spaceKey{typ: "string", pttl: -1, memory: 50, length: 3}
	return m
}

func openSpace(t *testing.T, k *keyspace) Store {
	t.Helper()
	f := &fakeRedis{ln: k.ln}
	return openFake(t, f, "")
}

func pageOf(t *testing.T, s Store, pattern string, count int, cursor string, details bool) Page {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := KeyPage(ctx, s.(redisStore).c, pattern, count, cursor, details)
	if err != nil {
		t.Fatalf("KeyPage(%q, %d, %q): %v", pattern, count, cursor, err)
	}
	return p
}

// The pages walk every matching key once, in whole SCAN batches, and the
// last one has no next cursor; KEYS is never sent and no value is read.
func TestKeyPagesWalkEveryKeyOnce(t *testing.T) {
	k := newKeyspace(t, spaceOf(250))
	s := openSpace(t, k)
	seen := map[string]int{}
	cursor := ""
	for pages := 0; ; pages++ {
		if pages > 20 {
			t.Fatal("the pages never end")
		}
		p := pageOf(t, s, "session:*", 100, cursor, false)
		if len(p.Items) > 100 {
			t.Errorf("a page of %d keys, over --count 100", len(p.Items))
		}
		for _, it := range p.Items {
			seen[it.Key]++
			if it.Type != nil || it.Expires != "" || it.MemoryBytes != nil {
				t.Errorf("%s: details without --details", it.Key)
			}
		}
		if p.Next == "" {
			break
		}
		cursor = p.Next
	}
	if len(seen) != 250 {
		t.Errorf("saw %d of 250 session keys", len(seen))
	}
	for name, n := range seen {
		if n != 1 || !strings.HasPrefix(name, "session:") {
			t.Errorf("%s seen %d times", name, n)
		}
	}
	if _, keys, reads := k.counts(); keys != 0 || reads != 0 {
		t.Errorf("KEYS sent %d times, values read %d times; want none", keys, reads)
	}
}

// --details gives each key's type, time to live (never-expires said as
// "never", no -1), memory and length, in two pipelines for the whole page.
func TestKeyPageDetails(t *testing.T) {
	k := newKeyspace(t, map[string]spaceKey{
		"a": {typ: "string", pttl: -1, memory: 56, length: 5},
		"b": {typ: "hash", pttl: 90400, memory: 120, length: 3},
		"c": {typ: "zset", pttl: 1500, memory: 200, length: 7},
	})
	s := openSpace(t, k)
	k.resetTrips()
	pageOf(t, s, "*", 100, "", false)
	plain, _, _ := k.counts()
	k.resetTrips()
	p := pageOf(t, s, "*", 100, "", true)
	want := map[string]string{"a": "string never - 56 5", "b": "hash - 90 120 3", "c": "zset - 2 200 7"}
	for _, it := range p.Items {
		got := fmt.Sprintf("%s %s %s %s %s", deref(it.Type), dash(it.Expires), num(it.TTL), num(it.MemoryBytes), num(it.Length))
		if got != want[it.Key] {
			t.Errorf("%s: %q, want %q", it.Key, got, want[it.Key])
		}
	}
	if len(p.Items) != 3 || p.Next != "" {
		t.Errorf("items %d, next %q", len(p.Items), p.Next)
	}
	if trips, _, reads := k.counts(); trips != plain+2 || reads != 0 {
		t.Errorf("%d round trips with details, %d without: want two more (two pipelines for the page); %d value reads", trips, plain, reads)
	}
}

// A field the server refuses (MEMORY under an ACL, an old Redis) is left
// out for every key; the rest of the page stands.
func TestKeyPageWithoutMemory(t *testing.T) {
	k := newKeyspace(t, map[string]spaceKey{"a": {typ: "string", pttl: -1, memory: 56, length: 5}})
	k.noMemory = true
	s := openSpace(t, k)
	p := pageOf(t, s, "*", 10, "", true)
	if len(p.Items) != 1 || p.Items[0].MemoryBytes != nil || deref(p.Items[0].Type) != "string" || num(p.Items[0].Length) != "5" {
		t.Errorf("page %+v", p.Items)
	}
}

// A page that runs out of time returns what it has, with the cursor to
// go on from; never an error, never a lost key.
func TestKeyPageTimeBox(t *testing.T) {
	k := newKeyspace(t, spaceOf(1000))
	k.slow = 300 * time.Millisecond // batches of 100: ten scans would take 3 s
	s := openSpace(t, k)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	p, err := KeyPage(ctx, s.(redisStore).c, "*", 1000, "", false)
	if err != nil {
		t.Fatalf("a timed-out page: %v", err)
	}
	if p.Next == "" || len(p.Items) == 0 || len(p.Items) >= 1001 {
		t.Errorf("items %d, next %q: want a partial page with a cursor", len(p.Items), p.Next)
	}
}

// A cursor that is not one komando gave is a usage error, not a scan
// from a wrong place.
func TestKeyPageBadCursor(t *testing.T) {
	k := newKeyspace(t, spaceOf(3))
	s := openSpace(t, k)
	for _, c := range []string{"x", "-1", "1:2:3", "9:0"} {
		if _, err := KeyPage(context.Background(), s.(redisStore).c, "*", 10, c, false); err == nil || !strings.Contains(err.Error(), "cursor") {
			t.Errorf("cursor %q: %v", c, err)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func num(n *int64) string {
	if n == nil {
		return "-"
	}
	return strconv.FormatInt(*n, 10)
}

// A page with --details whose time box ran out during the scan still
// returns the keys it found and the cursor, without their details and
// with a warning, never an error.
func TestKeyPageTimeBoxWithDetails(t *testing.T) {
	k := newKeyspace(t, spaceOf(1000))
	k.slow = 300 * time.Millisecond
	s := openSpace(t, k)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	// one key in ten matches, so the page needs every SCAN batch: the box
	// runs out while it scans, before the details
	p, err := KeyPage(ctx, s.(redisStore).c, "*5", DetailsMax, "", true)
	if err != nil {
		t.Fatalf("a timed-out page with details: %v", err)
	}
	if p.Next == "" || len(p.Items) == 0 || p.Warning == "" {
		t.Errorf("items %d, next %q, warning %q: want a partial page with a cursor and a warning", len(p.Items), p.Next, p.Warning)
	}
	for _, it := range p.Items {
		if it.Type != nil {
			t.Errorf("%s has details after the time box ran out", it.Key)
			break
		}
	}
}

// A key deleted between the scan and the details has the type none and no
// time to live, memory or length; the page goes on.
func TestKeyPageDeletedKey(t *testing.T) {
	k := newKeyspace(t, map[string]spaceKey{
		"a": {typ: "string", pttl: -1, memory: 50, length: 3},
		"b": {typ: "hash", pttl: 9000, memory: 80, length: 2},
	})
	k.gone = map[string]bool{"a": true}
	c := redis.NewClient(&redis.Options{Addr: k.ln.Addr().String()})
	defer c.Close()
	p, err := KeyPage(context.Background(), c, "*", 100, "", true)
	if err != nil || len(p.Items) != 2 {
		t.Fatalf("page %+v, %v", p, err)
	}
	a, b := p.Items[0], p.Items[1]
	if a.Type == nil || *a.Type != "none" || a.TTL != nil || a.Expires != "" || a.MemoryBytes != nil || a.Length != nil {
		t.Errorf("deleted key: %s", keyLine(a))
	}
	if b.Type == nil || *b.Type != "hash" || b.TTL == nil || *b.TTL != 9 {
		t.Errorf("the key after it: %s", keyLine(b))
	}
}

// A Cluster cursor names the master by its place and a tag of its address:
// it goes on where it stopped; a master whose address changed starts again
// at 0 with a warning; anything else is a bad cursor.
func TestClusterCursor(t *testing.T) {
	ms := []*redis.Client{redis.NewClient(&redis.Options{Addr: "10.0.0.1:6379"}), redis.NewClient(&redis.Options{Addr: "10.0.0.2:6379"})}
	for _, m := range ms {
		defer m.Close()
	}
	if n, cur, warn, err := clusterCursor("", ms); n != 0 || cur != 0 || warn != "" || err != nil {
		t.Errorf("no cursor: %d %d %q %v", n, cur, warn, err)
	}
	tok := clusterToken(1, ms[1], 4821)
	if n, cur, warn, err := clusterCursor(tok, ms); n != 1 || cur != 4821 || warn != "" || err != nil {
		t.Errorf("%s: %d %d %q %v", tok, n, cur, warn, err)
	}
	moved := []*redis.Client{ms[0], redis.NewClient(&redis.Options{Addr: "10.0.0.9:6379"})}
	defer moved[1].Close()
	if n, cur, warn, err := clusterCursor(tok, moved); n != 1 || cur != 0 || !strings.Contains(warn, "masters changed") || err != nil {
		t.Errorf("a changed master: %d %d %q %v", n, cur, warn, err)
	}
	for _, bad := range []string{"4821", "1:4821", "x.abcd:1", "2." + addrTag(ms[0]) + ":1", "-1." + addrTag(ms[0]) + ":1", "0." + addrTag(ms[0]) + ":x"} {
		if _, _, _, err := clusterCursor(bad, ms); !errors.Is(err, ErrCursor) {
			t.Errorf("%q: %v, want a bad cursor", bad, err)
		}
	}
}

// clusterOf is a Cluster client whose masters are the keyspaces given:
// go-redis takes the slots from ClusterSlots, so the fakes need no
// CLUSTER command.
func clusterOf(t *testing.T, ks ...*keyspace) *redis.ClusterClient {
	t.Helper()
	var slots []redis.ClusterSlot
	step := 16384 / len(ks)
	for i, k := range ks {
		end := (i+1)*step - 1
		if i == len(ks)-1 {
			end = 16383
		}
		slots = append(slots, redis.ClusterSlot{Start: i * step, End: end, Nodes: []redis.ClusterNode{{Addr: k.ln.Addr().String()}}})
	}
	cc := redis.NewClusterClient(&redis.ClusterOptions{
		ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) { return slots, nil },
	})
	t.Cleanup(func() { cc.Close() })
	return cc
}

func masterOf(t *testing.T, prefix string, n int) *keyspace {
	t.Helper()
	keys := map[string]spaceKey{}
	for i := range n {
		keys[fmt.Sprintf("%s:%03d", prefix, i)] = spaceKey{typ: "string", pttl: -1, memory: 50, length: 3}
	}
	return newKeyspace(t, keys)
}

// In a Cluster, pages walk one master after another and list every key of
// every master once, with details; the last page has no cursor. When the
// masters changed between pages, the page scans that master again from its
// start and says so.
func TestClusterPageWalksEveryMaster(t *testing.T) {
	a, b := masterOf(t, "a", 150), masterOf(t, "b", 120)
	cc := clusterOf(t, a, b)
	seen := map[string]int{}
	cursor, pages := "", 0
	for {
		p, err := KeyPage(context.Background(), cc, "*", 100, cursor, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range p.Items {
			seen[k.Key]++
			if k.Type == nil || *k.Type != "string" || k.Expires != "never" {
				t.Errorf("details of %s: %s", k.Key, keyLine(k))
			}
		}
		if p.Warning != "" {
			t.Errorf("page %d warns: %s", pages, p.Warning)
		}
		pages++
		if p.Next == "" || pages > 10 {
			break
		}
		cursor = p.Next
	}
	if len(seen) != 270 || pages > 4 {
		t.Errorf("%d keys in %d pages; want 270 in at most 4", len(seen), pages)
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s listed %d times", k, n)
		}
	}
	// a page that stopped inside the first master, then that master is gone
	first, err := KeyPage(context.Background(), cc, "*", 10, "", false)
	if err != nil || !strings.HasPrefix(first.Next, "0.") {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	ms, _ := masters(context.Background(), cc)
	rest := a
	if strings.HasSuffix(a.ln.Addr().String(), ms[0].Options().Addr) { // go-redis keeps a loopback master as ":port"
		rest = b
	}
	p, err := KeyPage(context.Background(), clusterOf(t, rest), "*", 1000, first.Next, false)
	if err != nil || !strings.Contains(p.Warning, "masters changed") || len(p.Items) != len(rest.keys) {
		t.Errorf("after the masters changed: %d keys, warning %q, %v", len(p.Items), p.Warning, err)
	}
}

// --details asks MEMORY USAGE with the server's default sampling: SAMPLES 0
// walks every element of every key, which can stall a busy server.
func TestKeyPageDetailsSampleByDefault(t *testing.T) {
	k := newKeyspace(t, spaceOf(30))
	c := redis.NewClient(&redis.Options{Addr: k.ln.Addr().String()})
	defer c.Close()
	if _, err := KeyPage(context.Background(), c, "*", 100, "", true); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, a := range k.sent {
		if strings.EqualFold(a[0], "MEMORY") {
			n++
			if len(a) != 3 || !strings.EqualFold(a[1], "USAGE") {
				t.Errorf("sent %q, want MEMORY USAGE key alone", a)
			}
		}
	}
	if n == 0 {
		t.Error("no MEMORY USAGE sent: the details were not asked")
	}
}

// A page with details holds at most DetailsMax keys, whatever --count
// asks: the details of each key are three more commands on the server.
func TestKeyPageDetailsAtMostDetailsMax(t *testing.T) {
	k := newKeyspace(t, spaceOf(300))
	c := redis.NewClient(&redis.Options{Addr: k.ln.Addr().String()})
	defer c.Close()
	p, err := KeyPage(context.Background(), c, "*", PageMax, "", true)
	if err != nil || len(p.Items) == 0 || len(p.Items) > DetailsMax || p.Next == "" {
		t.Errorf("a details page of %d keys, next %q, %v; want at most %d and a cursor", len(p.Items), p.Next, err, DetailsMax)
	}
	p, err = KeyPage(context.Background(), c, "*", PageMax, "", false)
	if err != nil || len(p.Items) <= DetailsMax {
		t.Errorf("a page without details: %d keys, %v; the cap is for details only", len(p.Items), err)
	}
}

// The details of a page leave the keys' LRU and LFU data as they were: they
// are asked on one connection that says CLIENT NO-TOUCH ON first (Redis
// 7.2), and says OFF again before the connection goes back to the pool.
func TestKeyPageDetailsTouchNothing(t *testing.T) {
	k := newKeyspace(t, spaceOf(20))
	c := redis.NewClient(&redis.Options{Addr: k.ln.Addr().String()})
	defer c.Close()
	if _, err := KeyPage(context.Background(), c, "*", 100, "", true); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	on, off, typeConn := -1, -1, -1
	for i, cc := range k.byConn {
		w := strings.ToUpper(strings.Join(cc.args, " "))
		switch {
		case w == "CLIENT NO-TOUCH ON" && on < 0:
			on = i
		case w == "CLIENT NO-TOUCH OFF":
			off = i
		case strings.HasPrefix(w, "TYPE ") && typeConn < 0:
			typeConn = i
		}
	}
	if on < 0 || typeConn < 0 || on > typeConn || k.byConn[on].conn != k.byConn[typeConn].conn {
		t.Fatalf("NO-TOUCH ON at %d, the first TYPE at %d: the details must follow NO-TOUCH on its connection", on, typeConn)
	}
	if off < typeConn || k.byConn[off].conn != k.byConn[on].conn {
		t.Errorf("NO-TOUCH OFF at %d: the connection must say OFF after the details", off)
	}
}
