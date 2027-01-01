package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
)

// runCache runs komando in this process and returns what it printed.
func runCache(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := newRoot(tcl)
	t.Cleanup(endCommand) // the next test starts with none of this command's flags
	root.SetArgs(args)
	var b strings.Builder
	saved := tcl.out.W
	tcl.out.W = &b
	defer func() { tcl.out.W = saved; tcl.out.Reset() }()
	err := root.Execute()
	return b.String(), err
}

// TestCacheRunScriptsNeedApproval: a read-only script (EVAL_RO, EVALSHA_RO,
// FCALL_RO) cannot write, but it can loop and leave Redis answering BUSY to
// every client; module code (TFCALL, RG.PYEXECUTE) can do anything; FUNCTION
// LOAD REPLACE swaps code the application calls. All of them need --write
// and --allow-dangerous, and --dry-run sends nothing.
// The conn has no server: a command that got as far as connecting fails
// with CACHE_CONNECT.
func TestCacheRunScriptsNeedApproval(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test")
	defer func() { setGate(tcl, false, gateDryRun) }()
	if _, err := runCache(t, "-o", "json", "cache", "redis", "add", "c", "redis://127.0.0.1:1/0"); err != nil {
		t.Fatal(err)
	}
	code := func(err error) string {
		var e *out.Error
		if errors.As(err, &e) {
			return e.Code
		}
		return ""
	}
	for _, command := range [][]string{
		{"EVAL_RO", "while true do end", "0"},
		{"evalsha_ro", "e0e1f9fabfc9d4800c877a703b823ac0578ff8db", "0"},
		{"FCALL_RO", "app_get", "1", "k"},
		{"FUNCTION", "LOAD", "REPLACE", "#!lua name=app\nredis.register_function('app_get', function() return 1 end)"},
		{"TFCALL", "app.get", "0"},
		{"RG.PYEXECUTE", "GB().run()"},
		{"TFUNCTION", "LOAD", "REPLACE", "#!js api_version=1.0 name=app"},
	} {
		run := func(flags ...string) (string, error) {
			return runCache(t, append(append([]string{"-o", "json", "cache", "redis", "raw", "c"}, flags...), append([]string{"--"}, command...)...)...)
		}
		if _, err := run(); code(err) != "WRITE_REQUIRES_FLAG" || !strings.Contains(err.Error(), "--allow-dangerous") {
			t.Errorf("%s: %v", command[0], err)
		}
		if _, err := run("--dry-run"); code(err) != "WRITE_REQUIRES_FLAG" {
			t.Errorf("%s --dry-run sent it: %v", command[0], err)
		}
		if _, err := run("--write"); code(err) != "POLICY_BLOCKED" {
			t.Errorf("%s --write: %v", command[0], err)
		}
		s, err := run("--write", "--dry-run")
		if err != nil || !strings.Contains(s, "nothing sent") || !strings.Contains(s, "POLICY_BLOCKED") {
			t.Errorf("%s --write --dry-run: %v\n%s", command[0], err, s)
		}
		setGate(tcl, false, gateDryRun)
	}
}

// TestCacheRunHidesPasswordsLive: an AI agent reads CONFIG GET without
// --write, so requirepass and masterauth must come out [hidden] (set
// KOMANDO_E2E_REDIS=host:port and KOMANDO_E2E_REDIS_PASSWORD to a server
// started with --requirepass and --masterauth).
func TestCacheRunHidesPasswordsLive(t *testing.T) {
	addr, pw := os.Getenv("KOMANDO_E2E_REDIS"), os.Getenv("KOMANDO_E2E_REDIS_PASSWORD")
	if addr == "" || pw == "" {
		t.Skip("set KOMANDO_E2E_REDIS=host:port and KOMANDO_E2E_REDIS_PASSWORD")
	}
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test")
	if _, err := runCache(t, "-o", "json", "cache", "redis", "add", "c", "redis://"+addr+"/0", "--credential", savedName(t, "c-pw", pw)); err != nil {
		t.Fatal(err)
	}
	asAgent(t, false, true)
	defer func() { tcl.out.Mask = false }()
	for _, format := range []string{"json", "text"} {
		for _, param := range []string{"requirepass", "masterauth", "*"} {
			s, err := runCache(t, "-o", format, "cache", "redis", "raw", "c", "--", "CONFIG", "GET", param)
			// hidden by the pattern, or as the vault value it also is
			if err != nil || strings.Contains(s, pw) || !strings.Contains(s, out.Hidden) && !strings.Contains(s, "[credential:c-pw]") {
				t.Errorf("%s CONFIG GET %s: %v\n%s", format, param, err, s)
			}
			if format == "text" && param != "*" && s != "1# "+param+": [hidden]\n" && s != "1# "+param+": [credential:c-pw]\n" {
				t.Errorf("text: %q", s)
			}
		}
	}
}

// A command in one quoted argument is read as words, so "get foo" is the
// read GET, and MONITOR, which never returns, is refused before connecting.
func TestCacheRunQuotedCommand(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test")
	defer func() { setGate(tcl, false, gateDryRun) }()
	if _, err := runCache(t, "-o", "json", "cache", "redis", "add", "c", "redis://127.0.0.1:1/0"); err != nil {
		t.Fatal(err)
	}
	code := func(err error) string {
		var e *out.Error
		if errors.As(err, &e) {
			return e.Code
		}
		return ""
	}
	if _, err := runCache(t, "-o", "json", "cache", "redis", "raw", "c", "--", "get foo"); code(err) != "CACHE_CONNECT" {
		t.Errorf("get foo: %v", err)
	}
	// without -- the words could hold komando's own flags: refused
	if _, err := runCache(t, "-o", "json", "cache", "redis", "raw", "c", "get foo"); code(err) != "USAGE" {
		t.Errorf("get foo without --: %v", err)
	}
	if _, err := runCache(t, "-o", "json", "cache", "redis", "raw", "c", "--write", "--dry-run", "--", "MONITOR"); code(err) != "NOT_SUPPORTED" {
		t.Errorf("MONITOR: %v", err)
	}
}

// fakeMemcached answers just enough of memcached's text protocol for a
// connect and a get, and records every line it receives.
func fakeMemcached(t *testing.T) (addr string, lines func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					mu.Lock()
					got = append(got, l)
					mu.Unlock()
					reply := "ERROR"
					switch f := strings.Fields(l); {
					case len(f) == 0:
						continue
					case f[0] == "version":
						reply = "VERSION 1.6.39"
					case f[0] == "mn":
						reply = "MN"
					case f[0] == "get":
						reply = "END"
					case f[0] == "stats":
						reply = "STAT time 1731500100\r\nEND"
					case f[0] == "lru_crawler":
						reply = "key=s%3A1 exp=1731500130 la=1731500000 cas=1 fetch=no cls=1 size=60\r\n" +
							"key=s%3A2 exp=-1 la=1731500000 cas=2 fetch=no cls=1 size=60\r\nEND"
					case f[0] == "flush_all":
						reply = "OK"
					case f[0] == "mg":
						reply = "EN"
					}
					fmt.Fprintf(c, "%s\r\n", reply)
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// TestCacheRunMemcachedLineInjection: memcached ends a command at a
// newline and splits it at spaces, so `cache run` rates the words memcached
// will read, not the arguments as given: "get" with "\r\nflush_all" in an
// argument must not send flush_all as a read, a leading space must not hide
// flush_all from the --allow-dangerous rule, and "mg" with "key T30" in one
// argument is a touch (a write).
func TestCacheRunMemcachedLineInjection(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test")
	defer func() { setGate(tcl, false, gateDryRun) }()
	addr, lines := fakeMemcached(t)
	if _, err := runCache(t, "-o", "json", "cache", "memcached", "add", "m", "memcached://"+addr); err != nil {
		t.Fatal(err)
	}
	code := func(err error) string {
		var e *out.Error
		if errors.As(err, &e) {
			return e.Code
		}
		return ""
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--", "get", "a\r\nflush_all"}, "USAGE"},
		{[]string{"--", "get", "a\nflush_all"}, "USAGE"},
		{[]string{`get "a\r\nflush_all"`}, "USAGE"}, // one quoted line, escapes as redis-cli reads them
		{[]string{"--write", "--", " flush_all"}, "POLICY_BLOCKED"},
		{[]string{"--", "mg", "a T30"}, "WRITE_REQUIRES_FLAG"},
		{[]string{"--", "watch"}, "NOT_SUPPORTED"},
	} {
		_, err := runCache(t, append([]string{"-o", "json", "cache", "memcached", "raw", "m"}, c.args...)...)
		if code(err) != c.want {
			t.Errorf("%q: %v, want %s", c.args, err, c.want)
		}
	}
	if _, err := runCache(t, "-o", "json", "cache", "memcached", "raw", "m", "--", "GET", "a"); err != nil {
		t.Errorf("a plain get: %v", err)
	}
	for _, l := range lines() {
		if strings.Contains(l, "flush_all") || strings.Contains(l, "T30") {
			t.Errorf("sent to memcached: %q", l)
		}
	}
	if !slices.Contains(lines(), "get a") {
		t.Errorf("the plain get was not sent as `get a`: %q", lines())
	}
}

// In a Redis Cluster, FLUSHALL, SCAN and the other whole-key-space commands
// reach one master only; cache run refuses them before any approval or
// connection (the conn has no server).
func TestCacheRunClusterWide(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test")
	defer func() { setGate(tcl, false, gateDryRun) }()
	if _, err := runCache(t, "-o", "json", "cache", "redis", "add", "cl", "redis://127.0.0.1:1?cluster=1"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--write", "--", "FLUSHALL"}, {"--", "scan", "0"}, {"--", "RANDOMKEY"}} {
		_, err := runCache(t, append([]string{"-o", "json", "cache", "redis", "raw", "cl"}, args...)...)
		var e *out.Error
		if !errors.As(err, &e) || e.Code != "NOT_SUPPORTED" {
			t.Errorf("%q: %v", args, err)
		}
	}
	var e *out.Error
	if _, err := runCache(t, "-o", "json", "cache", "redis", "raw", "cl", "--", "DBSIZE"); !errors.As(err, &e) || e.Code != "CACHE_CONNECT" {
		t.Errorf("DBSIZE is summed over the masters, so it is sent: %v", err)
	}
}

// `komando cache redis ...` and `cache memcached ...` are the table's leaves
// for caches: the words name the provider, and an entry of another provider
// is refused with the path that fits.
func TestCacheLeavesFollowTheProvider(t *testing.T) {
	invHome(t)
	saveSecrets(t, "r1-pass")
	d := mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0", "--credential", "r1-pass", "--tag", "prod")
	if d["password_ref"] != "credential:r1-pass" {
		t.Fatalf("--credential names the stored credential: %v", d)
	}
	mustRun(t, "cache", "memcached", "add", "m1", "memcached://127.0.0.1:11211")

	e := wantCode(t, "WRONG_KIND", "cache", "memcached", "add", "x1", "redis://127.0.0.1:6379/0", "--dry-run")
	if !strings.Contains(e.Hint, "komando cache redis add") {
		t.Errorf("the hint names the path that fits: %q", e.Hint)
	}
	wantCode(t, "WRONG_KIND", "cache", "memcached", "show", "r1")
	wantCode(t, "WRONG_KIND", "cache", "redis", "remove", "m1")
	wantCode(t, "WRONG_KIND", "cache", "redis", "rename", "m1", "m2")
	wantCode(t, "WRONG_KIND", "cache", "redis", "edit", "m1", "--notes", "x")

	d = mustRun(t, "cache", "redis", "list")
	if n, _ := d["count"].(float64); n != 1 {
		t.Errorf("cache redis list shows the redis caches only: %v", d)
	}
	mustRun(t, "cache", "redis", "show", "r1")
	mustRun(t, "cache", "redis", "edit", "r1", "--notes", "sessions")
	mustRun(t, "cache", "redis", "rename", "r1", "r2")
	mustRun(t, "cache", "redis", "remove", "r2")
}

// raw runs only on a cache of its provider, whichever way the target names
// it: a name, a group or a label. Nothing is sent to a cache of the other
// one (both addresses are closed, so a run that went on is CACHE_CONNECT).
func TestCacheRawChecksTheProvider(t *testing.T) {
	invHome(t)
	for _, c := range []struct{ provider, name, url string }{
		{"redis", "r1", "redis://127.0.0.1:1/0"}, {"memcached", "m1", "memcached://127.0.0.1:1"},
	} {
		mustRun(t, "cache", c.provider, "add", c.name, c.url, "--group", "g-"+c.name, "--label", "role="+c.name)
	}
	for _, c := range []struct{ provider, other, command string }{{"memcached", "r1", "version"}, {"redis", "m1", "PING"}} {
		for _, target := range []string{c.other, "@g-" + c.other, "label:role=" + c.other} {
			e := wantCode(t, "WRONG_KIND", "cache", c.provider, "raw", target, "--", c.command)
			own := map[string]string{"r1": "redis", "m1": "memcached"}[c.other]
			if want := "komando cache " + own + " raw " + c.other; !strings.Contains(e.Hint, want) {
				t.Errorf("cache %s raw %s: the hint %q does not name %q", c.provider, target, e.Hint, want)
			}
		}
	}
	wantCode(t, "CACHE_CONNECT", "cache", "redis", "raw", "@g-r1", "--", "PING") // its own provider runs

	// a group with one cache runs on the cache, whatever else it holds
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@127.0.0.1:1/app", "--group", "g-r1")
	wantCode(t, "CACHE_CONNECT", "cache", "redis", "raw", "@g-r1", "--", "PING")
	wantCode(t, "WRONG_KIND", "cache", "memcached", "raw", "@g-r1", "--", "version")
	// a database by its name: the hint is a command that exists
	for _, provider := range []string{"redis", "memcached"} {
		e := wantCode(t, "WRONG_KIND", "cache", provider, "raw", "db1", "--", "PING")
		if e.Hint != "use `komando database postgres`" {
			t.Errorf("cache %s raw db1: hint %q", provider, e.Hint)
		}
	}
}

// raw takes the command after `--`, as `cache run` did: a command with no
// `--` is a usage error, never half of a command sent to the server.
func TestCacheRawNeedsTheDash(t *testing.T) {
	invHome(t)
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:1/0")
	wantCode(t, "USAGE", "cache", "redis", "raw", "r1", "get foo")
}

// The words of today's cache add and cache run are gone: no alias.
func TestCacheOldAddAndRunAreGone(t *testing.T) {
	invHome(t)
	for _, args := range [][]string{{"cache", "add", "c", "redis://127.0.0.1:1"}, {"cache", "run", "c", "--", "PING"}} {
		if _, e := invRun(t, args...); e == nil || e.Code != "USAGE" {
			t.Errorf("%v still runs: %+v", args, e)
		}
	}
}

// fakeCacheRead answers every read of one key with value: a Redis server
// (RESP, refusing HELLO so the client speaks RESP2) or a memcached server.
func fakeCacheRead(t *testing.T, redis bool, value string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					if !redis {
						switch f := strings.Fields(l); {
						case len(f) == 0:
						case f[0] == "get":
							fmt.Fprintf(c, "VALUE %s 0 %d\r\n%s\r\nEND\r\n", f[1], len(value), value)
						case f[0] == "version":
							fmt.Fprint(c, "VERSION 1.6.39\r\n")
						default:
							fmt.Fprint(c, "ERROR\r\n")
						}
						continue
					}
					var n int
					if _, err := fmt.Sscanf(l, "*%d", &n); err != nil {
						continue
					}
					var args []string
					for range n {
						r.ReadString('\n') // $len
						a, _ := r.ReadString('\n')
						args = append(args, strings.ToUpper(strings.TrimRight(a, "\r\n")))
					}
					switch {
					case len(args) == 0:
					case args[0] == "HELLO":
						fmt.Fprint(c, "-ERR unknown command 'HELLO'\r\n")
					case args[0] == "GET":
						fmt.Fprintf(c, "$%d\r\n%s\r\n", len(value), value)
					case args[0] == "PING":
						fmt.Fprint(c, "+PONG\r\n")
					default:
						fmt.Fprint(c, "+OK\r\n")
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// An AI agent's read of a cache on a protected conn hides personal data
// in the reply, the same way for every built provider of the type.
func TestCacheRawHidesPersonalDataForEveryProvider(t *testing.T) {
	invHome(t)
	const email = "ada@example.com"
	read := map[string][]string{"redis": {"GET", "a"}, "memcached": {"get", "a"}} // a read of key a, per provider
	type ask struct{ provider, url string }
	var asks []ask
	for _, l := range capability.All() {
		if l.Type != "cache" || l.Verb != "raw" || handlers[l.Key] == nil {
			continue
		}
		if read[l.Provider] == nil {
			t.Errorf("cache %s raw: no fake server here; add one", l.Provider)
			continue
		}
		asks = append(asks, ask{l.Provider, l.Provider + "://" + fakeCacheRead(t, l.Provider == "redis", email)})
	}
	if len(asks) < 2 {
		t.Fatalf("want every built provider of cache, got %v", asks)
	}
	for _, a := range asks {
		mustRun(t, "cache", a.provider, "add", a.provider+"-c", a.url, "--protected")
	}
	asAgent(t, true, true) // a value read: the person says yes in the window
	hidden := map[string]int{}
	for _, a := range asks {
		b, _ := json.Marshal(mustRun(t, append([]string{"cache", a.provider, "raw", a.provider + "-c", "--allow-dangerous", "--yes", "--"}, read[a.provider]...)...))
		if s := string(b); strings.Contains(s, email) || !strings.Contains(s, "[hidden: email]") {
			t.Errorf("cache %s raw: %s", a.provider, s)
		}
		hidden[a.provider] = strings.Count(string(b), "[hidden: email]")
	}
	if len(slices.Compact(slices.Sorted(maps.Values(hidden)))) > 1 {
		t.Errorf("the providers hide differently: %v", hidden)
	}
}
