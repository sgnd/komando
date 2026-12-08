package cachex

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		cmd  string
		want driver.Risk
		rule string
	}{
		{"GET k", driver.RiskRead, ""},
		{"hgetall user:1", driver.RiskRead, ""},
		{"SCAN 0 MATCH x* COUNT 100", driver.RiskRead, ""},
		{"CONFIG GET maxmemory", driver.RiskRead, ""},
		{"CLIENT LIST", driver.RiskRead, ""},
		{"XINFO STREAM events", driver.RiskRead, ""},
		{"CONFIG GET requirepass", driver.RiskRead, ""}, // a read; HideSecrets hides the value from agents
		// a read-only script cannot write, but it can loop and block the server
		{"EVAL_RO 'return 1' 0", driver.RiskDestructive, "redis-script-run"},
		{"evalsha_ro e0e1f9fabfc9d4800c877a703b823ac0578ff8db 0", driver.RiskDestructive, "redis-script-run"},
		{"FCALL_RO myfn 0", driver.RiskDestructive, "redis-script-run"},
		// REPLACE swaps the code behind functions the application calls
		{"FUNCTION LOAD REPLACE code", driver.RiskDestructive, "redis-scripts"},
		{"function load replace code", driver.RiskDestructive, "redis-scripts"},
		{"FUNCTION LOAD code", driver.RiskWrite, ""},
		{"FUNCTION DELETE lib", driver.RiskDestructive, "redis-scripts"},
		{"FUNCTION RESTORE payload REPLACE", driver.RiskDestructive, "redis-scripts"},
		{"FUNCTION LIST", driver.RiskRead, ""},
		{"SCRIPT LOAD code", driver.RiskWrite, ""},
		// module code komando cannot inspect: Triggers and Functions, RedisGears
		{"TFCALL lib.fn 0", driver.RiskDestructive, "redis-script-run"},
		{"tfcallasync lib.fn 1 k", driver.RiskDestructive, "redis-script-run"},
		{"RG.PYEXECUTE GB().run()", driver.RiskDestructive, "redis-script-run"},
		{"rg.trigger t1", driver.RiskDestructive, "redis-script-run"},
		{"RG.TRIGGERONKEY t1 k", driver.RiskDestructive, "redis-script-run"},
		{"RG.UNREGISTER 0000000000000000000000000000000000000000-1", driver.RiskDestructive, "redis-scripts"},
		{"TFUNCTION LOAD REPLACE code", driver.RiskDestructive, "redis-scripts"},
		{"TFUNCTION LOAD CONFIG {} REPLACE code", driver.RiskDestructive, "redis-scripts"},
		{"TFUNCTION LOAD code", driver.RiskWrite, ""},
		{"TFUNCTION DELETE lib", driver.RiskDestructive, "redis-scripts"},
		{"TFUNCTION LIST", driver.RiskRead, ""},
		{"FUNCTION LOAD", driver.RiskWrite, ""},
		{"FUNCTION LOAD REPLACE", driver.RiskWrite, ""}, // no code: the server refuses it
		{"FUNCTION LOAD replace", driver.RiskWrite, ""}, // "replace" is the code here
		{"SET k v", driver.RiskWrite, ""},
		{"DEL k", driver.RiskDestructive, "data-delete"},
		{"unlink a b", driver.RiskDestructive, "data-delete"},
		{"EXPIRE k 10", driver.RiskWrite, ""},
		{"EVAL 'return 1' 0", driver.RiskDestructive, "redis-script-run"},
		{"fcall myfn 0", driver.RiskDestructive, "redis-script-run"},
		{"CLIENT SETNAME x", driver.RiskWrite, ""},
		{"SOMEMODULE.CMD x", driver.RiskWrite, ""},
		{"FLUSHALL", driver.RiskDestructive, "redis-flush"},
		// cluster and Sentinel administration
		{"CLUSTER FLUSHSLOTS", driver.RiskDestructive, "redis-server-config"},
		{"cluster addslotsrange 0 8191", driver.RiskDestructive, "redis-server-config"},
		{"CLUSTER MEET 10.0.0.9 6379", driver.RiskDestructive, "redis-server-config"},
		{"CLUSTER REPLICATE 3c3a0c74aae0b56170ccb03a76b60cfe7dc1912e", driver.RiskDestructive, "redis-flush"},
		{"CLUSTER REPLICAS 3c3a0c74aae0b56170ccb03a76b60cfe7dc1912e", driver.RiskRead, ""},
		{"CLUSTER LINKS", driver.RiskRead, ""},
		{"SENTINEL GET-MASTER-ADDR-BY-NAME mymaster", driver.RiskRead, ""},
		{"SENTINEL MASTERS", driver.RiskRead, ""},
		{"SENTINEL CONFIG GET *", driver.RiskRead, ""},
		{"SENTINEL CONFIG SET resolve-hostnames yes", driver.RiskDestructive, "redis-server-config"},
		{"SENTINEL FAILOVER mymaster", driver.RiskDestructive, "redis-server-config"},
		{"sentinel remove mymaster", driver.RiskDestructive, "redis-server-config"},
		// RediSearch: DD deletes the indexed documents; the old FT.DROP too unless KEEPDOCS
		{"FT.DROPINDEX idx DD", driver.RiskDestructive, "data-delete"},
		{"FT.DROPINDEX idx", driver.RiskWrite, ""},
		{"FT.DROP idx", driver.RiskDestructive, "data-delete"},
		{"FT.DROP idx KEEPDOCS", driver.RiskWrite, ""},
		// an expiry time already past deletes the key at once
		{"SET k v EXAT 1", driver.RiskDestructive, "data-delete"},
		{"SET k v PXAT 1000", driver.RiskDestructive, "data-delete"},
		{"GETEX k EXAT 1", driver.RiskDestructive, "data-delete"},
		{"SET k v EXAT 99999999999", driver.RiskWrite, ""},
		{"SET k EXAT 1", driver.RiskWrite, ""}, // the value is EXAT: a syntax error at the server
		{"GETEX k EX 60", driver.RiskWrite, ""},
		{"flushdb async", driver.RiskDestructive, "redis-flush"},
		{"KEYS *", driver.RiskDestructive, "redis-blocking"},
		{"CONFIG SET maxmemory 1", driver.RiskDestructive, "redis-server-config"},
		{"CLIENT KILL ID 5", driver.RiskDestructive, "redis-kill"},
		{"SHUTDOWN NOSAVE", driver.RiskDestructive, "redis-kill"},
		{"ACL SETUSER eve on >pw", driver.RiskDestructive, "redis-acl"},
		{"SCRIPT FLUSH", driver.RiskDestructive, "redis-scripts"},
		{"REPLICAOF evil 6379", driver.RiskDestructive, "redis-server-config"},
		{"GETDEL k", driver.RiskDestructive, "data-delete"},
		{"RENAME a b", driver.RiskDestructive, "data-delete"},
		{"RENAMENX a b", driver.RiskWrite, ""},
		{"EXPIRE k 0", driver.RiskDestructive, "data-delete"},
		{"pexpire k -1", driver.RiskDestructive, "data-delete"},
		{"EXPIREAT k 1", driver.RiskDestructive, "data-delete"},
		{"EXPIREAT k 99999999999", driver.RiskWrite, ""},
		{"ACL LOG", driver.RiskRead, ""},
		{"ACL LOG RESET", driver.RiskWrite, ""},
		{"JSON.GET doc $", driver.RiskRead, ""},
		{"FT.SEARCH idx hello", driver.RiskRead, ""},
		{"TS.RANGE t - +", driver.RiskRead, ""},
		{"JSON.SET doc $ 1", driver.RiskWrite, ""},
	}
	for _, c := range cases {
		v := Classify(strings.Fields(c.cmd))
		if v.Risk != c.want {
			t.Errorf("%s: %s, want %s", c.cmd, v.Risk, c.want)
		}
		if c.rule != "" && (len(v.RuleIDs) != 1 || v.RuleIDs[0] != c.rule) {
			t.Errorf("%s: rules %v, want %s", c.cmd, v.RuleIDs, c.rule)
		}
	}
}

func TestReply(t *testing.T) {
	got := reply([]any{"a", string([]byte{0, 255}), int64(3), map[any]any{"k": "v"}})
	l := got.([]any)
	if l[0] != "a" || l[2] != int64(3) {
		t.Errorf("reply: %v", got)
	}
	if m, ok := l[1].(map[string]string); !ok || m["base64"] != "AP8=" {
		t.Errorf("binary not base64: %v", l[1])
	}
	if m := l[3].(map[string]any); m["k"] != "v" {
		t.Errorf("map: %v", l[3])
	}
}

// A TLS failure gets a hint about TLS, not about reachability.
func TestConnectErrTLS(t *testing.T) {
	tg := driver.Target{Kind: driver.Kind{Name: "redis"}, Address: "cache:6380", Secure: true}
	for msg, want := range map[string]string{
		"tls: failed to verify certificate: x509: certificate signed by unknown authority": "could not be checked",
		"tls: first record does not look like a TLS handshake":                             "does not speak TLS",
	} {
		var oe *out.Error
		if err := connectErr(tg, errors.New(msg)); !errors.As(err, &oe) || !strings.Contains(oe.Hint, want) {
			t.Errorf("%s: %v", msg, err)
		}
	}
}

// A command given as one argument splits like a redis-cli line.
func TestSplitCommand(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want []string
	}{
		{[]string{"GET", "foo"}, []string{"GET", "foo"}},
		{[]string{"get foo"}, []string{"get", "foo"}},
		{[]string{`SET "a b" 'it''s'`}, []string{"SET", "a b", "its"}},
		{[]string{`SET k "x\ny\x41\"q"`}, []string{"SET", "k", "x\nyA\"q"}},
		{[]string{`SET k 'a\'b\n'`}, []string{"SET", "k", `a'b\n`}},
		{[]string{"PING"}, []string{"PING"}},
	} {
		got, err := SplitCommand(c.in)
		if err != nil || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q: %q %v", c.in, got, err)
		}
	}
	if _, err := SplitCommand([]string{`GET "foo`}); err == nil {
		t.Error("unbalanced quote accepted")
	}
}

// cache run waits for one reply: XREAD is a read, and commands that
// stream without end are refused.
func TestOneReply(t *testing.T) {
	if v := Classify(strings.Fields("XREAD COUNT 1 STREAMS s 0")); v.Risk != driver.RiskRead {
		t.Errorf("XREAD: %v", v.Risk)
	}
	for _, c := range []string{"MONITOR", "subscribe ch", "PSUBSCRIBE a*", "XREAD BLOCK 0 STREAMS s $", "XREADGROUP GROUP g c block 10 STREAMS s >"} {
		var e *out.Error
		if err := OneReply(strings.Fields(c)); !errors.As(err, &e) || e.Code != "NOT_SUPPORTED" {
			t.Errorf("%s: %v", c, err)
		}
	}
	for _, c := range []string{"GET k", "XREAD COUNT 1 STREAMS s 0", "XREAD STREAMS block 0", "PUBLISH ch hi"} {
		if err := OneReply(strings.Fields(c)); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
}

// For an AI agent every raw command asks a person unless its reply holds
// no stored data: a named read of sizes and state, or a named write that
// answers only OK, a count or an ID. So a read or a write added later, and
// a write that also returns the value (GETEX, SET ... GET, a pop), ask.
func TestRepliesWithData(t *testing.T) {
	for _, c := range []struct {
		kind string
		cmd  string
		want bool
	}{
		// reads of values
		{"redis", "GET k", true}, {"redis", "MGET a b", true}, {"redis", "SCAN 0", true},
		{"redis", "HGETALL h", true}, {"redis", "DUMP k", true}, {"redis", "GETBIT k 1", true},
		{"redis", "LCS a b", true}, {"redis", "SORT_RO l", true}, {"redis", "SLOWLOG GET", true},
		{"redis", "XINFO STREAM s FULL", true}, {"redis", "GEOPOS g m", true}, {"redis", "CLIENT LIST", true},
		{"redis", "CONFIG GET maxmemory", true}, {"redis", "RANDOMKEY", true}, {"redis", "HKEYS h", true},
		{"redis", "CLUSTER GETKEYSINSLOT 1 10", true}, {"redis", "FUNCTION DUMP", true}, {"redis", "ACL LOG", true},
		// writes whose reply holds stored data
		{"redis", "GETEX k", true}, {"redis", "GETEX k PERSIST", true}, {"redis", "GETSET k v", true},
		{"redis", "SET k v GET", true}, {"redis", "BITFIELD k GET u8 0", true}, {"redis", "SORT l GET *", true},
		{"redis", "LPOP l", true}, {"redis", "LMOVE a b LEFT RIGHT", true}, {"redis", "SPOP s", true},
		{"redis", "ZPOPMIN z", true}, {"redis", "XREADGROUP GROUP g c STREAMS s >", true},
		{"redis", "XCLAIM s g c 0 1-0", true}, {"redis", "HGETEX h FIELDS 1 f", true}, {"redis", "INCRBY k 0", true},
		{"redis", "ZADD z INCR 1 m", true}, {"redis", "SOMEFUTURECOMMAND k", true},
		// SET with a condition on the stored value answers whether the guess was right
		{"redis", "SET k v IFEQ guess", true}, {"redis", "SET k v IFNE guess", true},
		{"redis", "SET k v IFDEQ 0a1b", true}, {"redis", "SET k v IFDNE 0a1b", true}, {"redis", "SET k v ifeq guess", true},
		// a reply of 0 for a missing field, or the subscribers of a guessed channel
		{"redis", "HSTRLEN h f", true}, {"redis", "PUBLISH ch m", true}, {"redis", "SPUBLISH ch m", true},
		// writes whose count says whether a guessed member, field, value or ID was there
		{"redis", "SADD s m", true}, {"redis", "SREM s m", true}, {"redis", "SMOVE a b m", true},
		{"redis", "LREM l 0 v", true}, {"redis", "HSET h f v", true}, {"redis", "HSETNX h f v", true},
		{"redis", "HDEL h f", true}, {"redis", "ZADD z 1 m", true}, {"redis", "ZREM z m", true},
		{"redis", "ZREMRANGEBYSCORE z 5 5", true}, {"redis", "XDEL s 1-0", true}, {"redis", "PFADD p e", true},
		// reads of sizes and state
		{"redis", "PING", false}, {"redis", "INFO memory", false}, {"redis", "DBSIZE", false},
		{"redis", "TYPE k", false}, {"redis", "TTL k", false}, {"redis", "STRLEN k", false},
		{"redis", "MEMORY USAGE k", false}, {"redis", "OBJECT ENCODING k", false}, {"redis", "CLUSTER INFO", false},
		// writes that answer OK, a count or an ID
		{"redis", "SET k v", false}, {"redis", "SET k v EX 60", false}, {"redis", "DEL k", false},
		{"redis", "EXPIRE k 60", false}, {"redis", "PERSIST k", false}, {"redis", "LPUSH l a", false},
		{"redis", "XADD s * f v", false}, {"redis", "SETNX k v", false}, {"redis", "HMSET h f v", false},
		{"redis", "FLUSHALL", false}, {"redis", "FLUSHDB", false},
		// memcached
		{"memcached", "get k", true}, {"memcached", "gets k", true}, {"memcached", "mg k v", true},
		{"memcached", "mg k T30 v", true}, {"memcached", "gat 30 k", true}, {"memcached", "gats 30 k", true},
		{"memcached", "lru_crawler metadump all", true}, {"memcached", "stats cachedump 1 10", true},
		{"memcached", "stats detail dump", true}, {"memcached", "incr k 1", true},
		{"memcached", "stats conns", true}, {"memcached", "stats detail on", true}, {"memcached", "STATS CONNS", true},
		{"memcached", "stats somegroupaddedlater", true},
		{"memcached", "stats", false}, {"memcached", "stats slabs", false}, {"memcached", "stats items", false},
		{"memcached", "stats settings", false}, {"memcached", "version", false},
		{"memcached", "set k 0 0 1", false}, {"memcached", "delete k", false}, {"memcached", "touch k 30", false},
	} {
		if got := RepliesWithData(c.kind, strings.Fields(c.cmd)); got != c.want {
			t.Errorf("%s %q: replies with data %v, want %v", c.kind, c.cmd, got, c.want)
		}
	}
}
