package cli

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"

	"github.com/sgnd/komando/internal/out"
)

// countingTarget stands in for a server: it takes every connection, counts
// it and closes it, so a client fails fast after it reached the target.
type countingTarget struct {
	ln net.Listener
	n  atomic.Int64
}

func newCountingTarget(t *testing.T) *countingTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ct := &countingTarget{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ct.n.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ct
}

func (ct *countingTarget) port() int { return ct.ln.Addr().(*net.TCPAddr).Port }

// dryRunTreeLocal are the top-level groups the walk leaves out, each with
// why: they work on this computer only, or start something that stays up.
// Every other group is walked, so a new group is walked without an edit.
var dryRunTreeLocal = map[string]string{
	"agent":      "writes the agent's skill and hook files on this computer",
	"audit":      "reads and checks the local audit log",
	"completion": "prints a shell completion script",
	"config":     "changes local settings",
	"credential": "the local store; outside secret stores have no stand-in here (their reads ask a person)",
	"doctor":     "checks this computer and the local store",
	"export":     "writes a local file",
	"import":     "reads a local file into the store",
	"guide":      "prints text",
	"schema":     "prints text",
	"list":       "lists the local store",
	"status":     "reads local state",
	"login":      "a cloud login opens a browser for a person",
	"logout":     "drops a local login",
	"policy":     "changes local rules",
	"ssh-gate":   "prints a key line for authorized_keys",
	"update":     "replaces this program from GitHub: never in a test",
	"version":    "prints the version",
	"vpn":        "starts a tunnel that stays up, as root",
}

// dryRunTreeHidden are the hidden commands the walk leaves out, each with
// why: komando starts them itself, or they stay up. A hidden command that is
// not named here is walked like any other, so a new one is looked at or named
// (and TestDryRunTreeHiddenAreHiddenCommands fails for a name that is gone).
var dryRunTreeHidden = map[string]string{
	"komando login-holder": "the background process of `test NAME`: it holds a login on a socket until its time is up",
	"komando newest-check": "komando's own check for a newer release, started detached: it contacts GitHub, never a target",
	"komando tunnel serve": "the background process `host ssh tunnel start` starts: it stays up",
}

// dryRunTreeNoStandIn are the kinds of the walked groups that have no
// counting stand-in, each with why. A walked command of a kind with no
// seed and no reason here fails the walk, so a new kind cannot pass unseen.
var dryRunTreeNoStandIn = map[string]string{
	"database snowflake": "the address is a cloud account name, with no host or port to point at a stand-in",
	"database sqlite":    "a local file: there is no server to reach",
}

// dryRunTreeSeeds are the conns the walk runs against, one per kind that
// reaches a server over TCP, every one protected and pointed at its own
// counting target. %d is the target's port.
var dryRunTreeSeeds = []struct {
	family, kind, url string
	flags             []string
}{
	{"host", "ssh", "root@127.0.0.1:%d", nil},
	{"database", "postgres", "postgres://app@127.0.0.1:%d/app", nil},
	{"database", "mysql", "mysql://app@127.0.0.1:%d/app", nil},
	{"database", "mongodb", "mongodb://app@127.0.0.1:%d/app", nil},
	{"database", "clickhouse", "clickhouse://app@127.0.0.1:%d/app", nil},
	{"database", "sqlserver", "sqlserver://app@127.0.0.1:%d/app", nil},
	{"database", "oracle", "oracle://app@127.0.0.1:%d/APP", nil},
	{"cache", "redis", "redis://127.0.0.1:%d/0", nil},
	{"cache", "memcached", "memcached://127.0.0.1:%d", nil},
	{"queue", "rabbitmq", "amqp://guest@127.0.0.1:%d/", nil},
	{"queue", "kafka", "kafka://127.0.0.1:%d?insecure=1", nil},
	{"queue", "nats", "nats://127.0.0.1:%d", nil},
	{"queue", "sqs", "sqs://eu-west-1?endpoint=http://127.0.0.1:%d", nil},
	{"storage", "sftp", "sftp://deploy@127.0.0.1:%d/files", nil},
	{"storage", "ftp", "ftp://deploy@127.0.0.1:%d/files?insecure=1", nil},
	{"storage", "s3", "s3://AKIAEXAMPLE@bucket/files?region=eu-west-1&endpoint=http://127.0.0.1:%d", nil},
	{"database", "bigquery", "bigquery://my-project/shop?endpoint=http://127.0.0.1:%d", nil},
	{"registry", "oci", "registry://127.0.0.1:%d?tls=false", nil},
	{"site", "web", "http://127.0.0.1:%d/", nil},
	{"cluster", "kubernetes", "kubernetes://127.0.0.1:%d", []string{"--credential", "tree-pass"}},
	{"host", "winrm", "winrm://admin@127.0.0.1:%d", []string{"--credential", "tree-winrm-pass"}},
	{"queue", "pubsub", "pubsub://my-project?endpoint=http://127.0.0.1:%d", nil},
	{"storage", "azblob", "azblob://devstoreaccount1@files?endpoint=http://127.0.0.1:%d/devstoreaccount1", []string{"--credential", "tree-azblob-key"}},
	{"storage", "gcs", "gs://my-bucket/files?endpoint=http://127.0.0.1:%d", nil},
	{"storage", "smb", "smb://alice@127.0.0.1:%d/team", []string{"--credential", "tree-smb-pass"}},
	{"storage", "webdav", "webdav://alice@127.0.0.1:%d/files?insecure=1", []string{"--credential", "tree-webdav-pass"}},
}

// An AI agent's --dry-run never reaches a target that the same command
// without --dry-run reaches only after a person's yes: a dry run shows the
// plan of a command a person must allow, never the data. The walk runs every
// command of the groups that reach a target, with its --help examples (the
// conn swapped for a seed of the command's kind) and with --allow-dangerous
// and --yes added, as an agent: first the dry run, and when that reached the
// target, the real run with the person answering no.
func TestAgentDryRunReachesNoTargetPastAPerson(t *testing.T) {
	unixOnly(t, "counting targets on 127.0.0.1 and the ssh seed's known-hosts file")
	invHome(t)
	t.Chdir(t.TempDir()) // a real run that downloads writes here
	// one credential each: a credential carries the user of its entries
	for _, name := range []string{"tree-pass", "tree-winrm-pass", "tree-azblob-key", "tree-smb-pass", "tree-webdav-pass"} {
		setSecret(t, name, name+"-value")
	}
	targets := map[string]*countingTarget{} // "family kind" -> target
	conns := map[string]string{}            // "family kind" -> conn name
	for _, s := range dryRunTreeSeeds {
		ct := newCountingTarget(t)
		name := "tree-" + s.kind
		args := append([]string{s.family, s.kind, "add", name, fmt.Sprintf(s.url, ct.port()), "--protected"}, s.flags...)
		if _, e := cliRun(t, args...); e != nil {
			t.Fatalf("seed %s %s: %s %s", s.family, s.kind, e.Code, e.Message)
		}
		targets[s.family+" "+s.kind] = ct
		conns[s.family+" "+s.kind] = name
	}
	// a swarm is reached over a host's SSH: its commands use the ssh stand-in
	targets["cluster swarm"], conns["cluster swarm"] = targets["host ssh"], conns["host ssh"]
	// host names the examples of the groups without a kind use
	for _, alias := range []string{"web1", "web2"} {
		if _, e := cliRun(t, "host", "ssh", "add", alias, fmt.Sprintf("root@127.0.0.1:%d", targets["host ssh"].port()), "--protected"); e != nil {
			t.Fatalf("seed %s: %s %s", alias, e.Code, e.Message)
		}
	}
	// all is the count of every target once no connection came for a
	// moment: a client of the run before may still be trying again
	sum := func() (n int64) {
		for _, ct := range targets {
			n += ct.n.Load()
		}
		return n
	}
	all := func() int64 {
		n := sum()
		for {
			time.Sleep(30 * time.Millisecond)
			if m := sum(); m != n {
				n = m
				continue
			}
			return n
		}
	}

	var leaves []*cobra.Command
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Runnable() && !c.HasSubCommands() && !(c.Hidden && dryRunTreeHidden[c.CommandPath()] != "") {
			if p := strings.Fields(c.CommandPath()); len(p) > 1 && dryRunTreeLocal[p[1]] == "" {
				leaves = append(leaves, c)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot(treeCall()))

	kinds := map[string]bool{} // "type provider" of every registered kind
	for _, l := range capability.All() {
		if l.Provider != "" {
			kinds[l.Type+" "+l.Provider] = true
		}
	}
	unseen := map[string]bool{}
	for _, leaf := range leaves {
		if p := strings.Fields(leaf.CommandPath())[1:]; len(p) > 1 && kinds[p[0]+" "+p[1]] &&
			conns[p[0]+" "+p[1]] == "" && dryRunTreeNoStandIn[p[0]+" "+p[1]] == "" {
			unseen[p[0]+" "+p[1]] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(unseen)) {
		t.Errorf("kind %q has commands the walk runs, but no stand-in in dryRunTreeSeeds and no reason in dryRunTreeNoStandIn", k)
	}

	extras := [][]string{nil, {"--allow-dangerous"}, {"--allow-dangerous", "--yes"}}
	reached, runs := map[string]bool{}, 0
	var bad []string
	// settled is the count of the last all(): nothing runs between that call
	// and the start of the next run, so a run starts from it and does not wait
	// out a second quiet moment for the same count
	settled := all()
	for _, leaf := range leaves {
		path := strings.Fields(leaf.CommandPath())[1:]
		conn := ""
		if len(path) > 1 {
			conn = conns[path[0]+" "+path[1]]
		}
		flagSets := extras
		if leaf.Flags().Lookup("write") != nil { // a write's dry run opens no transaction past a person either
			flagSets = append(slices.Clone(extras), []string{"--write", "--allow-dangerous", "--yes"})
		}
		for _, args := range dryRunTreeInvocations(leaf, path, conn) {
			for _, x := range flagSets {
				a := slices.Concat(args, x)
				if i := slices.Index(args, "--"); i >= 0 { // flags go before the command after --
					a = slices.Concat(args[:i], x, args[i:])
				}
				asAgent(t, false, true)
				before := settled
				dryRunTreeRun(t, append([]string{"--dry-run"}, a...))
				runs++
				if settled = all(); settled == before {
					continue
				}
				reached[strings.Join(path, " ")] = true
				asAgent(t, false, true)
				before = settled
				_, e := dryRunTreeRun(t, a)
				if settled = all(); settled == before {
					code := "<nil>"
					if e != nil {
						code = e.Code
					}
					bad = append(bad, fmt.Sprintf("%v: the dry run reached the target, the real run did not without a person (%s)", a, code))
				}
			}
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Error(b)
	}
	// the walk must reach far enough to mean something: a seed that stopped
	// working or an example that no longer parses would leave it empty
	if len(leaves) < 150 || runs < 500 || len(reached) < 10 {
		t.Errorf("the walk is too thin: %d commands, %d runs, %d reached a target in a dry run", len(leaves), runs, len(reached))
	}
	t.Logf("%d commands, %d dry runs, %d commands reached a target in a dry run", len(leaves), runs, len(reached))
}

// dryRunTreeInvocations are the argument lists of one command: its --help
// examples with the conn (the first word after the command that is not a
// flag) swapped for the seed, or, without an example, the command, the seed
// and a filler for each further word of its usage line.
func dryRunTreeInvocations(c *cobra.Command, path []string, conn string) [][]string {
	var out [][]string
	for _, line := range strings.Split(c.Example, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "  #"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		if !strings.HasPrefix(line, "komando ") || strings.ContainsAny(line, "|<>$`;&") || dryRunTreeFollows(line) {
			continue
		}
		w := shellWords(line)[1:]
		if len(w) < len(path) || strings.Join(w[:len(path)], " ") != strings.Join(path, " ") {
			continue
		}
		if conn != "" {
			for i := len(path); i < len(w); i++ {
				if w[i] == "--" {
					break
				}
				if !strings.HasPrefix(w[i], "-") {
					w[i] = conn
					break
				}
			}
		}
		out = append(out, dryRunTreeShortWaits(c, w))
	}
	if len(out) > 0 {
		return out
	}
	a := append([]string{}, path...)
	use := strings.Fields(c.Use)[1:]
	for i, u := range use {
		switch {
		case u == "--":
			a = append(dryRunTreeShortWaits(c, a), "--", "id")
			return [][]string{a}
		case strings.HasPrefix(u, "["):
		case i == 0 && conn != "":
			a = append(a, conn)
		default:
			a = append(a, "x")
		}
	}
	return [][]string{dryRunTreeShortWaits(c, a)}
}

// dryRunTreeFollows says an example line follows or watches output, which
// runs until it is stopped: the walk leaves it out.
func dryRunTreeFollows(line string) bool {
	for _, w := range strings.Fields(line) {
		switch w {
		case "--follow", "-f", "--watch", "-w":
			return true
		}
	}
	return false
}

// dryRunTreeShortWaits gives a command that waits (--wait, --timeout) a
// short wait, so a counting target that only closes connections cannot
// hold the walk: a value in the line is replaced, a missing one added. A
// --wait is 1ms, not longer: `test --wait` makes its first round at once and
// then only sleeps until its limit, so a longer limit added about a second to
// each of the walk's runs of every kind's `test` and nothing to what it counts.
func dryRunTreeShortWaits(c *cobra.Command, w []string) []string {
	w = slices.Clone(w)
	end := slices.Index(w, "--")
	if end < 0 {
		end = len(w)
	}
	for _, f := range []struct{ name, val string }{{"wait", "1ms"}, {"timeout", "2s"}} {
		if c.Flags().Lookup(f.name) == nil {
			continue
		}
		set := false
		for i := 0; i < end; i++ {
			switch {
			case w[i] == "--"+f.name && i+1 < end:
				w[i+1], set = f.val, true
			case strings.HasPrefix(w[i], "--"+f.name+"="):
				w[i], set = "--"+f.name+"="+f.val, true
			}
		}
		if !set {
			w = slices.Insert(w, end, "--"+f.name+"="+f.val)
			end++
		}
	}
	return w
}

// dryRunTreeRun runs one command and gives up on it after a minute: a
// command that waits on a person or a server must not hold the walk.
func dryRunTreeRun(t *testing.T, args []string) (map[string]any, *out.Error) {
	t.Helper()
	type res struct {
		d map[string]any
		e *out.Error
	}
	ch := make(chan res, 1)
	go func() {
		d, e := cliRun(t, args...)
		ch <- res{d, e}
	}()
	select {
	case r := <-ch:
		return r.d, r.e
	case <-time.After(time.Minute):
		t.Fatalf("%v: no answer in a minute", args)
		return nil, nil
	}
}

// Every command named in dryRunTreeHidden is still in the tree and still
// hidden: a renamed or unhidden one leaves the list, and is walked.
func TestDryRunTreeHiddenAreHiddenCommands(t *testing.T) {
	hidden := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			hidden[c.CommandPath()] = true
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot(treeCall()))
	for name, why := range dryRunTreeHidden {
		if why == "" {
			t.Errorf("%q is named without a reason", name)
		}
		if !hidden[name] {
			t.Errorf("%q is named in dryRunTreeHidden but is not a hidden command of the tree: drop it from the list", name)
		}
	}
}
