package cli

import (
	"fmt"
	"slices"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// gateReadFlags are the flags the ssh gate reads to tell a read from a
// change (gateReadForm, gateSavesHere, gateSetDefault).
var gateReadFlags = []string{"read-only", "write", "analyze", "refresh", "to", "set-default"}

// Every hidden flag spelling shares the value of the flag it stands for,
// and the ssh gate gives the same answer for every spelling of each flag
// it reads (S-5.18).
func TestStandardAliasSpelling(t *testing.T) {
	hidden := 0
	for _, c := range allCommands(newRoot(tcl)) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			a := f.Annotations[flagAliasOf]
			if a == nil {
				return
			}
			hidden++
			now := c.Flags().Lookup(a[0])
			switch {
			case !f.Hidden:
				t.Errorf("%s --%s: a flag spelling is hidden", c.CommandPath(), f.Name)
			case now == nil:
				t.Errorf("%s --%s: stands for --%s, which is no flag", c.CommandPath(), f.Name, a[0])
			case now.Value != f.Value && !wrapsValue(f.Value, now.Value):
				t.Errorf("%s --%s: does not share the value of --%s", c.CommandPath(), f.Name, a[0])
			}
		})
	}
	if hidden == 0 {
		t.Error("no hidden spelling in the tree: this test checked nothing")
	}
	// No gate-read flag has a hidden spelling of its own today, so each gets
	// a made-up one, once per safety key and flag (the providers of a type
	// share the gate's entry); real spellings are checked wherever they are.
	checked := map[string]bool{}
	for _, c := range allCommands(newRoot(tcl)) {
		id := cmdID(c)
		_, read := gateReadForm[cmdKeys[id]]
		_, saves := gateSavesHere[cmdKeys[id]]
		_, change := gateOnServers[cmdKeys[id]]
		if !read && !saves && !change {
			continue
		}
		for _, flag := range gateReadFlags {
			if c.Flags().Lookup(flag) == nil {
				continue
			}
			once := fmt.Sprint(cmdKeys[id], flag)
			if checked[once] && len(flagSpellings(c, flag)) == 1 {
				continue
			}
			checked[once] = true
			want := spellingAnswer(t, id, "--"+flag, "")
			for _, sp := range flagSpellings(c, flag)[1:] {
				if got := spellingAnswer(t, id, "--"+sp, ""); got != want {
					t.Errorf("%s --%s: the gate says %q, for --%s %q", id, sp, got, flag, want)
				}
			}
			if got := spellingAnswer(t, id, "--"+flag, "made-up-spelling"); got != want {
				t.Errorf("%s with a new spelling of --%s: the gate says %q, want %q", id, flag, got, want)
			}
		}
	}
	if len(checked) == 0 {
		t.Error("no command has a flag the gate reads: this test checked nothing")
	}
}

// wrapsValue reports whether v sets base itself after a check of its own
// (cluster -n, which refuses a number first): the same variable.
func wrapsValue(v, base pflag.Value) bool {
	w, ok := v.(interface{ wraps() pflag.Value })
	return ok && w.wraps() == base
}

// spellingAnswer is the code a read-only gate key gets for command id given
// flag (and value), from a fresh tree; extra adds a spelling first.
func spellingAnswer(t *testing.T, id, flag, alias string, words ...string) string {
	t.Helper()
	saved := saveFlags(tcl)
	clearFlags(tcl)
	defer saved.restore()
	var c *cobra.Command
	for _, x := range allCommands(newRoot(tcl)) {
		if cmdID(x) == id {
			c = x
		}
	}
	if alias != "" && flag != "" {
		flagAlias(c, alias, flag[2:])
		flag = "--" + alias
	}
	var args []string
	if flag != "" {
		args = append(args, flag)
		if f := c.Flags().Lookup(flag[2:]); f != nil && f.NoOptDefVal == "" {
			args = append(args, "x")
		}
	}
	args = append(args, words...)
	if err := c.ParseFlags(args); err != nil {
		t.Fatalf("%s %v: %v", id, args, err)
	}
	if _, e := gateRule(c, id, gateKey{readOnly: true, network: true}); e != nil {
		return e.Code
	}
	return ""
}

// A new hidden spelling of a gate-read flag is refused by a read-only key
// as the flag itself is: database query --write under another name.
func TestAliasSpellingReachesGate(t *testing.T) {
	for _, c := range []struct{ id, flag string }{
		{"database.postgres.query", "--write"}, {"cache.redis.raw", "--write"},
		{"cluster.kubernetes.raw", "--write"},
	} {
		if got := spellingAnswer(t, c.id, c.flag, "old-spelling"); got != "SSH_GATE_READ_ONLY" {
			t.Errorf("%s under a hidden spelling of %s: %q, want SSH_GATE_READ_ONLY", c.id, c.flag, got)
		}
		if got := spellingAnswer(t, c.id, c.flag, ""); got != "SSH_GATE_READ_ONLY" {
			t.Errorf("%s %s: %q", c.id, c.flag, got)
		}
	}
	// --read-only under another spelling still says the command only reads: on a
	// server in the list the gate lets it through; a spelling it did not know
	// would give the read-only refusal, as no spelling does
	gateInventory(t)
	if got := spellingAnswer(t, "host.ssh.exec", "", "", "web", "uptime"); got != "SSH_GATE_READ_ONLY" {
		t.Errorf("exec with no --read-only: %q, want SSH_GATE_READ_ONLY", got)
	}
	for _, alias := range []string{"", "only-reads"} {
		if got := spellingAnswer(t, "host.ssh.exec", "--read-only", alias, "web", "uptime"); got != "" {
			t.Errorf("exec --read-only (spelled %q) on a server in the list: %q, want it let through", alias, got)
		}
	}
}

// A hidden spelling shares the flag's value, and flagChanged and
// flagSpellings see it.
func TestFlagAliasSharesValue(t *testing.T) {
	var v bool
	c := &cobra.Command{Use: "y"}
	c.Flags().BoolVar(&v, "refresh", false, "")
	flagAlias(c, "renew", "refresh")
	if err := c.ParseFlags([]string{"--renew"}); err != nil || !v || !flagChanged(c, "refresh") {
		t.Fatalf("parse: %v %v", err, v)
	}
	if got := flagSpellings(c, "refresh"); !slices.Equal(got, []string{"refresh", "renew"}) {
		t.Errorf("spellings %v", got)
	}
}

// flagAlias adds synonym as a hidden spelling of c's local flag now, sharing
// its value. It panics when now is not a flag of c: that is a bug in
// komando, found by every test that builds the command tree.
func flagAlias(c *cobra.Command, synonym, now string) {
	f := c.Flags().Lookup(now)
	if f == nil {
		panic("flagAlias: " + c.CommandPath() + " has no --" + now)
	}
	a := &pflag.Flag{Name: synonym, Usage: "same as --" + now, Value: f.Value, DefValue: f.DefValue,
		NoOptDefVal: f.NoOptDefVal, Hidden: true, Annotations: map[string][]string{flagAliasOf: {now}}}
	c.Flags().AddFlag(a)
}
