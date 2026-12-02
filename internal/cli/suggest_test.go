package cli

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
)

// TestUnknownCommandWords: an unknown word gets a foreign word's komando
// command first, else the nearest names by S-5.17's distance (1 for a word
// of 4 letters or fewer, 2 for a longer one), at most two; the hint names a
// command only when there is exactly one (C-E11).
func TestUnknownCommandWords(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	for word, want := range map[string]string{
		"ps": "host ssh exec SERVER --read-only -- docker ps", "docker": "host ssh exec SERVER -- docker ...", "get": "list", "kubectl": "cluster kubernetes raw NAME -- ...", "psql": "database postgres query NAME",
		"mysql": "database mysql query NAME", "apt": "host ssh exec SERVER -- apt", "yum": "host ssh exec SERVER -- yum", "systemctl": "host ssh exec SERVER -- systemctl",
		"exec": "host ssh exec SERVER -- ...",
	} {
		e := unknownCommandErr(tcl, root, word, nil)
		if e.Suggestion != want || e.Hint != "run `komando "+want+"` instead" || e.Code != "USAGE" {
			t.Errorf("%s: %+v", word, e)
		}
	}
	if e := unknownCommandErr(tcl, root, "delete", []string{"web1"}); e.Suggestion != "host ssh remove web1" {
		t.Errorf("delete web1: %+v", e)
	}
	// a saved name: the entry's own remove
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.0.0.9/app")
	if e := unknownCommandErr(tcl, root, "delete", []string{"pg"}); e.Suggestion != "database postgres remove pg" {
		t.Errorf("delete pg: %+v", e)
	}
	// a short word: distance 1 only, so `ps` never matched cp, db
	// and vpn, nor `lst` fs and host
	if got := nearWords("lst", commandNames(root)); !slices.Equal(got, []string{"list"}) {
		t.Errorf("lst: %v", got)
	}
	if got := nearWords("zzzz", commandNames(root)); len(got) != 0 {
		t.Errorf("zzzz: %v", got)
	}
	if got := nearWords("stauts", commandNames(root)); !slices.Equal(got, []string{"status"}) {
		t.Errorf("stauts: %v", got)
	}
	// two near names: both in the message, no command in the hint
	if got := nearWords("cash", []string{"cache", "cast", "cask"}); len(got) != 2 {
		t.Errorf("at most two: %v", got)
	}
	e := unknownCommandErr(tcl, root, "gruop", nil)
	if e.Suggestion != "group" {
		t.Errorf("gruop: %+v", e)
	}
}

// TestSwappedLine: the suggested word replaces the wrong one, also inside
// a list or after =, never after --; the words after -- are not repeated
// (they may hold a password: audit A1).
// C686 F6: the leaf is found by its command id when a command word on the way
// is an alias, with or without a global flag between the words. No command of
// the real tree has an alias on the way to a secret's value any more (train A
// removed the vault and secrets words), so the tree here is a small one.
func TestSwappedLineThroughAnAlias(t *testing.T) {
	saved := commandTree
	t.Cleanup(func() { commandTree = saved })
	commandTree = func([]string) *cobra.Command {
		root := &cobra.Command{Use: "komando"}
		root.PersistentFlags().StringP("output", "o", "", "")
		cred := &cobra.Command{Use: "credential", Aliases: []string{"vault"}}
		pw := &cobra.Command{Use: "password"}
		pw.AddCommand(&cobra.Command{Use: "add NAME", Run: func(*cobra.Command, []string) {}})
		cred.AddCommand(pw)
		root.AddCommand(cred)
		return root
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"vault", "password", "ad", "db-pass", "hunter22"}, "komando vault password add NAME"},
		{[]string{"vault", "-o", "json", "password", "ad", "db-pass", "hunter22"}, "komando vault -o json password add NAME"},
	} {
		if got, ok := swappedLine(c.args, "ad", "add"); !ok || got != c.want {
			t.Errorf("%v: %q, want %q", c.args, got, c.want)
		}
	}
}

func TestSwappedLine(t *testing.T) {
	for _, c := range []struct {
		args        []string
		wrong, want string
	}{
		{[]string{"host", "ssh", "exce", "web1", "--", "mysql", "-pS3cret"}, "exce", "komando host ssh exec web1 -- …"},
		{[]string{"host", "ssh", "exec", "web1", "--via", "bast,wbe1"}, "wbe1", "komando host ssh exec web1 --via bast,web1"},
		{[]string{"host", "ssh", "exec", "--limt=5", "web1"}, "--limt", "komando host ssh exec --limit=5 web1"},
		// T4: a leaf that reads a secret's value: no argument is repeated (the
		// value may come first)
		{[]string{"-o", "json", "credentail", "password", "add", "db-pass", "hunter22"}, "credentail", "komando -o json credential password add NAME"},
		{[]string{"credential", "password", "ad", "hunter22", "db-pass"}, "ad", "komando credential password add NAME"},
		// C686 F6: the leaf is found by its command id, also with a global
		// flag between the command words (through an alias: see
		// TestSwappedLineThroughAnAlias)
		{[]string{"credential", "-o", "json", "password", "ad", "db-pass", "hunter22"}, "ad", "komando credential -o json password add NAME"},
	} {
		right := map[string]string{"exce": "exec", "wbe1": "web1", "--limt": "--limit", "credentail": "credential", "ad": "add", "chek": "check"}[c.wrong]
		if got, ok := swappedLine(c.args, c.wrong, right); !ok || got != c.want {
			t.Errorf("%v: %q", c.args, got)
		}
	}
	if _, ok := swappedLine([]string{"host", "ssh", "exec", "web1", "--", "exce"}, "exce", "exec"); ok {
		t.Error("a word after -- was swapped")
	}
	// C686 L3: a walk that cannot place a word (here a flag it does not know
	// takes the next command word as its value) gives no line at all while a
	// command below where it stopped reads a secret's value
	for _, args := range [][]string{
		{"credential", "password", "--bogus", "ad", "db-pass", "hunter22"},
	} {
		wrong := args[len(args)-3]
		right := map[string]string{"ad": "add"}[wrong]
		if got, ok := swappedLine(args, wrong, right); ok || strings.Contains(got, "hunter22") {
			t.Errorf("%v: a line %q from a walk that stopped above a secret's command", args, got)
		}
	}
}

// Every command a foreign word suggests exists: its words (up to the first
// placeholder, flag or "...") walk down the command tree to one command.
// A command that is renamed or removed fails here, not in a person's shell.
func TestForeignWordsSuggestRunnableCommands(t *testing.T) {
	root := newRoot(tcl)
	for word, sug := range foreignWords {
		var path []string
		for _, w := range strings.Fields(sug) {
			if w == "--" || w == "..." || strings.HasPrefix(w, "-") || w != strings.ToLower(w) {
				break
			}
			path = append(path, w)
		}
		c, rest, err := root.Find(path)
		if err != nil || c == root || len(rest) != 0 || !(c.Runnable() || c.HasSubCommands()) {
			t.Errorf("%s suggests %q, which is no komando command (found %q, left over %v, %v)", word, sug, c.CommandPath(), rest, err)
		}
	}
}

// foreignPlaceholder says whether a word of a replacement line is a
// placeholder or ends the command's own words (SERVER, NAME, --, a flag).
func foreignPlaceholder(w string) bool {
	return strings.HasPrefix(w, "-") || w == strings.ToUpper(w)
}

// removedNoReplacement are the removed top-level names that have no command
// to name: the help topics (`--help` and the guide are the help now) and the
// certificate check (moved to paid monitoring).
var removedNoReplacement = []string{"cert", "environment", "exit-codes", "help", "output", "safety"}

// TestUnknownWordTable walks foreignWords, the one table of words that are no
// command and the komando command that does the job (v0.20.0 agent e2e: 14
// removed or renamed names answered "see komando --help" and nothing else).
// Each word is no command or alias of the tree (the table is a hint, never a
// second spelling), answers USAGE with exit 2 and the replacement as
// error.suggestion and in the hint, and the replacement names commands that
// exist. Every removed top-level name and every name the e2e tried has a row,
// but the ones in removedNoReplacement.
func TestUnknownWordTable(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	for _, word := range slices.Sorted(maps.Keys(foreignWords)) {
		use := foreignWords[word]
		if c, args, err := root.Find([]string{word}); err == nil && c != root && len(args) == 0 {
			t.Errorf("%q is a command (or an alias of %s): it needs no row in foreignWords", word, c.CommandPath())
		}
		e := unknownCommandErr(tcl, root, word, nil)
		if e.Code != "USAGE" || e.Exit != out.ExitUsage || e.Suggestion != use || e.Hint != "run `komando "+use+"` instead" {
			t.Errorf("%s: code %s exit %d suggestion %q hint %q, want USAGE, exit 2 and %q", word, e.Code, e.Exit, e.Suggestion, e.Hint, use)
		}
		var path []string
		for _, w := range strings.Fields(use) {
			if foreignPlaceholder(w) {
				break
			}
			path = append(path, w)
		}
		if c, rest, err := root.Find(path); err != nil || c == root || (len(rest) != 0 && c.HasSubCommands()) {
			t.Errorf("%s: the replacement %q names no command (found %v, left %v, %v)", word, use, c, rest, err)
		}
	}
	for _, word := range []string{"upload", "download", "fs", "db", "job", "secret", "postgres", "s3", "k8s", "kafka", "rabbitmq", "swarm", "sftp", "shell"} {
		if _, ok := foreignWords[word]; !ok {
			t.Errorf("%q is a name the v0.20.0 e2e tried: it needs a row in foreignWords", word)
		}
	}
	for _, id := range removedIDs {
		if strings.Contains(id, ".") || slices.Contains(removedNoReplacement, id) {
			continue
		}
		if _, ok := foreignWords[id]; !ok {
			t.Errorf("the removed command %q has no row in foreignWords (or add it to removedNoReplacement)", id)
		}
	}
	for _, id := range removedNoReplacement {
		if _, ok := foreignWords[id]; ok {
			t.Errorf("%q is in removedNoReplacement and has a row", id)
		}
	}
}

// TestUnknownWordOfAProvider: the type word `redis` is an alias of cache, so
// `komando redis raw c1 -- PING` reaches cache with a word that only cache
// redis has. The error names the command; it guesses nothing when two
// providers have the word and no typed word picks one.
func TestUnknownWordOfAProvider(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	saved := tcl.args
	t.Cleanup(func() { tcl.args = saved })
	find := func(path ...string) *cobra.Command {
		c, _, err := root.Find(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, c := range []struct {
		args []string
		cmd  []string
		word string
		want string
	}{
		{[]string{"komando", "redis", "raw", "c1", "--", "PING"}, []string{"cache"}, "raw", "cache redis raw"},
		{[]string{"komando", "memcached", "raw", "c1", "--", "stats"}, []string{"cache"}, "raw", "cache memcached raw"},
		{[]string{"komando", "cache", "raw", "c1"}, []string{"cache"}, "raw", ""},
		{[]string{"komando", "cluster", "raw", "k1"}, []string{"cluster"}, "raw", ""},
		{[]string{"komando", "registry", "image", "list"}, []string{"registry"}, "image", "registry oci image"},
	} {
		tcl.args = c.args
		e := unknownCommandErr(tcl, find(c.cmd...), c.word, nil)
		if e.Code != "USAGE" || e.Exit != out.ExitUsage || e.Suggestion != c.want {
			t.Errorf("%v: code %s exit %d suggestion %q, want USAGE, exit 2 and %q", c.args, e.Code, e.Exit, e.Suggestion, c.want)
		}
		if c.want != "" && e.Hint != "run `komando "+c.want+"` instead" {
			t.Errorf("%v: hint %q", c.args, e.Hint)
		}
	}
}
