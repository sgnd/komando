package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
)

// TestConventions checks the naming rules of docs/design/command-standard.md on every
// command, so a new command cannot drift from them.
func TestConventions(t *testing.T) {
	// one meaning per short flag: TestStandardShorthands (shorthand_test.go)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		path := c.CommandPath()
		if slices.Contains([]string{"remove", "delete", "del"}, c.Name()) && !providerIDs[cmdID(c)] { // a leaf of the table names its verb remove (v2.7)
			t.Errorf("%s: name it rm (remove, delete and del are aliases)", path)
		}
		if c.Name() == "rm" && !slices.Equal(c.Aliases, rmAliases) {
			t.Errorf("%s: aliases %v, want %v", path, c.Aliases, rmAliases)
		}
		if other, ok := map[string]string{"list": "ls", "ls": "list"}[c.Name()]; ok {
			if !slices.Contains(c.Aliases, other) {
				t.Errorf("%s: aliases %v, want %s too", path, c.Aliases, other)
			}
			if sib, _, err := c.Parent().Find([]string{other}); err == nil && sib != c && sib != c.Parent() {
				t.Errorf("%s: %s is another command here", path, other)
			}
		}
		// every command people run shows one real example (ux.md, section 10)
		if c.Runnable() && !c.HasSubCommands() && !c.Hidden && c.Example == "" && c.Name() != "help" && c.Parent().Name() != "completion" {
			t.Errorf("%s: no example; set Example or add one to examples (help_examples.go)", path)
		}
		if _, ok := examples[path]; ok && c.Annotations[exampleFromTable] == "" {
			t.Errorf("%s: has its own Example; remove it from help_examples.go", path)
		}
		// command lists fit 80 columns: `komando --help` puts a top-level
		// Short at column 15, a sub-command's a little further right
		if limit := map[bool]int{true: 64, false: 72}[c.Parent() == c.Root()]; len(c.Short) > limit {
			t.Errorf("%s: Short is %d characters, over %d; move the detail to Long", path, len(c.Short), limit)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot(tcl))
}

// genericText are the change commands whose -o text still comes from the
// generic renderer (S-9.7). The list may only shrink: give the command a
// Text method of its own (changeText for one record), then drop it here.
var genericText = []string{}

// S-9.7: every change command that works on komando's own list has its own
// text. Each runs here in -o text (dry runs where a person's yes is
// needed); one that falls back to the generic renderer fails, unless it is
// in genericText.
func TestChangeCommandsOwnText(t *testing.T) {
	invHome(t)
	used := map[string]string{}
	var line string
	out.OnGenericText = func(c string) { used[c] = line }
	defer func() { out.OnGenericText = nil }()
	setSecret(t, "s1", "x")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	pub := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(pub, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{
		{"host", "ssh", "add", "web1", "u@10.0.0.1"}, {"host", "ssh", "edit", "web1", "--port", "2222"}, {"host", "ssh", "rename", "web1", "web2"},
		{"database", "postgres", "add", "app-db", "postgres://app@10.0.0.9/app"}, {"database", "postgres", "edit", "app-db", "--notes", "x"}, {"database", "postgres", "rename", "app-db", "db2"},
		{"vpn", "socks", "add", "office", "--proxy-address", "10.0.0.1:1080"}, {"vpn", "socks", "edit", "office", "--notes", "x"}, {"vpn", "socks", "rename", "office", "off2"},
		{"group", "create", "g1", "web2"}, {"group", "rename", "g1", "g2"}, {"group", "remove", "g2", "web2"},
		{"credential", "key", "create", "k1"}, {"credential", "key", "add", "k3", pub}, {"credential", "key", "rename", "k1", "k2"},
		{"credential", "password", "add", "s4", "--from-env", "PATH"}, {"credential", "password", "rename", "s1", "s2"}, {"credential", "password", "add", "s3", "--from-env", "PATH"},
		{"snippet", "create", "r1", "uptime", "--read-only"}, {"snippet", "remove", "r1"}, {"policy", "create", "foo bar"},
		{"config", "set", "default_timeout", "5m"}, {"database", "postgres", "rename", "db2", "db3"}, {"--dry-run", "host", "ssh", "trust", "web2"},
		{"--dry-run", "export", "--to", filepath.Join(t.TempDir(), "x.json")}, {"--dry-run", "credential", "password", "remove", "s3"},
		{"host", "ssh", "tunnel", "stop", "--all"}, {"host", "ssh", "remove", "web2"}, {"database", "postgres", "remove", "db3"},
		{"vpn", "socks", "remove", "off2"}, {"credential", "key", "remove", "k2"},
	} {
		line = strings.Join(a, " ")
		if _, err := textRun(t, a...); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
	allowCheck(t, "S-9.7 (the generic renderer)", used, genericText)
}
