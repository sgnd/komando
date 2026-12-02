package cli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// recipeInventory is web elsewhere and the recipes the refusal tests run:
// plain-df reads but is not marked read-only, ro-df is, and ro-rm is
// marked read-only though its command writes (a store edited by hand).
func recipeInventory(t *testing.T) {
	t.Helper()
	invHome(t)
	gateStubInterfaces(t)
	err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["web"] = &store.Host{Name: "web", Address: "203.0.113.5", User: "u"}
		st.Snippets["plain-df"] = &store.Snippet{Name: "plain-df", Command: "df -h"}
		st.Snippets["ro-df"] = &store.Snippet{Name: "ro-df", Command: "df -h", ReadOnly: true}
		st.Snippets["ro-rm"] = &store.Snippet{Name: "ro-rm", Command: "rm -rf /tmp/x", ReadOnly: true}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSSHGateRefusals pins which commands a key may run, one rule per
// case, each refusal by its code and the words of its reason.
func TestSSHGateRefusals(t *testing.T) {
	t.Run("parse", func(t *testing.T) {
		for _, c := range []struct{ rule, line, code, says string }{
			{"another program is named in the refusal", "ls -la", "SSH_GATE_REFUSED", `"ls" is not komando`},
			{"another program after KOMANDO_AGENT is named", "KOMANDO_AGENT=x ls", "SSH_GATE_REFUSED", `"ls" is not komando`},
			{"a line of only a line join is no command", "\\\n", "SSH_GATE_REFUSED", `"" is not komando`},
		} {
			_, e := parseGate(c.line)
			if e == nil || e.Code != c.code || !strings.Contains(e.Message, c.says) {
				t.Errorf("%s: %+v, want %s saying %s", c.rule, e, c.code, c.says)
			}
		}
	})
	t.Run("words", func(t *testing.T) {
		// a backslash and a line break inside double quotes join the line,
		// as in a shell: the gate checks the words komando runs
		if got, err := gateWords("komando x \"a\\\nb\""); err != nil || !slices.Equal(got, []string{"komando", "x", "ab"}) {
			t.Errorf("a line join in double quotes: %q %v", got, err)
		}
	})
	t.Run("completion helper", func(t *testing.T) {
		for _, args := range [][]string{{"__complete", "list", ""}, {"__completeNoDesc", "list", ""}} {
			_, _, e := gateCheck(args, fullKey)
			if e == nil || e.Code != "SSH_GATE_REFUSED" || !strings.Contains(e.Message, "the shell's completion helper, not for a key") {
				t.Errorf("%q: %+v", args, e)
			}
		}
	})
	t.Run("recipes", func(t *testing.T) {
		recipeInventory(t)
		for _, c := range []struct {
			rule, line string
			key        gateKey
			code, says string
		}{
			{"a recipe not marked read-only is refused for a read key, also when it reads", "snippet exec plain-df web", netReadKey, "SSH_GATE_READ_ONLY", "the snippet plain-df is not marked read-only"},
			{"a read-only recipe that reads runs", "snippet exec ro-df web", netReadKey, "", ""},
			{"a read-only recipe whose command writes is refused", "snippet exec ro-rm web", netReadKey, "SSH_GATE_READ_ONLY", "the snippet's command may write"},
			{"a recipe that does not exist is left to the run, which finds none", "snippet exec nosuch web", netReadKey, "", ""},
			// the run refuses a --var the recipe has no blank for before it
			// connects (checkVars), so the gate leaves that line to it
			{"a --var the recipe has no blank for is left to the run", "snippet exec ro-rm web --var bogus=1", netReadKey, "", ""},
		} {
			words, err := gateWords(c.line)
			if err != nil {
				t.Fatal(err)
			}
			_, _, e := gateCheck(words, c.key)
			switch {
			case c.code == "" && e != nil:
				t.Errorf("%s: %+v, want it to run", c.rule, e)
			case c.code != "" && (e == nil || e.Code != c.code || !strings.Contains(e.Message, c.says)):
				t.Errorf("%s: %+v, want %s saying %s", c.rule, e, c.code, c.says)
			}
		}
		st, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		r, _ := findRecipe(st, "ro-rm")
		if checkVars(r, map[string]string{"bogus": "1"}) == nil {
			t.Error("the run's own check lets a --var the recipe has no blank for through")
		}
		// the blanks are read from the --var flag komando defines; one that
		// is missing or of another type fails closed
		for name, mk := range map[string]func(*cobra.Command){
			"no --var flag":            func(*cobra.Command) {},
			"a --var flag of a string": func(c *cobra.Command) { c.Flags().String("var", "", "") },
		} {
			c := &cobra.Command{Use: "run"}
			mk(c)
			if err := c.ParseFlags([]string{"ro-df", "web"}); err != nil {
				t.Fatal(err)
			}
			if got := gateRecipeWrites(c); got != "the blanks could not be read" {
				t.Errorf("%s: %q, want the blanks could not be read", name, got)
			}
		}
	})
}

// gateStoreLocked makes the store unreadable until the test ends: it is
// opened again with another passphrase.
func gateStoreLocked(t *testing.T) {
	t.Helper()
	store.Close()
	t.Setenv("KOMANDO_VAULT_PASS", "another-passphrase-long-enough")
	t.Cleanup(func() {
		store.Close()
		t.Setenv("KOMANDO_VAULT_PASS", "test-passphrase-long-enough")
		vault.Passphrase() // the right one again for what comes next
	})
	if _, err := store.Load(); err == nil {
		t.Fatal("the store opens with another passphrase")
	}
}

// TestSSHGateLockedStore: a store the gate cannot read refuses what needs
// it (a recipe's mark) and leaves alone what does not (a command with no
// target).
func TestSSHGateLockedStore(t *testing.T) {
	recipeInventory(t)
	gateStoreLocked(t)
	words, _ := gateWords("snippet exec ro-df web")
	if _, _, e := gateCheck(words, netReadKey); e == nil || e.Code != "SSH_GATE_READ_ONLY" || !strings.Contains(e.Message, "the snippets could not be read") {
		t.Errorf("a recipe with a store that cannot be read: %+v", e)
	}
	if _, _, e := gateCheck([]string{"version"}, fullKey); e != nil {
		t.Errorf("a command with no target needs no inventory: %+v", e)
	}
	if err := gateRunShell(tcl, context.Background(), "ops", "web"); err == nil {
		t.Error("a key's shell opened with a store that cannot be read")
	}
}
