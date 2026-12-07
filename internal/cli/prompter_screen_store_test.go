package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/store"
)

// komando alone at a terminal, with saved data that does not open, says
// so in one line above the help it falls back to: nothing is lost by
// waiting, and which doctor command to run (the duplicates check when two
// credentials share a name). No name, no path. A typed command, an AI
// agent and piped output get no such line.
func TestBareCommandSaysTheStoreDoesNotOpen(t *testing.T) {
	check := func(t *testing.T, want, notWant string) {
		t.Helper()
		s := &screenStub{keys: keys(term.KeyEsc), end: io.EOF}
		errBuf := useScreen(t, s)
		if built, err := interactiveStart(tcl, nil); built != nil || err != nil || s.opened != 0 {
			t.Fatalf("the menu: %v, %v, opened %d", built, err, s.opened)
		}
		line := errBuf.String()
		if strings.Count(line, "\n") != 1 || !strings.Contains(line, "cannot open its saved data") ||
			!strings.Contains(line, "Nothing is lost") || !strings.Contains(line, want) {
			t.Errorf("the line: %q, want %q", line, want)
		}
		if notWant != "" && strings.Contains(line, notWant) {
			t.Errorf("the line says %q: %q", notWant, line)
		}
		for _, private := range []string{"made-up", store.Home(), "restore", "delete", "backup"} {
			if strings.Contains(line, private) {
				t.Errorf("the line says %q: %q", private, line)
			}
		}
	}
	t.Run("a shared credential name", func(t *testing.T) {
		dupHome(t)
		check(t, "`komando doctor --credential-duplicates`", "")
	})
	t.Run("another cause", func(t *testing.T) {
		invHome(t)
		mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
		store.Close()
		t.Setenv("KOMANDO_VAULT_PASS", "a-wrong-passphrase-long-enough")
		check(t, "`komando doctor`", "--credential-duplicates")
	})
	t.Run("a typed command, an agent, piped output", func(t *testing.T) {
		dupHome(t)
		for _, c := range []struct {
			name string
			args []string
			set  func(t *testing.T)
		}{
			{"typed", []string{"host", "ssh", "list"}, func(*testing.T) {}},
			{"agent", nil, func(t *testing.T) { asAgent(t, true, true) }},
			{"piped", nil, func(*testing.T) { stdoutIsTerminal = func(*call) bool { return false } }},
		} {
			s := &screenStub{keys: keys(term.KeyEsc), end: io.EOF}
			errBuf := useScreen(t, s)
			c.set(t)
			_, _ = interactiveStart(tcl, c.args)
			if errBuf.Len() != 0 {
				t.Errorf("%s: %q", c.name, errBuf.String())
			}
		}
	})
}
