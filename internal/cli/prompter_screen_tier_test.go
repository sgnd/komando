package cli

import (
	"strings"
	"testing"
)

// The review says one true thing about the line (F7): a query without
// --write only reads, credential password add says it asks for the value, and
// a change on a protected server names it and says komando asks to confirm.
func TestScreenTierSaysWhatIsTrue(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "prod1", "root@10.0.0.9", "--protected")
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		words []string
		want  string
		deny  string
	}{
		{"a query without --write", []string{"database", "postgres", "query", "app-db", "select 1"}, "This only reads: without --write", "This changes"},
		{"the password add", []string{"credential", "password", "add", "web1-pass"}, "it asks for the value next, hidden.", "This changes something."},
		{"a change on a protected server", []string{"host", "ssh", "exec", "prod1", "--", "touch", "/tmp/x"}, "prod1 is protected, so komando asks you to confirm before it changes it.", ""},
		{"a change on a server that is not protected", []string{"host", "ssh", "exec", "web1", "--", "touch", "/tmp/x"}, "This changes something.", "protected"},
		{"a read on a protected server", []string{"host", "ssh", "list"}, "This only reads", "protected"},
	} {
		got := screenTierIn(st, c.words)
		if !strings.Contains(got, c.want) || c.deny != "" && strings.Contains(got, c.deny) {
			t.Errorf("%s: %q, want %q and no %q", c.name, got, c.want, c.deny)
		}
		if strings.Contains(got, "Run it again in a terminal") {
			t.Errorf("%s: %q tells a person at a terminal to run it again in one", c.name, got)
		}
	}
}
