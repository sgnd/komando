package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every way to make or rename something under a name another thing has
// either works or is refused, and the store still opens after it: no path
// may leave two records with one name that the load refuses. Keys,
// passwords and tokens share one list of names; a key over another
// credential's name is refused with CREDENTIAL_EXISTS.
func TestNoPathLocksTheStoreWithATakenName(t *testing.T) {
	keyFile := func(t *testing.T) string {
		t.Helper()
		text, _ := edKeyText(t)
		p := filepath.Join(t.TempDir(), "id_made_up")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name  string
		setup [][]string
		try   func(t *testing.T) []string
		code  string // "" = whatever it answers, the store must open
	}{
		{"key create over a password", [][]string{{"credential", "password", "add", "n1", "--from-env", "ZZ_PW"}},
			func(*testing.T) []string { return []string{"credential", "key", "create", "n1"} }, "CREDENTIAL_EXISTS"},
		{"key create over a token", [][]string{{"credential", "token", "add", "n1", "--from-env", "ZZ_PW"}},
			func(*testing.T) []string { return []string{"credential", "key", "create", "n1"} }, "CREDENTIAL_EXISTS"},
		{"key add over a password", [][]string{{"credential", "password", "add", "n1", "--from-env", "ZZ_PW"}},
			func(t *testing.T) []string { return []string{"credential", "key", "add", "n1", keyFile(t)} }, "CREDENTIAL_EXISTS"},
		{"key rename onto a password", [][]string{{"credential", "password", "add", "n1", "--from-env", "ZZ_PW"}, {"credential", "key", "create", "k1"}},
			func(*testing.T) []string { return []string{"credential", "key", "rename", "k1", "n1"} }, "CREDENTIAL_EXISTS"},
		{"password add over a key", [][]string{{"credential", "key", "create", "k1"}},
			func(*testing.T) []string {
				return []string{"credential", "password", "add", "k1", "--from-env", "ZZ_PW"}
			}, ""},
		{"token add over a key", [][]string{{"credential", "key", "create", "k1"}},
			func(*testing.T) []string { return []string{"credential", "token", "add", "k1", "--from-env", "ZZ_PW"} }, ""},
		{"password rename onto a key", [][]string{{"credential", "key", "create", "k1"}, {"credential", "password", "add", "n1", "--from-env", "ZZ_PW"}},
			func(*testing.T) []string { return []string{"credential", "password", "rename", "n1", "k1"} }, ""},
		{"password rename onto a token", [][]string{{"credential", "token", "add", "t1", "--from-env", "ZZ_PW"}, {"credential", "password", "add", "n1", "--from-env", "ZZ_PW"}},
			func(*testing.T) []string { return []string{"credential", "password", "rename", "n1", "t1"} }, ""},
		{"a conn over a server's name", [][]string{{"host", "ssh", "add", "e1", "deploy@10.0.0.11"}},
			func(*testing.T) []string {
				return []string{"database", "postgres", "add", "e1", "postgres://app@10.0.0.5:5432/shop"}
			}, ""},
		{"a server over a conn's name", [][]string{{"database", "postgres", "add", "e1", "postgres://app@10.0.0.5:5432/shop"}},
			func(*testing.T) []string { return []string{"host", "ssh", "add", "e1", "deploy@10.0.0.11"} }, ""},
		{"a VPN over a server's name", [][]string{{"host", "ssh", "add", "e1", "deploy@10.0.0.11"}},
			func(*testing.T) []string {
				return []string{"vpn", "socks", "add", "e1", "--proxy-address", "127.0.0.1:1080"}
			}, ""},
		{"a server over a group's name", [][]string{{"host", "ssh", "add", "e2", "deploy@10.0.0.12", "--group", "g1"}},
			func(*testing.T) []string { return []string{"host", "ssh", "add", "g1", "deploy@10.0.0.13"} }, ""},
		{"a snippet over a server's name", [][]string{{"host", "ssh", "add", "e1", "deploy@10.0.0.11"}},
			func(*testing.T) []string { return []string{"snippet", "create", "e1", "echo {{who=world}}"} }, ""},
		{"a server rename onto a conn's name", [][]string{{"host", "ssh", "add", "e1", "deploy@10.0.0.11"}, {"database", "postgres", "add", "c1", "postgres://app@10.0.0.5:5432/shop"}},
			func(*testing.T) []string { return []string{"host", "ssh", "rename", "e1", "c1"} }, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			t.Setenv("ZZ_PW", "made-up-pass-1")
			for _, s := range c.setup {
				if _, e := invRun(t, s...); e != nil {
					t.Fatalf("setup %v: %v", s, e)
				}
			}
			args := c.try(t)
			_, e := invRun(t, args...)
			if c.code != "" && (e == nil || e.Code != c.code) {
				t.Errorf("%v: %v, want %s", args, e, c.code)
			}
			if _, e := invRun(t, "host", "ssh", "list"); e != nil {
				t.Fatalf("after %v the store does not open: %v", args, e)
			}
			if e2 := e; e2 != nil && strings.Contains(e2.Message, "store was changed") {
				t.Errorf("%v answered as if the store were damaged: %v", args, e2)
			}
		})
	}
}
