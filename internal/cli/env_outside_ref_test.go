package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// The reference prefixes of other secret stores. No command reads them in
// --env (only credential:NAME is read): the value would reach the program or
// the server as that text, so every command that takes --env refuses one
// with a usage error that names credential:NAME and never repeats the value.
var outsideEnvValues = []string{
	"env:HOME", "file:/etc/hostname", "op://Vault/Item/field", "bw://shop-db/password",
	"kdbx:~/team.kdbx#Servers/web1", "vault:secret/shop#db_password", "aws-sm:shop/db#password",
	"gcp-sm:db-pass@my-project", "azure-kv:shop-vault/db-password#password",
}

func TestEnvOutsideReferenceIsRefused(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web", "deploy@10.0.0.9")
	for _, v := range outsideEnvValues {
		prefix := v[:strings.IndexAny(v, ":")+1]
		secret := v[len(prefix):]
		for _, c := range []struct {
			name string
			args []string
		}{
			{"credential run", []string{"credential", "run", "--env", "ZZREF=" + v, "--", "/usr/bin/env"}},
			{"credential run, dry run", []string{"credential", "run", "--dry-run", "--env", "ZZREF=" + v, "--", "/usr/bin/env"}},
			{"host ssh exec", []string{"host", "ssh", "exec", "web", "--dry-run", "--env", "ZZREF=" + v, "--", "uptime"}},
			{"host ssh edit", []string{"host", "ssh", "edit", "web", "--env", "ZZREF=" + v}},
			{"host ssh add", []string{"host", "ssh", "add", "web2", "deploy@10.0.0.8", "--env", "ZZREF=" + v}},
		} {
			t.Run(c.name+" "+prefix, func(t *testing.T) {
				e := wantCode(t, "USAGE", c.args...)
				text := e.Message + " " + e.Hint
				if !strings.Contains(text, "credential:NAME") || !strings.Contains(text, prefix) || !strings.Contains(text, "ZZREF") {
					t.Errorf("the stop does not name the key, the prefix and credential:NAME: %s", text)
				}
				if secret != "" && strings.Contains(text, secret) {
					t.Errorf("the stop repeats what follows the prefix: %s", text)
				}
			})
		}
	}
}

// A value that only looks like a prefix is a plain value: a file:// URL, a
// word that holds a prefix, an empty reference.
func TestEnvPlainValuesStayPlain(t *testing.T) {
	for _, v := range []string{"file:///etc/hostname", "https://vault:8200/x", "my-vault:thing", "envelope:1", "file:", "vault:", "plain", ""} {
		if _, err := parseEnv([]string{"K=" + v}); err != nil {
			t.Errorf("K=%q: %v", v, err)
		}
	}
}

// A server that already holds such a value in a store is not locked: an edit
// of something else goes through, and an edit that gives the key a value
// fixes it. Only the value an edit gives is looked at.
func TestEnvStoredOutsideReferenceDoesNotLockTheServer(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web", "deploy@10.0.0.9")
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["web"].Env = map[string]string{"DB_PASSWORD": "vault:secret/shop#db_password"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "host", "ssh", "edit", "web", "--port", "2222")
	wantCode(t, "USAGE", "host", "ssh", "edit", "web", "--env", "OTHER=aws-sm:shop/db#password")
	mustRun(t, "host", "ssh", "edit", "web", "--env", "DB_PASSWORD=plain-text-value")
}
