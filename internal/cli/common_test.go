package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/sealkey"
	"github.com/sgnd/komando/internal/sealrow"
	"github.com/sgnd/komando/internal/store"
)

// A protected mark taken off with the row key alone (no policy key) stops
// every command with POLICY_MAC_FAILED naming the server: a load, and a
// read of the vault, which reaches the store without a load (toErr).
func TestPolicyMACStopsCommands(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web", "--address", "10.0.0.5", "--protected")
	t.Setenv("PW", "s3cret")
	mustRun(t, "credential", "password", "add", "db-pass", "--from-env", "PW")
	master, err := store.MasterKey()
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	rk, _ := sealkey.Derive(master, sealkey.RowsV3)
	k, _ := sealrow.NewKey(rk)
	d, err := sealdb.Open(context.Background(), store.DBPath(), k)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Update(context.Background(), func(tx *sealdb.Tx) error {
		rows, err := tx.List(store.KindHost)
		if err != nil || len(rows) != 1 {
			return fmt.Errorf("hosts %d: %w", len(rows), err)
		}
		_, err = tx.Put(store.KindHost, rows[0].ID, bytes.Replace(rows[0].Data, []byte(`"protected":true`), []byte(`"protected":false`), 1))
		return err
	})
	d.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"list"}, {"credential", "list"}} {
		if e := wantCode(t, "POLICY_MAC_FAILED", args...); !strings.Contains(e.Message, "server web") {
			t.Errorf("%v: %s", args, e.Message)
		}
	}
}

// A cancelled command (Ctrl-C, a signal) stops with CANCELLED: agents
// branch on the code and the exit, a person reads the text.
func TestCancelledErrorUnchanged(t *testing.T) {
	for name, e := range map[string]*out.Error{
		"toErr":   toErr(context.Canceled),
		"wrapped": toErr(fmt.Errorf("copy: %w", context.Canceled)),
	} {
		if e.Code != "CANCELLED" || e.Message != "interrupted" || e.Exit != out.ExitError {
			t.Errorf("%s: code %q, message %q, exit %d", name, e.Code, e.Message, e.Exit)
		}
		if want := "it stopped before the end (Ctrl-C or a signal); check what it left, then run it again"; e.Hint != want {
			t.Errorf("%s: hint %q, want %q", name, e.Hint, want)
		}
		if want := "Stopped (Ctrl-C) before the end; what already ran stays as it is"; e.TextMessage() != want {
			t.Errorf("%s: text message %q", name, e.TextMessage())
		}
		if want := "check what it left, then run it again"; e.TextHint() != want {
			t.Errorf("%s: text hint %q", name, e.TextHint())
		}
	}
}

func TestArgQ(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/nginx/nginx.conf": "/etc/nginx/nginx.conf",
		"/srv/my file":          "'/srv/my file'",
		"a;rm":                  "'a;rm'",
		"":                      "''",
	} {
		if got := argQ(in); got != want {
			t.Errorf("argQ(%q) = %q, want %q", in, got, want)
		}
	}
}
