package cli

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
)

const (
	oldBackup     = "store-v0-17-backup-2026-11-25-093000.db"
	oldRepairCopy = "store.db.before-credential-rename-2026-12-07T10-00-00Z"
)

// oldCopiesThere writes one old copy of each kind into the komando home,
// the backup three days old.
func oldCopiesThere(t *testing.T) {
	t.Helper()
	for _, n := range []string{oldBackup, oldRepairCopy} {
		if err := os.WriteFile(store.Path(n), []byte("a copy of the store"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-73 * time.Hour)
	if err := os.Chtimes(store.Path(oldBackup), old, old); err != nil {
		t.Fatal(err)
	}
}

func there(t *testing.T, name string) bool {
	t.Helper()
	_, err := os.Stat(store.Path(name))
	return err == nil
}

// doctor's line for each old copy names its age and the way to remove it:
// for a person the doctor flag and the line that removes that one file,
// its full path quoted; for an AI agent, to tell the person.
func TestDoctorOldCopiesNameTheWayToRemoveThem(t *testing.T) {
	invHome(t)
	oldCopiesThere(t)
	for _, agent := range []bool{false, true} {
		if agent {
			asAgent(t, true, true)
		} else {
			noAgent(t)
		}
		var cs []securityCheck
		oldCopiesCheck(tcl, collect(&cs))
		if len(cs) != 2 {
			t.Fatalf("agent %v: %+v", agent, cs)
		}
		for _, c := range cs {
			name := oldBackup
			if strings.Contains(c.Detail, oldRepairCopy) {
				name = oldRepairCopy
			}
			line := "`rm '" + store.Path(name) + "'`"
			if runtime.GOOS == "windows" {
				line = "`Remove-Item -LiteralPath '" + store.Path(name) + "'`"
			}
			switch {
			case !strings.Contains(c.Detail, "days old"):
				t.Errorf("agent %v: no age: %q", agent, c.Detail)
			case agent && (!strings.Contains(c.Detail, "tell the person to run `komando doctor --remove-old-copies` in their own terminal") || strings.Contains(c.Detail, line)):
				t.Errorf("agent: %q", c.Detail)
			case !agent && (!strings.Contains(c.Detail, "run `komando doctor --remove-old-copies`") || !strings.Contains(c.Detail, line)):
				t.Errorf("person: %q", c.Detail)
			}
		}
		if !strings.Contains(cs[0].Detail+cs[1].Detail, "3 days old") {
			t.Errorf("agent %v: the backup's age: %+v", agent, cs)
		}
	}
}

// --remove-old-copies is for a person at a terminal: an AI agent and a
// script are refused and nothing goes.
func TestDoctorRemoveOldCopiesNeedsAPerson(t *testing.T) {
	invHome(t)
	oldCopiesThere(t)
	noAgent(t)
	wantCode(t, "NEEDS_PERSON", "doctor", "--remove-old-copies")
	asAgent(t, true, true)
	atTerminal(t)
	wantCode(t, "NEEDS_PERSON", "doctor", "--remove-old-copies")
	if !there(t, oldBackup) || !there(t, oldRepairCopy) {
		t.Error("a refused call removed a copy")
	}
}

// A person's dry run lists each old copy with its kind, size and age, and
// removes nothing.
func TestDoctorRemoveOldCopiesDryRunShowsOnly(t *testing.T) {
	invHome(t)
	setSecret(t, "db-pass", "s3cret") // a store that opens
	oldCopiesThere(t)
	noAgent(t)
	atTerminal(t)
	d := mustRun(t, "--dry-run", "doctor", "--remove-old-copies")
	cs, _ := d["copies"].([]any)
	if len(cs) != 2 {
		t.Fatalf("copies: %v", d)
	}
	for _, c := range cs {
		m := c.(map[string]any)
		if m["name"] == nil || m["kind"] == nil || m["size"] == nil || m["days_old"] == nil {
			t.Errorf("a row: %v", m)
		}
	}
	if !there(t, oldBackup) || !there(t, oldRepairCopy) {
		t.Error("a dry run removed a copy")
	}
}

// At a terminal the person sees the copies and is asked: no keeps them,
// yes removes both kinds and writes the audit record.
func TestPTYDoctorRemoveOldCopies(t *testing.T) {
	invHome(t)
	setSecret(t, "db-pass", "s3cret") // a store for the audit record
	oldCopiesThere(t)
	no := startPTY(t, "doctor", "--remove-old-copies")
	no.answer("Each holds every secret as it was then. [y/N] ", "\r")
	no.exit()
	if !there(t, oldBackup) || !there(t, oldRepairCopy) {
		t.Fatal("the answer no removed a copy")
	}
	yes := startPTY(t, "doctor", "--remove-old-copies")
	yes.answer("Each holds every secret as it was then. [y/N] ", "y\r")
	if code := yes.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, yes.shown())
	}
	screen := strings.Join(strings.Fields(yes.shown()), " ")
	if !strings.Contains(screen, oldBackup) || !strings.Contains(screen, "3 days old") || !strings.Contains(screen, "removed 2 old copies") {
		t.Errorf("the screen:\n%s", screen)
	}
	if there(t, oldBackup) || there(t, oldRepairCopy) {
		t.Error("the answer yes left a copy")
	}
}

// The old copies stay while the store does not open: after a repair that
// went wrong, one may be the only way back. The refusal says so, also in a
// dry run, and names the plain doctor first.
func TestDoctorRemoveOldCopiesKeepsThemWhenTheStoreDoesNotOpen(t *testing.T) {
	for _, c := range []string{"wrong passphrase", "no store.db"} {
		invHome(t)
		setSecret(t, "db-pass", "s3cret")
		oldCopiesThere(t)
		store.Close() // a command opens the store anew
		if c == "wrong passphrase" {
			t.Setenv("KOMANDO_VAULT_PASS", "another-passphrase-long-enough")
		} else {
			if err := os.Remove(store.Path(store.StoreFile)); err != nil {
				t.Fatal(err)
			}
		}
		noAgent(t)
		atTerminal(t)
		for _, dry := range []bool{false, true} {
			args := []string{"doctor", "--remove-old-copies"}
			if dry {
				args = append([]string{"--dry-run"}, args...)
			}
			e := wantCode(t, "STORE_REPAIR_REQUIRED", args...)
			if !strings.Contains(e.Message, "may be the only way back") || !strings.Contains(e.Hint, "`komando doctor`") {
				t.Errorf("%s, dry run %v: %s (hint: %s)", c, dry, e.Message, e.Hint)
			}
		}
		if !there(t, oldBackup) || !there(t, oldRepairCopy) {
			t.Errorf("%s: a copy was removed", c)
		}
	}
}
