package cli

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// The words komando says about a store whose key is the file store.key
// next to it: when a command makes such a store, and in doctor.
const (
	keyFileRiskWords   = "but its key is a file next to it (store.key): anyone with a copy of"
	keyFilePersonWords = "Use a passphrase of 15+ characters with `komando config vault passphrase`"
	keyFileAgentWords  = "Tell the person to run `komando config vault passphrase`"
	newStoreQuestion   = "Protect the store with a passphrase? [y/N] "
	newStoreCostWords  = "scripts, cron jobs and CI runs here need KOMANDO_VAULT_PASS"
)

// noStoreNoPass is a komando home with no store yet, on a computer whose
// keychain does not answer (the tests run with KOMANDO_KEYCHAIN=off), and
// no passphrase: the next change makes the store with its key in store.key.
func noStoreNoPass(t *testing.T) {
	t.Helper()
	invHome(t)
	t.Setenv("KOMANDO_VAULT_PASS", "")
	vault.ReadPassStdin(strings.NewReader("")) // forget one read earlier
	t.Cleanup(func() { vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough")) })
}

func keyFileThere(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(store.Path("store.key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// A store made with its key in store.key says so once, in the command that
// made it, in the words doctor uses: a person reads the command that
// protects it, an AI agent reads that it tells the person. Neither a
// script nor an agent is asked anything, also at a terminal.
func TestNewKeyFileStoreWarns(t *testing.T) {
	for _, agent := range []bool{false, true} {
		noStoreNoPass(t)
		if agent {
			asAgent(t, true, true)
			atTerminal(t)
		} else {
			noAgent(t)
		}
		var d map[string]any
		var e *out.Error
		errs := stderrOf(t, func() { d, e = cliRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5") })
		if e != nil {
			t.Fatalf("agent %v: %s %s", agent, e.Code, e.Message)
		}
		if !keyFileThere(t) {
			t.Fatalf("agent %v: no store.key", agent)
		}
		w, want, not := metaWarnings(d), keyFilePersonWords, keyFileAgentWords
		if agent {
			want, not = keyFileAgentWords, keyFilePersonWords
		}
		if !strings.Contains(w, keyFileRiskWords) || !strings.Contains(w, want) || strings.Contains(w, not) {
			t.Errorf("agent %v: warnings %s", agent, w)
		}
		if strings.Contains(errs, "Protect the store") {
			t.Errorf("agent %v was asked:\n%s", agent, errs)
		}
		// the store exists now: the next change says nothing more
		d, e = cliRun(t, "host", "ssh", "add", "web2", "root@10.0.0.6")
		if e != nil || strings.Contains(metaWarnings(d), keyFileRiskWords) {
			t.Errorf("agent %v, second change: %v %s", agent, e, metaWarnings(d))
		}
	}
}

// A passphrase makes no key file, and nothing is said about one.
func TestNewStoreWithPassphraseSaysNothing(t *testing.T) {
	noStoreNoPass(t)
	t.Setenv("KOMANDO_VAULT_PASS", "a-passphrase-long-enough-1")
	d, e := cliRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	if e != nil || keyFileThere(t) || strings.Contains(metaWarnings(d), keyFileRiskWords) {
		t.Errorf("passphrase: %v, key file %v, %s", e, keyFileThere(t), metaWarnings(d))
	}
}

// doctor says the same words about a store.key vault as the command that
// made it: a person's and an agent's, and the limit every mode names.
func TestDoctorKeyFileWordsMatchTheNewStore(t *testing.T) {
	for _, agent := range []bool{false, true} {
		if agent {
			asAgent(t, true, true)
		} else {
			noAgent(t)
		}
		var cs []securityCheck
		sealedStoreCheck(tcl, collect(&cs), vault.Strength{Mode: "keyfile"})
		want := keyFilePersonWords
		if agent {
			want = keyFileAgentWords
		}
		if len(cs) != 1 || !strings.Contains(cs[0].Detail, keyFileRiskWords) || !strings.Contains(cs[0].Detail, want) {
			t.Errorf("agent %v: %+v", agent, cs)
		}
	}
}

// A person at a terminal, on a computer whose keychain does not answer,
// is asked before the first change puts the store's key in store.key; the
// question says what a passphrase costs. No (Enter) keeps the key file and
// its warning.
func TestPTYNewStoreAsksNoKeepsKeyFile(t *testing.T) {
	noStoreNoPass(t)
	p := startPTY(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	p.answer(newStoreQuestion, "\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	screen := strings.Join(strings.Fields(p.shown()), " ") // the warning is wrapped to the terminal's width
	if !strings.Contains(screen, newStoreCostWords) || !strings.Contains(screen, keyFileRiskWords) {
		t.Errorf("the screen:\n%s", screen)
	}
	if !keyFileThere(t) {
		t.Error("no store.key after the answer no")
	}
}

// Yes takes a new passphrase, typed twice and hidden: the store opens with
// it and has no key file.
func TestPTYNewStoreAsksYesTakesAPassphrase(t *testing.T) {
	noStoreNoPass(t)
	p := startPTY(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	p.answer(newStoreQuestion, "y\r")
	p.answer("New vault passphrase (hidden): ", ptyNewPass+"\r")
	p.answer("Type it again (hidden): ", ptyNewPass+"\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	screen := strings.Join(strings.Fields(p.shown()), " ")
	if strings.Contains(screen, ptyNewPass) || strings.Contains(screen, keyFileRiskWords) || !strings.Contains(screen, "KOMANDO_VAULT_PASS") {
		t.Errorf("the screen:\n%s", screen)
	}
	if keyFileThere(t) {
		t.Error("a store.key was made after the answer yes")
	}
	if err := opensWith(t, ptyNewPass); err != nil {
		t.Fatal(err)
	}
}

// A person's --yes at a terminal is never asked: the key file and its
// warning, as for a script. (At a real terminal: in this test process a
// question is never asked, so only a child shows it.)
func TestPTYNewKeyFileStoreNotAskedWithYes(t *testing.T) {
	noStoreNoPass(t)
	p := startPTY(t, "host", "ssh", "add", "web1", "root@10.0.0.5", "--yes")
	p.waitFor("Warning:") // the key file's warning, only after the store is made
	if code := p.exitWithin(30 * time.Second); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	screen := strings.Join(strings.Fields(p.shown()), " ")
	if strings.Contains(screen, "Protect the store") || !strings.Contains(screen, keyFileRiskWords) || !keyFileThere(t) {
		t.Errorf("key file %v, the screen:\n%s", keyFileThere(t), screen)
	}
}

// Who may be asked for a new store's passphrase: a person at a terminal
// only; never CI (the pty child's tests drop CI, so this is the decision
// itself), --yes, a script or an AI agent.
func TestOffersStorePassphrase(t *testing.T) {
	noAgent(t)
	atTerminal(t)
	if !offersStorePassphrase(tcl) {
		t.Error("a person at a terminal is not asked")
	}
	setCallerEnv(t, "CI", "true")
	if offersStorePassphrase(tcl) {
		t.Error("a CI run is asked")
	}
	setCallerEnv(t, "CI", "")
	setGate(tcl, true, gateYes)
	if offersStorePassphrase(tcl) {
		t.Error("--yes is asked")
	}
	setGate(tcl, false, gateYes)
	setCallerEnv(t, "CLAUDECODE", "1")
	if offersStorePassphrase(tcl) {
		t.Error("an AI agent is asked")
	}
	if offersStorePassphrase(nil) {
		t.Error("no call is asked")
	}
}

// End of input at the question (Ctrl-D) is no: the key file and its warning.
func TestPTYNewStoreEndOfInputKeepsKeyFile(t *testing.T) {
	noStoreNoPass(t)
	p := startPTY(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	p.answer(newStoreQuestion, "\x04")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if screen := strings.Join(strings.Fields(p.shown()), " "); !strings.Contains(screen, keyFileRiskWords) {
		t.Errorf("the screen:\n%s", screen)
	}
	if !keyFileThere(t) {
		t.Error("no store.key after end of input")
	}
}

// A passphrase that is too short, or typed differently twice, stops the
// command: no store and no key file are left behind.
func TestPTYNewStoreBadPassphraseLeavesNothing(t *testing.T) {
	for _, c := range []struct{ name, first, second, code string }{
		{"weak", "short", "", "WEAK_PASSPHRASE"},
		{"mismatch", ptyNewPass, ptyNewPass + "-other", "PASSPHRASE_MISMATCH"},
	} {
		noStoreNoPass(t)
		p := startPTY(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
		p.answer(newStoreQuestion, "y\r")
		p.answer("New vault passphrase (hidden): ", c.first+"\r")
		if c.second != "" {
			p.answer("Type it again (hidden): ", c.second+"\r")
		}
		if code := p.exit(); code == 0 {
			t.Errorf("%s: exit 0; the screen:\n%s", c.name, p.shown())
		}
		if screen := p.shown(); !strings.Contains(screen, c.code) && !strings.Contains(screen, "nothing was changed") {
			t.Errorf("%s: the screen:\n%s", c.name, screen)
		}
		if _, err := os.Stat(store.Path(store.StoreFile)); err == nil {
			t.Errorf("%s: a store was made", c.name)
		}
		if keyFileThere(t) {
			t.Errorf("%s: a key file was made", c.name)
		}
	}
}
