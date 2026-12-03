package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// An import may read the files a secret comes from (a kubeconfig, .pgpass, .env), but never
// komando's own folder for an AI agent. A person reads it: the refusal is for the agent only.
func TestReadImportFileRefusesKomandoDataOnlyForAnAgent(t *testing.T) {
	home, proj := gapHome(t)
	own := filepath.Join(home, ".komando", "state.json")
	if err := os.WriteFile(own, []byte(`{"kept":"yes"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(proj, "app.env")
	if err := os.WriteFile(plain, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	noAgent(t)
	for _, p := range []string{own, plain} {
		if b, err := readImportFile(tcl, p); err != nil || len(b) == 0 {
			t.Errorf("a person reading %s: %q, %v", p, b, err)
		}
	}

	setCallerEnv(t, "CLAUDECODE", "1")
	if b, err := readImportFile(tcl, plain); err != nil || string(b) != "A=1\n" {
		t.Errorf("an agent importing an ordinary file: %q, %v", b, err)
	}
	b, err := readImportFile(tcl, own)
	if err == nil {
		t.Fatalf("an agent imported komando's own data: %q", b)
	}
	if e := toErr(err); e.Code != "SENSITIVE_FILE" {
		t.Errorf("an agent importing komando's own data: %+v", e)
	}
	if len(b) != 0 {
		t.Errorf("the refusal still returned the file: %q", b)
	}
}
