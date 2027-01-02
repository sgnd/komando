package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Two addresses for one new server are refused, not settled silently.
func TestHostAddTwoAddresses(t *testing.T) {
	invHome(t)
	e := wantCode(t, "USAGE", "host", "ssh", "add", "web", "u@10.0.0.1", "--address", "10.0.0.2")
	if !strings.Contains(e.Message, "--address disagree") {
		t.Errorf("message: %s", e.Message)
	}
	if d := mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.1", "--address", "10.0.0.1"); d["address"] != "10.0.0.1" {
		t.Errorf("address: %v", d["address"])
	}
}

// ssh tries every IdentityFile; a server here keeps the first, and the
// import names the others.
func TestSSHConfigNamesTheOtherKeys(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte("Host web\n  IdentityFile /k/one\n  IdentityFile /k/two\nHost one\n  IdentityFile /k/three\nHost w*\n  IdentityFile /k/three\n  IdentityFile /k/one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts, notes, err := parseSSHConfig(cfg)
	if err != nil || len(hosts) != 2 || hosts[0].Identity != "/k/one" {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	all := strings.Join(notes, "\n")
	if !strings.Contains(all, "web: a server here has one key file, /k/one; not carried over: /k/two, /k/three (") {
		t.Errorf("notes: %s", all)
	}
	if strings.Contains(all, "one: a server here") {
		t.Errorf("a server with one key got a note: %s", all)
	}
}
