package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// The note of vpn add on the config file that still holds the keys says who
// deletes that file: a person deletes it; an AI agent tells the person, as
// the guard keeps an agent away from a file of keys.
func TestVpnAddLeftoverFileSaysWhoDeletesIt(t *testing.T) {
	for _, c := range []struct {
		agent     bool
		want, not string
	}{
		{false, "delete %s yourself if you no longer need it", "tell the person"},
		{true, "tell the person to delete %s by hand if they no longer need it", "yourself"},
	} {
		invHome(t)
		if c.agent {
			asAgent(t, true, true)
		} else {
			noAgent(t)
		}
		wg, ovpn := vpnSecretFiles(t)
		for _, add := range []struct{ kind, name, file string }{{"wireguard", "office", wg("1")}, {"openvpn", "corp", ovpn("1")}} {
			d, e := cliRun(t, "vpn", add.kind, "add", add.name, "--config", add.file, "--check", "10.0.0.1:22")
			if e != nil {
				t.Fatalf("agent %v, %s: %s %s", c.agent, add.kind, e.Code, e.Message)
			}
			notes := fmt.Sprint(d["notes"])
			if !strings.Contains(notes, fmt.Sprintf(c.want, add.file)) || strings.Contains(notes, c.not) {
				t.Errorf("agent %v, %s: notes %s", c.agent, add.kind, notes)
			}
		}
	}
}

// The guard's refusal of an agent's delete of a file or folder that holds
// keys says that the person deletes it by hand; a read keeps "ask the
// user", and a delete of komando's own data keeps the komando commands.
func TestGuardRefusedDeleteSaysThePersonDeletesIt(t *testing.T) {
	home, _ := guardLineHome(t)
	// a line names a path as a shell reads it: with / (a Windows path's \
	// outside quotes is the shell's escape), or quoted as it is
	ovpn := filepath.ToSlash(filepath.Join(home, "Downloads", "corp.ovpn"))
	native := filepath.Join(home, "Downloads", "corp.ovpn")
	for _, c := range []struct{ line, want string }{
		{"rm " + ovpn, "tell the person to delete " + ovpn + " by hand"},
		{"unlink " + ovpn, "tell the person to delete " + ovpn + " by hand"},
		{"rm '" + native + "'", "by hand if it should go"},
		{"cat " + ovpn, "ask the user if you need something from it"},
		{"rm " + filepath.ToSlash(filepath.Join(home, ".komando", "store.db")), "Use komando commands instead"},
		{"rm '" + filepath.Join(home, ".komando", "store.db") + "'", "Use komando commands instead"},
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, c.want) {
			t.Errorf("%s: want a refusal with %q, got deny=%v %q", c.line, c.want, d.Deny, d.Reason)
		}
	}
	// both refusals of a secret file (as a written file, as a word the line
	// reads) give the same words
	if d := secretDeny("f.key", secretFileWhy, "", true); !strings.Contains(d.Reason, "tell the person to delete f.key by hand") {
		t.Errorf("a delete: %q", d.Reason)
	}
	if d := secretDeny("f.key", secretFileWhy, "", false); !strings.Contains(d.Reason, "ask the user if you need something from it") {
		t.Errorf("a read: %q", d.Reason)
	}
	if d := secretDeny("store.db", komandoData, "", true); !strings.Contains(d.Reason, "Use komando commands instead") {
		t.Errorf("komando's data: %q", d.Reason)
	}
	// a delete of a whole folder komando keeps from agents
	if d := keptReadDeny("~", "rm", false); !strings.Contains(d.Reason, "and rm deletes all of it; tell the person to delete what should go by hand") {
		t.Errorf("rm -r: %q", d.Reason)
	}
	if d := keptReadDeny("~", "grep", false); !strings.Contains(d.Reason, "and grep reads all of it") {
		t.Errorf("grep -r: %q", d.Reason)
	}
}
