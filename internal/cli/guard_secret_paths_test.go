package cli

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/engine"
)

// guardRealHome is guardLineHome with the links of the temp folder
// resolved (on macOS /var leads to /private/var), so a link a test makes
// leads to the path the guard compares, and with ~/.ssh holding a key.
func guardRealHome(t *testing.T) string {
	t.Helper()
	home, _ := guardLineHome(t)
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", real)
	writeGuardFile(t, filepath.Join(real, ".ssh", "id_ed25519"))
	return real
}

func writeGuardFile(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// linkOrSkip makes link lead to target, or skips the test where this
// system makes no links for this user (Windows without developer mode).
func linkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this system makes no links here: %v", err)
	}
}

// guardEnvCall is a call whose environment is env alone, unlike the
// process's: the guard reads KOMANDO_HOME from the call.
func guardEnvCall(env map[string]string) *call {
	return newCall(engine.Call{Program: "komando", Stdout: io.Discard, Stderr: io.Discard,
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}, nil)
}

func wantRead(t *testing.T, cl *call, home, p, reason string) {
	t.Helper()
	d := checkTool(cl, "Read", map[string]any{"file_path": p}, home, home)
	switch {
	case reason == "" && d.Deny:
		t.Errorf("Read %s: want it allowed, got %q", p, d.Reason)
	case reason != "" && (!d.Deny || !strings.Contains(d.Reason, reason)):
		t.Errorf("Read %s: want a refusal with %q, got deny=%v %q", p, reason, d.Deny, d.Reason)
	}
}

// The read tools refuse a process environment, the Docker credential file
// and komando's folder (with the komando commands to use instead), and
// let a public key in komando's folder through. $KOMANDO_HOME in a path
// is komando's default folder when the call does not set it.
func TestGuardSecretPathsOfTheReadTools(t *testing.T) {
	home := guardRealHome(t)
	for p, reason := range map[string]string{
		"/proc/1/environ":              procEnv,
		"/proc/self/task/1/environ":    procEnv,
		"~/.docker/config.json":        "a credential store",
		"~/.komando/state.json":        "Use komando commands instead",
		"~/.komando/keys/web.pub":      "",
		"~/.ssh/id_ed25519":            "a private key",
		"~/.ssh/id_ed25519.pub":        "",
		filepath.Join("src", "app.go"): "",
	} {
		wantRead(t, tcl, home, p, reason)
	}
	wantRead(t, guardEnvCall(nil), home, "$KOMANDO_HOME/state.json", komandoData)
}

// The KOMANDO_HOME of the call is komando's folder too, for a path, for a
// glob that matches nothing yet, and through a link to it.
func TestGuardKomandoHomeOfTheCall(t *testing.T) {
	home := guardRealHome(t)
	kh := filepath.Join(home, "elsewhere", "kh")
	cl := guardEnvCall(map[string]string{"KOMANDO_HOME": kh})
	wantRead(t, cl, home, filepath.Join(kh, "state.json"), komandoData)
	glob := filepath.ToSlash(filepath.Join(kh, "sta*.json"))
	if d := checkTool(cl, "Bash", map[string]any{"command": "cat " + glob}, home, home); !d.Deny || !strings.Contains(d.Reason, komandoData) {
		t.Errorf("cat %s: want a refusal as komando's data, got deny=%v %q", glob, d.Deny, d.Reason)
	}
	real := filepath.Join(home, "elsewhere", "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "elsewhere", "khlink")
	linkOrSkip(t, real, link)
	wantRead(t, guardEnvCall(map[string]string{"KOMANDO_HOME": link}), home, filepath.Join(real, "state.json"), komandoData)
}

// A path that reaches a secret through a link is refused by where the
// link leads, written in full or relative to the working folder: the key
// has a name that says nothing (work), so only the link's end refuses it.
func TestGuardSecretBehindALink(t *testing.T) {
	home := guardRealHome(t)
	writeGuardFile(t, filepath.Join(home, ".ssh", "work"))
	linkOrSkip(t, filepath.Join(home, ".ssh"), filepath.Join(home, "proj", "keys"))
	wantRead(t, tcl, home, "~/proj/keys/work", "a private key")
	wantRead(t, tcl, home, filepath.Join("proj", "keys", "work"), "a private key")
	wantRead(t, tcl, home, "~/proj/keys/known_hosts", "")
}

// guardUserHome is a home folder named after the user running the test,
// so ~name is that home even where the system's own home for name is
// another folder; a name the guard does not read as a user gives "agent".
func guardUserHome(t *testing.T) (home, name string) {
	t.Helper()
	name = "agent"
	if u, err := user.Current(); err == nil {
		n := u.Username[strings.LastIndexAny(u.Username, `\/`)+1:]
		if userName.MatchString(n) {
			name = n
		}
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(base, name)
	t.Setenv("HOME", home)
	writeGuardFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	return home, name
}

// ~name is the home folder when name is its user: a key read through it
// is refused, and a file written through it is checked as one in the
// home. ~ of any other user names a folder the guard does not read, so a
// write through it is refused.
func TestGuardTildeNameIsTheHomesUser(t *testing.T) {
	home, name := guardUserHome(t)
	wantRead(t, tcl, home, "~"+name+"/.ssh/id_ed25519", "a private key")
	checkLines(t, home, home, []string{"echo x > ~" + name + "/notes.txt"}, false)
	checkLines(t, home, home, []string{"echo x > ~" + name + "/.ssh/id_ed25519", "echo x > ~someoneelse/notes.txt"}, true)
}

// On a file system that does not tell cases apart (macOS, Windows), a
// path spelled in other cases still reaches komando's folder and a key.
func TestGuardCaseFoldedSecretPaths(t *testing.T) {
	if !caseFoldFS {
		t.Skip("this file system tells cases apart: ~/.KOMANDO is another folder")
	}
	home := guardRealHome(t)
	wantRead(t, tcl, home, "~/.KOMANDO/state.json", komandoData)
	wantRead(t, tcl, home, "~/.SSH/id_ed25519", "a private key")
}
