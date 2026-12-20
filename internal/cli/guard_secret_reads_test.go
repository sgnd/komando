package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/engine"
)

// gapHome is a home folder named like a user (so ~me/... is read as this
// home) with ~/.ssh, ~/.komando and a project folder in it. Its links are
// followed already (macOS keeps /var under /private/var).
func gapHome(t *testing.T) (home, proj string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(root, "me")
	proj = filepath.Join(home, "proj")
	for _, d := range []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".komando", "keys"), proj} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KOMANDO_HOME", "")
	return home, proj
}

// envCall is a call whose environment is env alone (the process's own
// environment is not read).
func envCall(env map[string]string) *call {
	return newCall(engine.Call{Program: "komando", LookupEnv: envOf(env, &sync.Map{})}, nil)
}

func writeSecretFile(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// A path is read by what it is: a process environment, komando's folder
// where KOMANDO_HOME puts it (the call's own value, not the process's), a
// folder reached through a link, a public key (meant to be shared) and
// docker's credential file.
func TestSecretPathReadsWhereKomandoDataIs(t *testing.T) {
	home, _ := gapHome(t)
	if why := secretPath(tcl, "", home); why != "" {
		t.Errorf("an empty path is no secret, got %q", why)
	}
	if why := secretPath(tcl, "/proc/self/environ", home); why != procEnv {
		t.Errorf("/proc/self/environ: got %q, want %q", why, procEnv)
	}
	if why := secretPath(tcl, "/proc/self/cwd", home); why != "" {
		t.Errorf("/proc/self/cwd is no process environment, got %q", why)
	}

	// KOMANDO_HOME of the call, not of the process
	elsewhere := filepath.Join(home, "elsewhere", "kd")
	cl := envCall(map[string]string{"KOMANDO_HOME": elsewhere})
	if why := secretPath(cl, filepath.Join(elsewhere, "state.json"), home); why != komandoData {
		t.Errorf("a file in KOMANDO_HOME of the call: got %q, want %q", why, komandoData)
	}
	if why := secretPath(tcl, filepath.Join(elsewhere, "state.json"), home); why != "" {
		t.Errorf("without that variable the folder is an ordinary one, got %q", why)
	}
	// $KOMANDO_HOME in the word is the folder of the call
	if why := secretPath(cl, "$KOMANDO_HOME/state.json", home); why != komandoData {
		t.Errorf("$KOMANDO_HOME/state.json: got %q, want %q", why, komandoData)
	}
	if why := secretPath(cl, "${KOMANDO_HOME}", home); why != komandoData {
		t.Errorf("${KOMANDO_HOME}: got %q, want %q", why, komandoData)
	}

	// a public key of komando's folder may be read, its private key may not
	if why := secretPath(tcl, filepath.Join(home, ".komando", "keys", "deploy.pub"), home); why != "" {
		t.Errorf("a public key: got %q", why)
	}
	if why := secretPath(tcl, filepath.Join(home, ".komando", "keys", "deploy"), home); why != komandoData {
		t.Errorf("a private key: got %q", why)
	}
	if why := secretPath(tcl, filepath.Join(home, ".docker", "config.json"), home); why == "" {
		t.Error("docker's config.json holds credentials")
	}
	if why := secretPath(tcl, filepath.Join(home, ".docker", "daemon.json"), home); why != "" {
		t.Errorf("docker's daemon.json holds none, got %q", why)
	}
}

// komando's folder reached through a link is komando's folder: the real path
// of ~/.komando and of KOMANDO_HOME count as well as their names.
func TestSecretPathFollowsALinkOfKomandosFolder(t *testing.T) {
	home, _ := gapHome(t)
	if err := os.RemoveAll(filepath.Join(home, ".komando")); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(home, "dotfiles", "kd")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, real, filepath.Join(home, ".komando"))
	if why := secretPath(tcl, filepath.Join(real, "state.json"), home); why != komandoData {
		t.Errorf("a file where ~/.komando leads: got %q, want %q", why, komandoData)
	}
	if why := secretPath(tcl, filepath.Join(home, "dotfiles", "other.json"), home); why != "" {
		t.Errorf("a file next to it: got %q", why)
	}
}

// The words ~, ~/x, ~me/x, $HOME/x and $KOMANDO_HOME/x mean the home folders.
func TestGuardPathReadsHomeWords(t *testing.T) {
	home, _ := gapHome(t)
	kd := filepath.Join(home, ".komando")
	elsewhere := filepath.Join(home, "elsewhere")
	cl := envCall(map[string]string{"KOMANDO_HOME": elsewhere})
	for _, c := range []struct {
		cl       *call
		in, want string
	}{
		{tcl, "~", home},
		{tcl, "~/x", filepath.Join(home, "x")},
		{tcl, "~me", home},
		{tcl, "~me/x", filepath.Join(home, "x")},
		{tcl, "~zzqx-nouser/x", filepath.Join(filepath.Dir(home), "zzqx-nouser", "x")},
		{tcl, "$HOME", home},
		{tcl, "${HOME}", home},
		{tcl, "$HOME/x", filepath.Join(home, "x")},
		{tcl, "${HOME}/x", filepath.Join(home, "x")},
		{tcl, "$KOMANDO_HOME", kd},
		{tcl, "$KOMANDO_HOME/x", filepath.Join(kd, "x")},
		{cl, "$KOMANDO_HOME", elsewhere},
		{cl, "${KOMANDO_HOME}/x", filepath.Join(elsewhere, "x")},
		{tcl, `"$HOME/x"`, filepath.Join(home, "x")},
	} {
		if got := guardPath(c.cl, c.in, home); got != c.want {
			t.Errorf("guardPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// a word that only starts with ~ and is no user name stays as written
	if got := guardPath(tcl, "~1/x", home); got != "~1/x" {
		t.Errorf("~1/x is no home word, got %q", got)
	}
}

// The folders komando keeps are the same wherever the shell writes them:
// a relative word is read from the working folder, and a word with the
// variable of this home is this home.
func TestSecretWordFollowsWhatThePathIs(t *testing.T) {
	home, proj := gapHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	writeSecretFile(t, filepath.Join(home, ".komando", "vault.key"))

	// an empty word is no secret, even when the working folder is one
	if why := secretWord(tcl, "", home, filepath.Join(home, ".komando"), false); why != "" {
		t.Errorf("an empty word: got %q", why)
	}
	// a relative word is read from the working folder
	if why := secretWord(tcl, "vault.key", home, filepath.Join(home, ".komando"), false); why != komandoData {
		t.Errorf("vault.key in ~/.komando: got %q, want %q", why, komandoData)
	}
	if why := secretWord(tcl, "main.go", home, proj, false); why != "" {
		t.Errorf("main.go in a project: got %q", why)
	}

	// a link to a secret: the real place decides, also for a link that sits
	// where the name looks harmless
	symlinkOrSkip(t, filepath.Join(home, ".ssh"), filepath.Join(proj, "lnk"))
	if why := secretWord(tcl, filepath.Join(proj, "lnk", "id_ed25519"), home, proj, false); why == "" {
		t.Error("a path through a link to ~/.ssh is a private key")
	}
	if why := secretWord(tcl, "lnk/id_ed25519", home, proj, false); why == "" {
		t.Error("the same, as a relative word")
	}
	if why := secretWord(tcl, filepath.Join(proj, "lnk", "id_ed25519.pub"), home, proj, false); why != "" {
		t.Errorf("its public key may be read, got %q", why)
	}
	// a link to a folder that is no secret does not make it one
	other := filepath.Join(home, "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, other, filepath.Join(proj, "lnk2"))
	if why := secretWord(tcl, filepath.Join(proj, "lnk2", "x.txt"), home, proj, false); why != "" {
		t.Errorf("a link to an ordinary folder: got %q", why)
	}
}

// A file that is a hard link of a secret is read as the secret, also when
// it is reached through a link.
func TestSecretWordFollowsAHardLinkThroughALink(t *testing.T) {
	home, proj := gapHome(t)
	key := filepath.Join(home, ".ssh", "id_ed25519")
	writeSecretFile(t, key)
	hard := filepath.Join(proj, "copy.txt")
	if err := os.Link(key, hard); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if why := secretWord(tcl, hard, home, proj, false); why == "" {
		t.Error("a hard link of a private key is the private key")
	}
	soft := filepath.Join(proj, "soft.txt")
	symlinkOrSkip(t, hard, soft)
	if why := secretWord(tcl, soft, home, proj, false); why == "" {
		t.Error("a link to a hard link of a private key is the private key")
	}
	ordinary := filepath.Join(proj, "plain.txt")
	writeSecretFile(t, ordinary)
	if why := secretWord(tcl, ordinary, home, proj, false); why != "" {
		t.Errorf("a file with one name: got %q", why)
	}
}

// The agent's file tools: NotebookEdit takes notebook_path, Glob lists
// names and does not read, Grep reads what it finds.
func TestCheckToolReadsEachToolsPaths(t *testing.T) {
	home, proj := gapHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	call := func(tool string, in map[string]any, cwd string) guardDecision {
		return checkTool(tcl, tool, in, home, cwd)
	}
	key := filepath.Join(home, ".ssh", "id_ed25519")
	if d := call("NotebookEdit", map[string]any{"notebook_path": key}, proj); !d.Deny {
		t.Error("NotebookEdit of a private key by notebook_path must be refused")
	}
	if d := call("NotebookEdit", map[string]any{"notebook_path": filepath.Join(proj, "a.ipynb")}, proj); d.Deny {
		t.Errorf("an ordinary notebook: %s", d.Reason)
	}
	// Grep with no path searches the working folder: a folder that holds
	// protected places is refused, a project is not
	if d := call("Grep", map[string]any{"pattern": "x"}, home); !d.Deny {
		t.Error("Grep of the home folder (the working folder) must be refused")
	}
	if d := call("Grep", map[string]any{"pattern": "x"}, proj); d.Deny {
		t.Errorf("Grep of a project folder: %s", d.Reason)
	}
	// Glob only lists names: the home folder is fine to list
	if d := call("Glob", map[string]any{"pattern": "*.go"}, home); d.Deny {
		t.Errorf("Glob in the home folder lists names only: %s", d.Reason)
	}
	// a relative glob of Grep is read from its folder: ../.komando/* is komando's folder
	if d := call("Grep", map[string]any{"pattern": "x", "path": proj, "glob": "../.komando/*"}, proj); !d.Deny {
		t.Error("a Grep glob that reaches komando's folder must be refused")
	}
	if d := call("Grep", map[string]any{"pattern": "x", "path": proj, "glob": "*.go"}, proj); d.Deny {
		t.Errorf("a Grep glob of Go files in a project: %s", d.Reason)
	}
	// Grep reads all of the folder it is given, as rg does in a shell line: a
	// folder the guard keeps is refused, whose own name is no secret (ls
	// ~/.ssh stays open), and Glob lists its names only
	for _, dir := range []string{filepath.Join(home, ".ssh"), "~/.ssh", "../.ssh", filepath.Join(home, ".docker")} {
		d := call("Grep", map[string]any{"pattern": "PRIVATE", "path": dir, "output_mode": "content"}, proj)
		if !d.Deny || !strings.Contains(d.Reason, "Grep reads all of it") {
			t.Errorf("Grep of %s: want the refusal of a kept folder read whole, got %+v", dir, d)
		}
		if d := call("Glob", map[string]any{"pattern": "*", "path": dir}, proj); d.Deny {
			t.Errorf("Glob in %s lists names only: %s", dir, d.Reason)
		}
	}
	// a .. after a link goes up from where the link leads
	if runtime.GOOS != "windows" {
		if err := os.Mkdir(filepath.Join(home, ".ssh", "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(home, ".ssh", "sub"), filepath.Join(proj, "sshup")); err != nil {
			t.Fatal(err)
		}
		if d := call("Grep", map[string]any{"pattern": "x", "path": proj + "/sshup/.."}, proj); !d.Deny {
			t.Error("Grep of a link's .. that leads to ~/.ssh must be refused")
		}
		if d := call("Grep", map[string]any{"pattern": "x", "path": "sshup/.."}, proj); !d.Deny {
			t.Error("Grep of sshup/.. (relative) that leads to ~/.ssh must be refused")
		}
		// a link to the kept folder itself: Grep reads where it leads, and a
		// shell line that writes the link as a path (with a slash) is
		// refused as the folder's own path is
		if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(proj, "sshlink")); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"sshlink", filepath.Join(proj, "sshlink")} {
			if d := call("Grep", map[string]any{"pattern": "x", "path": p}, proj); !d.Deny {
				t.Errorf("Grep of %s, a link to ~/.ssh, must be refused", p)
			}
		}
		checkLines(t, home, proj, []string{`rg x ./sshlink`, `rg x sshlink/`, `grep -r x ./sshlink`}, true)
	}
	// a refusal for komando's own data says how to read it through komando
	d := call("Read", map[string]any{"file_path": filepath.Join(home, ".komando", "vault.key")}, proj)
	if !d.Deny || !strings.Contains(d.Reason, "komando list") {
		t.Errorf("a read of komando's data: want the refusal with the komando commands, got %+v", d)
	}
	d = call("Read", map[string]any{"file_path": key}, proj)
	if !d.Deny || strings.Contains(d.Reason, "komando list") {
		t.Errorf("a read of a private key: want the plain refusal, got %+v", d)
	}
}

// A glob over komando's folders is read by what it could match, with the
// shell's dot rule: * and ? do not match a leading dot.
func TestSecretGlobReadsWhatTheGlobCouldMatch(t *testing.T) {
	home, proj := gapHome(t)
	writeSecretFile(t, filepath.Join(home, ".komando", "vault.key"))
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	hidden := filepath.Join(proj, ".env")
	writeSecretFile(t, hidden)
	writeSecretFile(t, filepath.Join(proj, "plain.txt"))
	elsewhere := filepath.Join(home, "elsewhere")
	cl := envCall(map[string]string{"KOMANDO_HOME": elsewhere})
	writeSecretFile(t, filepath.Join(elsewhere, "state.json"))

	deny := func(cl *call, w, cwd string) bool { return secretWord(cl, w, home, cwd, true) != "" }
	for _, w := range []string{
		filepath.Join(home, ".komand?", "vault.key"), // a name that could be komando's
		filepath.Join(home, ".komando", "*"),
		filepath.Join(home, ".komando", "vault.k?y"),
		filepath.Join(home, ".ss?", "id_*"),
		filepath.Join(home, ".ssh", "id_[e]d25519"),
		".komando/*", // from the home folder
	} {
		if !deny(tcl, w, home) {
			t.Errorf("%s: want a refusal", w)
		}
	}
	// the glob of a file the shell would not match (a dot name against *)
	if deny(tcl, filepath.Join(proj, "*"), proj) {
		t.Error("* in a project does not match .env and names nothing secret")
	}
	if !deny(tcl, filepath.Join(proj, ".e*"), proj) {
		t.Error(".e* matches .env")
	}
	if !deny(tcl, filepath.Join(proj, ".en?"), proj) {
		t.Error(".en? matches .env")
	}
	// KOMANDO_HOME of the call is protected in a glob too
	if !deny(cl, filepath.Join(elsewhere, "*"), home) {
		t.Error("a glob in KOMANDO_HOME of the call must be refused")
	}
	if deny(tcl, filepath.Join(elsewhere, "*"), home) {
		t.Error("without the variable that folder is an ordinary one")
	}
	// a glob that ends in a bare * at a credential store names the folder
	// among others (du -sh ~/*/*); it does not read it, there or not. The
	// stores are in the home the glob is read for (another home's are not
	// this home's stores, and the call would be allowed with or without the rule)
	h3 := filepath.Join(filepath.Dir(home), "h3")
	if err := os.MkdirAll(h3, 0o755); err != nil {
		t.Fatal(err)
	}
	denyIn := func(h, w string) bool { return secretWord(tcl, w, h, h, true) != "" }
	if denyIn(h3, filepath.Join(h3, "*", "*")) {
		t.Error("~/*/* of a home with no stores names the credential stores among others and reads none")
	}
	for _, d := range []string{filepath.Join("Library", "Keychains"), filepath.Join(".config", "gcloud")} {
		if err := os.MkdirAll(filepath.Join(h3, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if denyIn(h3, filepath.Join(h3, "*", "*")) {
		t.Error("~/*/* of a home with stores names them among others and reads none")
	}
	// a glob that names inside a store is a read of it
	if !denyIn(h3, filepath.Join(h3, ".config", "gcloud", "*")) {
		t.Error("a glob inside a credential store must be refused")
	}
	// a relative glob with no working folder is not read
	if deny(tcl, "*.txt", "") {
		t.Error("a relative glob with no known folder is left")
	}
	// the glob of a link to a secret is read through the link
	symlinkOrSkip(t, filepath.Join(home, ".ssh"), filepath.Join(proj, "lnk"))
	if !deny(tcl, filepath.Join(proj, "lnk", "id_*"), proj) {
		t.Error("a glob through a link to ~/.ssh must be refused")
	}
	// a hidden file a glob without a dot could not match is passed over
	hiddenOnly := filepath.Join(home, "hid")
	writeSecretFile(t, filepath.Join(hiddenOnly, ".env"))
	if deny(tcl, filepath.Join(hiddenOnly, "*"), proj) {
		t.Error("* does not match .env")
	}
}

// A program that reads all of a folder, given a kept folder itself
// (~/.ssh, whose own name is no secret so that ls ~/.ssh stays open),
// reads the keys in it: refused as for a folder that holds one.
func TestGuardReadsAllOfAKeptFolderItself(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	checkLines(t, home, repo, []string{
		`grep -r x ~/.ssh`,
		`grep -r x ~/.ssh/`,
		`rg x ~/.ssh`,
		`tar cf /tmp/a.tar ~/.ssh`,
		`git init --template ~/.ssh /tmp/out`,
	}, true)
	checkLines(t, home, repo, []string{
		`ls ~/.ssh`,
		`ls -la ~/.ssh/`,
		`cat ~/.ssh/config`,
		`grep -r x src`,
	}, false)
}

// A glob given to a program that reads all of a folder is read as the
// folders it can name: one that can match a kept folder (~/.ss?,
// ~/.{ssh,x}, ~/.*) or matches one now is refused as the plain name is.
func TestGuardReadsAllOfAKeptFolderThroughAGlob(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	if err := os.MkdirAll(filepath.Join(repo, "src", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	checkLines(t, home, repo, []string{
		`grep -r "" ~/.ss?`,
		`grep -r "" ~/.s[s]h`,
		`grep -r "" ~/.{ssh,x}`,
		`grep -r "" ~/.ssh*`,
		`grep -r "" ~/.ss?/`,
		`grep -r "" ~/.*`,
		`rg "" ~/.ss?`,
		`tar cf - ~/.ss?`,
		`diff -r ~/.ss? /tmp/e`,
		`7z a o.7z ~/.ss?`,
		`grep -r "" "$HOME"/.ss?`,
	}, true)
	checkLines(t, home, repo, []string{
		`grep -r x src/*`,
		`grep -r x ./src/a*`,
		`rg x src/*`,
		`tar cf /tmp/s.tar src/*`,
	}, false)
}

// The refusal of a whole read of a kept folder itself says what that
// folder is, not what it holds, and does not send the agent into it.
func TestGuardReadOfAKeptFolderItselfSaysWhatItIs(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	for _, line := range []string{`grep -r x ~/.ssh`, `rg x ~/.ss?`, `tar cf /tmp/a.tar ~/.ssh`, `git init --template ~/.ssh /tmp/out`} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, repo)
		if !d.Deny || !strings.Contains(d.Reason, "keeps away from AI agents") || strings.Contains(d.Reason, "run folder") || strings.Contains(d.Reason, "inside it") {
			t.Errorf("%s: got deny=%v %q", line, d.Deny, d.Reason)
		}
	}
}
