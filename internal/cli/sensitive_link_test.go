package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/testhome"
)

// A .. after a link goes up from where the link leads, not from the folder
// the text names: with k a link to ~/plain, k/../.komando is ~/.komando.
// An AI agent's file arguments are checked where the system reads them, and
// where a command that tidies the path first reads them, so a link to a
// plain folder is no way into komando's data or a login folder.

// dotDotLink makes plain, a folder in home, and a link k to it in a new
// folder, and returns "k/../" uncleaned: the next part is read from home.
func dotDotLink(t *testing.T, home string) string {
	t.Helper()
	plain := filepath.Join(home, "plain")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	k := filepath.Join(t.TempDir(), "k")
	if err := os.Symlink(plain, k); err != nil {
		t.Fatal(err)
	}
	return k + string(filepath.Separator) + ".." + string(filepath.Separator)
}

// loginDBs are database files in the folders where logins are kept, one
// per folder (gcloud's own credentials.db among them).
var loginDBs = []string{".ssh/keys.db", ".aws/sso.db", ".config/gcloud/credentials.db", ".azure/msal.db",
	".kube/cache.db", ".docker/creds.db", ".gnupg/x.db", ".password-store/x.db"}

// dotDotHome makes home the account's home folder, with komando's data and
// a SQLite conn lite that a person made, and a private key that is one by
// its folder only. The caller is an AI agent from then on.
func dotDotHome(t *testing.T) (home string) {
	t.Helper()
	unixOnly(t, "symbolic links")
	home = t.TempDir()
	accountHomeAt(t, home)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.9")
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	key := filepath.Join(home, ".ssh", "mykey")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("not a real key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	windowText(t, false)
	return home
}

// wantRefused runs komando and wants SENSITIVE_FILE.
func wantRefused(t *testing.T, args ...string) {
	t.Helper()
	if _, e := invRun(t, args...); e == nil || e.Code != "SENSITIVE_FILE" {
		t.Errorf("%v: want SENSITIVE_FILE, got %+v", args, e)
	}
}

// komando's store, the login folders' databases and a private key are
// refused through k/../ as they are by their own path: as a SQLite conn,
// SQL to run, a backup to load and an upload.
func TestAgentDotDotAfterLinkCommands(t *testing.T) {
	home := dotDotHome(t)
	mustRun(t, "database", "postgres", "add", "pg9", "postgres://app@10.0.0.5/app")
	up := dotDotLink(t, home)
	for i, rel := range append([]string{".komando/store.db"}, loginDBs...) {
		wantRefused(t, "database", "sqlite", "add", "x"+strconv.Itoa(i), "sqlite://"+up+filepath.FromSlash(rel))
	}
	wantRefused(t, "database", "sqlite", "query", "lite", "--file", up+filepath.Join(".ssh", "mykey"))
	wantRefused(t, "database", "sqlite", "query", "lite", "--file", up+filepath.Join(".komando", "store.db"))
	wantRefused(t, "database", "postgres", "restore", "pg9", "--from", up+filepath.Join(".komando", "store.db"))
	wantRefused(t, "copy", up+filepath.Join(".ssh", "mykey"), "web1:/tmp/k")
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Conns) != 2 {
		t.Errorf("an agent's conn was added: %v", slices.Sorted(maps.Keys(st.Conns)))
	}
}

// The account's home and the agent's own HOME are both kept: a link in
// either leads nowhere protected through .. .
func TestAgentDotDotAfterLinkBothHomes(t *testing.T) {
	account := dotDotHome(t)
	other := t.TempDir()
	t.Setenv("HOME", other)
	t.Setenv("USERPROFILE", other)
	for i, home := range []string{account, other} {
		up := dotDotLink(t, home)
		for j, rel := range loginDBs {
			wantRefused(t, "database", "sqlite", "add", "h"+strconv.Itoa(i)+"x"+strconv.Itoa(j), "sqlite://"+up+filepath.FromSlash(rel))
		}
	}
}

// The readers behind import, kubeconfig files and file: references
// decide by where k/../ leads too.
func TestAgentDotDotAfterLinkReaders(t *testing.T) {
	home := dotDotHome(t)
	up := dotDotLink(t, home)
	db := up + filepath.Join(".komando", "store.db")
	key := up + filepath.Join(".ssh", "mykey")
	if why := localSecret(tcl, db); why != komandoData {
		t.Errorf("localSecret(%s) = %q, want komando's data", db, why)
	}
	if _, err := readImportFile(tcl, db); !isSensitive(err) {
		t.Errorf("readImportFile(%s): %v", db, err)
	}
	if _, err := readKubeRefFile(tcl, key); !isSensitive(err) {
		t.Errorf("readKubeRefFile(%s): %v", key, err)
	}
	if err := refGuard(tcl, "file", db); !isSensitive(err) {
		t.Errorf("refGuard(file:%s): %v", db, err)
	}
	if why := dbFileOffLimits(tcl, up+filepath.Join(".docker", "creds.db")); why == "" {
		t.Error("a database in ~/.docker through k/../ was let through")
	}
}

// A file whose name holds secrets (notes.env) that is a link to komando's
// store is komando's data: the readers that let a named secret through
// (import, a file: reference) still refuse it.
func TestAgentNamedSecretLinkToKomando(t *testing.T) {
	home := dotDotHome(t)
	notes := filepath.Join(t.TempDir(), "notes.env")
	if err := os.Symlink(filepath.Join(home, ".komando", "store.db"), notes); err != nil {
		t.Fatal(err)
	}
	if why := localSecret(tcl, notes); why != komandoData {
		t.Errorf("localSecret(%s) = %q, want komando's data", notes, why)
	}
	if _, err := readImportFile(tcl, notes); !isSensitive(err) {
		t.Errorf("readImportFile(%s): %v", notes, err)
	}
	if err := refGuard(tcl, "file", notes); !isSensitive(err) {
		t.Errorf("refGuard(file:%s): %v", notes, err)
	}
}

// A command that does not expand ~ reads ~/x in a folder named ~ of the
// working folder; one that does reads the home folder. Both are checked.
func TestAgentTildeFolderLink(t *testing.T) {
	home := dotDotHome(t)
	wd := t.TempDir()
	t.Chdir(wd)
	if err := os.MkdirAll(filepath.Join(home, "plain"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "plain"), testhome.Path(t, filepath.Join(wd, "~"))); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, "database", "sqlite", "query", "lite", "--file", "~/../.ssh/mykey")
	wantRefused(t, "database", "sqlite", "query", "lite", "--file", "~/../.komando/store.db")
	wantRefused(t, "database", "sqlite", "backup", "lite", "--to", "~/../.ssh/copy.db")
	wantRefused(t, "copy", "web1:/etc/hosts", "~/../.ssh/authorized_keys")
	wantRefused(t, "export", "--to", "~/../.zshrc")
	for _, rel := range []string{".ssh/copy.db", ".ssh/authorized_keys", ".zshrc"} {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("~/%s was written: %v", rel, err)
		}
	}
}

// Where the file system ignores case, ~/.DOCKER is ~/.docker: no database
// for an agent there either.
func TestAgentLoginFolderCase(t *testing.T) {
	saved := caseFoldFS
	caseFoldFS = true
	t.Cleanup(func() { caseFoldFS = saved })
	home := dotDotHome(t)
	for i, rel := range []string{".DOCKER/creds.db", ".Config/GCloud/credentials.db", ".AZURE/msal.db"} {
		p := filepath.Join(home, filepath.FromSlash(rel))
		wantRefused(t, "database", "sqlite", "add", "c"+strconv.Itoa(i), "sqlite://"+p)
	}
}

// The agent guard (a hook's Read and Bash): a path whose cleaned form is
// komando's store is refused even where the system goes elsewhere, as a
// tool that tidies a path before it opens it reads the cleaned one.
func TestGuardDotDotCleanedForm(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".komando"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".komando", "store.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(t.TempDir(), "q", "r", "s")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(deep, filepath.Join(home, "a", "k")); err != nil {
		t.Fatal(err)
	}
	cleaned := filepath.Join(home, "a", "k") + "/../../.komando/store.db"
	for _, c := range []struct {
		tool string
		in   map[string]any
	}{
		{"Read", map[string]any{"file_path": cleaned}},
		{"Bash", map[string]any{"command": "cat " + cleaned}},
	} {
		if d := checkTool(tcl, c.tool, c.in, home, ""); !d.Deny {
			t.Errorf("%s %v: not denied", c.tool, c.in)
		}
	}
}

// An agent's Write and Edit tools tidy a path before they open it: with
// lnk a link to a folder deeper in the home, lnk/../x is x in the home,
// while the system goes up from where lnk leads. A path an agent writes,
// edits or searches, or names as a guard file, is checked at both places,
// so such a link is no way to the home's login files or the agent's hook
// settings (here in a dotfiles repo the agent's folder links to).
func TestGuardDotDotCleanedFormWrites(t *testing.T) {
	home, _ := wordHome(t)
	mustMkdir(t, filepath.Join(home, "plain", "sub"))
	mustLink(t, filepath.Join(home, "plain", "sub"), filepath.Join(home, "lnk"))
	mustMkdir(t, filepath.Join(home, "dotfiles", "claude"))
	mustLink(t, filepath.Join(home, "dotfiles", "claude"), filepath.Join(home, ".claude"))
	up := filepath.Join(home, "lnk") + "/../"
	for _, rel := range []string{".ssh/authorized_keys", ".zshrc", ".gitconfig", "Library/LaunchAgents/x.plist", "dotfiles/claude/settings.json"} {
		for _, c := range []struct{ tool, key string }{{"Write", "file_path"}, {"Edit", "file_path"}, {"MultiEdit", "file_path"}, {"NotebookEdit", "notebook_path"}} {
			if d := checkTool(tcl, c.tool, map[string]any{c.key: up + rel}, home, home); !d.Deny {
				t.Errorf("%s %s: not denied", c.tool, up+rel)
			}
		}
	}
	if d := checkTool(tcl, "Grep", map[string]any{"path": up}, home, home); !d.Deny {
		t.Errorf("Grep %s: not denied", up)
	}
	checkLines(t, home, home, []string{
		`echo k >> lnk/../.ssh/authorized_keys`,
		`cp /tmp/x lnk/../.zshrc`,
		`sed -i '' s/a/b/ lnk/../.zshrc`,
		`cp /tmp/x lnk/../Library/LaunchAgents/x.plist`,
		`mkdir -p lnk/../.ssh/keys`,
		`ln -s /tmp/x lnk/../.zshrc`,
		`cp /tmp/.zshrc lnk/..`,
		`rm -rf lnk/../.ssh`,
		`chmod -R 777 lnk/../.ssh`,
		`ln -s lnk/../.ssh /tmp/s`,
		`echo x > lnk/../dotfiles/claude/settings.json`,
		`cp /tmp/x lnk/../dotfiles/claude/hooks/x.sh`,
		`grep -r foo lnk/..`,
		`find lnk/.. -exec cat {} +`,
		`tar -cf /tmp/x.tar lnk/..`,
		`cat lnk/../.komand?/store.db`,
	}, true)
	for _, p := range []string{up + "notes2.txt", filepath.Join(home, "plain", ".ssh", "authorized_keys")} {
		if d := checkTool(tcl, "Write", map[string]any{"file_path": p}, home, home); d.Deny {
			t.Errorf("Write %s: %s", p, d.Reason)
		}
	}
	checkLines(t, home, home, []string{`cat lnk/../notes.txt`, `echo x > lnk/../notes2.txt`, `mkdir -p lnk/../.ssh`, `grep -rn foo lnk/../proj`}, false)
}

// cd reads a .. after a link as written (cd -L, the default of bash and
// zsh): cd k/../.. from ~/proj is the home folder, wherever k leads. The
// guard cannot know which way the shell reads it, so the folder after such
// a cd is one it cannot know, and a protected name read there is refused.
func TestGuardCdDotDotAfterLink(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	deep := filepath.Join(t.TempDir(), "a", "b")
	for _, d := range []string{filepath.Join(home, ".komando"), proj, deep} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(deep, filepath.Join(proj, "k")); err != nil {
		t.Fatal(err)
	}
	if d := checkTool(tcl, "Bash", map[string]any{"command": "cd k/../.. && cat .komando/store.db"}, home, proj); !d.Deny {
		t.Error("cd k/../.. && cat .komando/store.db: not denied")
	}
	if d := checkTool(tcl, "Bash", map[string]any{"command": "cd k/.. && cat notes.txt"}, home, proj); d.Deny {
		t.Errorf("cd k/.. && cat notes.txt: %s", d.Reason)
	}
}
