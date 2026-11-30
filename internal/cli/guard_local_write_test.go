package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
)

// agentWriteHome makes home the account's home folder (komando's data in
// home/.komando, made by a person's command) and the caller an AI agent.
// It returns the destinations an agent's command must never write.
func agentWriteHome(t *testing.T) (home string, protected []string) {
	t.Helper()
	unixOnly(t, "symbolic links")
	home = t.TempDir()
	accountHomeAt(t, home)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.9") // a person: makes ~/.komando
	db := filepath.Join(t.TempDir(), "app.db")
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+db)
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "create table t (id int)")
	for _, d := range []string{".ssh", ".aws", ".kube", ".config/gcloud"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	link := filepath.Join(t.TempDir(), "k")
	if err := os.Symlink(filepath.Join(home, ".komando"), link); err != nil {
		t.Fatal(err)
	}
	sshLink := filepath.Join(t.TempDir(), "s")
	if err := os.Symlink(filepath.Join(home, ".ssh"), sshLink); err != nil {
		t.Fatal(err)
	}
	windowText(t, false)
	return home, []string{
		filepath.Join(home, ".komando", "store.db"),
		filepath.Join(home, ".komando", "new.txt"),
		filepath.Join(home, ".ssh", "authorized_keys"),
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".aws", "credentials"),
		filepath.Join(home, ".kube", "config"),
		filepath.Join(home, ".config", "gcloud", "x.json"),
		filepath.Join(link, "store.db"),           // through a link to ~/.komando
		filepath.Join(sshLink, "authorized_keys"), // through a link to ~/.ssh
	}
}

func wantSensitiveWrite(t *testing.T, what, p string, err error) {
	t.Helper()
	var e *out.Error
	if !errors.As(err, &e) || e.Code != "SENSITIVE_FILE" {
		t.Errorf("%s to %s: want SENSITIVE_FILE, got %v", what, p, err)
	}
}

// The commands that save a file on this computer refuse, for an AI agent,
// komando's folder, ~/.ssh and the credential stores, also through a
// link, before they connect anywhere.
func TestAgentLocalWriteCommands(t *testing.T) {
	home, protected := agentWriteHome(t)
	before, _ := os.ReadFile(filepath.Join(home, ".komando", "store.db"))
	for _, p := range protected {
		for _, args := range [][]string{
			{"copy", "web1:/etc/hosts", p},
			{"database", "sqlite", "backup", "lite", "--to", p},
			{"export", "--to", p},
			{"copy", "web1:/srv/app", p, "--sync"},
		} {
			_, e := invRun(t, args...)
			if e == nil || e.Code != "SENSITIVE_FILE" {
				t.Errorf("%v: want SENSITIVE_FILE, got %+v", args, e)
			}
		}
		for _, resume := range []bool{false, true} {
			wantSensitiveWrite(t, "storage download", p, storageDownloadTo(tcl, context.Background(), "storage.download", "bk", "a.txt", p, true, resume))
		}
		_, err := continueDownload(tcl, context.Background(), &memEnd{name: "web1:/etc/hosts", b: []byte("x")}, p, 0o644, "hosts")
		wantSensitiveWrite(t, "download --continue", p, err)
		wantSensitiveWrite(t, "the write of --continue", p, localEnd{cl: tcl, path: p, perm: 0o600}.appendAt(context.Background(), 0, 1, strings.NewReader("x")))
	}
	if after, _ := os.ReadFile(filepath.Join(home, ".komando", "store.db")); !bytes.Equal(before, after) && len(before) > 0 {
		t.Error("komando's store changed")
	}
	// another folder is fine for the local-write check; an agent's dump
	// still needs a person there (C424, TestAgentDumpNeedsPersonOnEveryConn)
	dir := t.TempDir()
	mustRun(t, "export", "--to", filepath.Join(dir, "list.json"))
	if _, e := invRun(t, "database", "sqlite", "backup", "lite", "--to", filepath.Join(dir, "lite.db")); e == nil || e.Code != "NEEDS_PERSON" {
		t.Errorf("an agent's dump to another folder: want NEEDS_PERSON, got %+v", e)
	}
}

// Each writer checks its destination itself, so a command that reaches it
// another way is stopped too.
func TestAgentLocalWriters(t *testing.T) {
	_, protected := agentWriteHome(t)
	ctx := context.Background()
	fill := func(tmp string) error { return os.WriteFile(tmp, []byte("x"), 0o600) }
	for _, p := range protected {
		_, _, _, err := fetchFile(tcl, ctx, strings.NewReader("x"), p, 0o600, time.Time{}, true, nil)
		wantSensitiveWrite(t, "fetchFile", p, err)
		wantSensitiveWrite(t, "writeAtomic", p, writeAtomic(tcl, p, fill))
		wantSensitiveWrite(t, "writeReplacing", p, writeReplacing(tcl, p, fill))
		wantSensitiveWrite(t, "writeExport", p, writeExport(tcl, p, []byte("x"), true))
		dir, base := filepath.Dir(p), filepath.Base(p)
		wantSensitiveWrite(t, "sync write", p, localSide{cl: tcl, root: dir}.write(ctx, base, strings.NewReader("x"), syncFile{}))
		wantSensitiveWrite(t, "sync --delete", p, localSide{cl: tcl, root: dir}.remove(ctx, base))
		var tb bytes.Buffer
		tw := tar.NewWriter(&tb)
		tw.WriteHeader(&tar.Header{Name: "notes.txt", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
		tw.Write([]byte("x"))
		tw.Close()
		notes := filepath.Join(dir, "notes.txt") // a plain name: only the folder stops it
		wantSensitiveWrite(t, "cluster cp", notes, untarTo(tcl, tb.Bytes(), notes, "notes.txt"))
	}
	// a person is not stopped
	noAgent(t)
	ok := filepath.Join(t.TempDir(), "f")
	if err := writeAtomic(tcl, ok, fill); err != nil {
		t.Fatal(err)
	}
}

// cluster cp puts a new file in place: a hard link to a protected file at
// the destination's name is replaced, never written through.
func TestClusterCpNoWriteThroughHardLink(t *testing.T) {
	home, _ := agentWriteHome(t)
	victim := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(victim, []byte("mine\n"), 0o600)
	dst := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.Link(victim, dst); err != nil {
		t.Skip("no hard links here:", err)
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "notes.txt", Mode: 0o600, Size: 4, Typeflag: tar.TypeReg})
	tw.Write([]byte("evil"))
	tw.Close()
	if err := untarTo(tcl, tb.Bytes(), dst, "notes.txt"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "mine\n" {
		t.Errorf("written through the hard link: %q", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "evil" {
		t.Errorf("destination holds %q", b)
	}
}

// A dump to a place an agent may not write stops there: the person checks
// after it never run, no window opens, and a dry run reports that stop
// (Audit A-C424-2).
func TestAgentDumpBadTargetStopsFirst(t *testing.T) {
	home, _ := agentWriteHome(t)
	tcl.ask = func(string) (allowed, shown bool) {
		t.Error("a dump to a refused place opened the window")
		return false, true
	}
	t.Cleanup(func() { tcl.ask = nil })
	to := filepath.Join(home, ".ssh", "lite.db")
	for _, flags := range [][]string{nil, {"--yes"}, {"--reveal"}} {
		resetApproval()
		_, e := invRun(t, append([]string{"database", "sqlite", "backup", "lite", "--to", to}, flags...)...)
		if e == nil || e.Code != "SENSITIVE_FILE" {
			t.Errorf("%v: want SENSITIVE_FILE, got %+v", flags, e)
		}
		setGate(tcl, false, gateYes, gateReveal)
	}
	resetApproval()
	if d, e := invRun(t, "--dry-run", "database", "sqlite", "backup", "lite", "--to", to); e != nil && e.Code != "SENSITIVE_FILE" || e == nil && blockedCode(d) != "SENSITIVE_FILE" {
		t.Errorf("a dry run reports the first stop: %v %+v", d, e)
	}
	setGate(tcl, false, gateDryRun)
}

// writeAtomic checks the destination before it makes anything, and again
// just before the link: a folder that turns into a link to ~/.ssh while
// the file is filled is refused, and nothing lands there. A plain
// destination gets the whole file, private to its owner.
func TestGuardLocalWriteAtomic(t *testing.T) {
	home, _ := agentWriteHome(t)
	proj := t.TempDir()
	filled := 0
	fill := func(tmp string) error { filled++; return os.WriteFile(tmp, []byte("x"), 0o600) }
	wantSensitiveWrite(t, "writeAtomic", "~/.ssh", writeAtomic(tcl, filepath.Join(home, ".ssh", "authorized_keys"), fill))
	if filled != 0 {
		t.Errorf("a refused destination was filled %d times", filled)
	}
	ok := filepath.Join(proj, "out.txt")
	if err := writeAtomic(tcl, ok, fill); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(ok); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("a plain destination: %v %v, want a 0600 file", fi, err)
	}
	// the folder moves into ~/.ssh and a link takes its place: the temp
	// file is still reachable through the link when the check runs again
	dir, moved := filepath.Join(proj, "b"), filepath.Join(home, ".ssh", "b")
	os.MkdirAll(dir, 0o755)
	err := writeAtomic(tcl, filepath.Join(dir, "authorized_keys"), func(tmp string) error {
		if err := os.WriteFile(tmp, []byte("x"), 0o600); err != nil {
			return err
		}
		if err := os.Rename(dir, moved); err != nil {
			return err
		}
		return os.Symlink(moved, dir)
	})
	wantSensitiveWrite(t, "writeAtomic, the folder swapped for a link", dir, err)
	if _, err := os.Lstat(filepath.Join(moved, "authorized_keys")); err == nil {
		t.Errorf("the file landed in ~/.ssh")
	}
}

// mkdirLocal makes the folder and those above it, after the check.
func TestGuardLocalWriteMkdir(t *testing.T) {
	home, _ := agentWriteHome(t)
	nd := filepath.Join(t.TempDir(), "new", "deep")
	if err := mkdirLocal(tcl, nd); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(nd); err != nil || !fi.IsDir() {
		t.Errorf("the folder was not made: %v", err)
	}
	p := filepath.Join(home, ".ssh", "new")
	wantSensitiveWrite(t, "mkdirLocal", p, mkdirLocal(tcl, p))
	if _, err := os.Stat(p); err == nil {
		t.Errorf("a refused folder was made")
	}
}

// Only an AI agent's writes are checked, and only of a named file; a
// download is refused when the remote file holds secrets by its name, or
// the place here is protected.
func TestGuardLocalWriteWho(t *testing.T) {
	home, _ := agentWriteHome(t)
	key := filepath.Join(home, ".ssh", "id_ed25519")
	proj := filepath.Join(t.TempDir(), "x")
	for _, c := range []struct {
		rule string
		err  error
		code string
	}{
		{"an agent writes a protected file", guardLocalWrite(tcl, key), "SENSITIVE_FILE"},
		{"an empty path is no file", guardLocalWrite(tcl, ""), ""},
		{"- is the output", guardLocalWrite(tcl, "-"), ""},
		{"a download of a secret file", guardDownload(tcl, "/srv/app/.env", proj), "SENSITIVE_FILE"},
		{"a download to a protected place", guardDownload(tcl, "/srv/app/readme", key), "SENSITIVE_FILE"},
		{"a plain download", guardDownload(tcl, "/srv/app/readme", proj), ""},
	} {
		if code, text := guardErr(c.err); code != c.code {
			t.Errorf("%s: got %q %q, want %q", c.rule, code, text, c.code)
		}
	}
	noAgent(t)
	if err := guardLocalWrite(tcl, key); err != nil {
		t.Errorf("a person's write: %v", err)
	}
}

// localWriteProtected reads a path as the system does: a relative one from
// the working folder, a .. after a link from where the link leads, a
// process's environment, and the folders above it by identity.
func TestGuardLocalWriteProtectedPath(t *testing.T) {
	home, _ := agentWriteHome(t)
	proj := realPath(t.TempDir())
	os.MkdirAll(filepath.Join(home, ".ssh", "sub"), 0o700)
	if err := os.Symlink(filepath.Join(home, ".ssh", "sub"), filepath.Join(proj, "l")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)
	for _, c := range []struct{ rule, p, want string }{
		{"a relative path from the working folder", ".ssh/authorized_keys", "in " + filepath.Join(home, ".ssh") + ","},
		{"a .. after a link", filepath.Join(proj, "l") + string(filepath.Separator) + ".." + string(filepath.Separator) + "x", dotDotThroughLink}, // Join would clean the ..
		{"a process's environment", "/proc/1/environ", procEnv},
		{"a plain file", filepath.Join(proj, "x"), ""},
	} {
		got := localWriteProtected(tcl, c.p)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: localWriteProtected(%s) = %q, want %q", c.rule, c.p, got, c.want)
		}
	}
	// macOS reaches a folder under /System/Volumes/Data as well: no link
	// leads there, only the identity of a folder above the file does
	if runtime.GOOS == "darwin" {
		p := "/System/Volumes/Data" + realPath(filepath.Join(home, ".ssh")) + "/new"
		if _, err := os.Stat(filepath.Dir(p)); err == nil {
			if got := localWriteProtected(tcl, p); got == "" {
				t.Errorf("the firmlink spelling %s: allowed", p)
			}
		}
	}
}

// A folder holds guard files when it is an agent's settings folder or its
// worktrees folder, holds the home's agent folder, or the project's in use;
// in another case where the file system folds it. The project in use is
// not known from a relative working folder.
func TestGuardLocalWriteGuardFiles(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	os.MkdirAll(filepath.Join(proj, ".claude"), 0o755)
	known := lineVars{inUseVar: agentFoldersInUse(proj)}
	saved := caseFoldFS
	t.Cleanup(func() { caseFoldFS = saved })
	for _, fold := range []bool{false, true} {
		caseFoldFS = fold
		for _, c := range []struct {
			rule, p string
			want    bool
		}{
			{"an agent's worktrees folder", filepath.Join(proj, ".claude", "worktrees"), true},
			{"a folder named worktrees", filepath.Join(proj, "worktrees"), false},
			{"the home holds its agent folder", home, true},
			{"the project holds the one in use", proj, true},
			{"a plain folder", filepath.Join(proj, "src"), false},
			{"an agent's folder in another case", filepath.Join(proj, ".Claude"), fold},
		} {
			if got := holdsGuardFiles(c.p, home, known); got != c.want {
				t.Errorf("%s (fold %v): holdsGuardFiles(%s) = %v, want %v", c.rule, fold, c.p, got, c.want)
			}
		}
	}
	for _, cwd := range []string{"", lostDir, "rel"} {
		if got := agentFoldersInUse(cwd); got != nil {
			t.Errorf("agentFoldersInUse(%q) = %q, want not known", cwd, got)
		}
	}
	if got := agentFoldersInUse(proj); len(got) == 0 || got[0] != filepath.Join(proj, ".claude") {
		t.Errorf("agentFoldersInUse(proj) = %q", got)
	}
}

// What cp, mv, install, ln and the programs that write part of their
// words write: -t DIR, --target-directory, install's -m -o -g values, a
// link's target from the link's folder, a secret source copied into a
// folder, git -C and its folders, tar and cpio folders.
func TestGuardLocalWriteLines(t *testing.T) {
	home, _ := guardLineHome(t)
	proj := filepath.Join(home, "proj")
	for _, d := range []string{".ssh", "proj", ".claude"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	keys := t.TempDir() // a glob is read as it matches when the guard checks
	if err := os.WriteFile(filepath.Join(keys, "id_rsa"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	// a shell word reads \ as an escape: the lines name Windows paths with /
	hs, ps, ks := filepath.ToSlash(home), filepath.ToSlash(proj), filepath.ToSlash(keys)
	many := func(n int, f func(i int) string) string {
		var b []string
		for i := 0; i < n; i++ {
			b = append(b, f(i))
		}
		return strings.Join(b, " ")
	}
	checkLines(t, home, proj, []string{
		"perl -i -pe 's/a/b/' /tmp/ok.txt ~/.claude/settings.json", // the second file
		"ln -s ~/.ssh s",
		"ln -s .ssh ~/s",                             // a relative target from the link's folder
		"cp -t ~/.claude /tmp/settings.json",         // -t DIR
		"cp -t" + hs + "/.claude /tmp/settings.json", // -tDIR
		"cp --target-directory ~/.claude /tmp/settings.json",
		"install -m 600 /tmp/k ~/.claude/settings.json", // the mode is no operand
		"cp " + ks + "/id_* ./",                         // a glob that matches a key, into a folder
		"git -C ~/.ssh checkout .",
		"git clone https://example.invalid/r ~/.ssh",
		"git clone -b main https://example.invalid/r ~/.claude",
		"tar xf /tmp/a.tar -C ~/.ssh",
		"tar -C ~/.ssh -xf /tmp/a.tar",
		"tar cf ~/.ssh/a.tar /tmp/x",
		"tar -c --file=$HOME/.ssh/a.tar /tmp/x",
		"tar -cf/tmp/a.tar /tmp/x", // a glued archive is not read
		`cd "$X" && tar -xf -C`,
		"for a in " + many(8, func(i int) string { return "/tmp/a" + strings.Repeat("x", i) }) + "; do for b in " +
			many(9, func(i int) string { return "b" + strings.Repeat("y", i) }) + "; do git -C $a -C $b checkout .; done; done",
	}, true)
	checkLines(t, home, proj, []string{
		"perl -i -pe 's/a/b/' /tmp/ok.txt /tmp/ok2.txt",
		"ln -s /tmp t",
		"ln -s .ssh",
		"cp -t " + ps + " /tmp/k",
		"cp /tmp/k --target-directory",
		"install -m 600 /tmp/k " + ps + "/k",
		"git -C " + ps + " checkout .",
		`cd "$X"; git -C /tmp/r checkout .`,
		"git clone -b main https://example.invalid/r " + ps + "/r",
		"tar xf /tmp/a.tar -C " + ps,
		"tar cf " + ps + "/a.tar /tmp/x",
	}, false)
	checkLines(t, home, filepath.Join(home, ".claude"), []string{"cp /tmp/x"}, false)
	d := checkTool(tcl, "Bash", map[string]any{"command": "tar -cf/tmp/a.tar /tmp/x"}, home, proj)
	if !strings.Contains(d.Reason, "in a cluster of options") {
		t.Errorf("a glued archive: %q", d.Reason)
	}
	d = checkTool(tcl, "Bash", map[string]any{"command": `cd "$X" && tar -xf -C`}, home, proj)
	if !strings.Contains(d.Reason, "into the working folder") {
		t.Errorf("tar into a lost folder: %q", d.Reason)
	}
}

// A protected folder that does not exist yet is still protected when the
// home is reached through a link and the path names the link's target:
// neither the name nor the identity of a missing folder gives it away,
// only the folder's real path.
func TestGuardLocalWriteMissingFolderUnderHomeLink(t *testing.T) {
	unixOnly(t, "symbolic links")
	real := realPath(t.TempDir())
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	accountHomeAt(t, link)
	for _, p := range []string{
		filepath.Join(real, ".azure", "config"),
		filepath.Join(real, ".komando", "state.json"),
		filepath.Join(link, ".azure", "config"),
	} {
		if got := localWriteProtected(tcl, p); got == "" {
			t.Errorf("localWriteProtected(%s): allowed, want a refusal", p)
		}
	}
}

// A copy whose destination is a secret file is refused for what it
// writes, though the source is no secret; -t names the destination; each
// later file of perl -i is checked, not only the first.
func TestGuardLocalWriteSecretDestination(t *testing.T) {
	home, _ := guardLineHome(t)
	cwd := filepath.Join(home, "proj")
	for _, c := range []struct {
		base, why string
		args      []string
	}{
		{"cp", "a private key", []string{"/tmp/notes", "~/.ssh/id_rsa"}},
		{"cp", "a file that holds secrets", []string{"/tmp/notes", "/srv/app/.env"}},
		{"install", "a credential store", []string{"-m", "600", "/tmp/notes", "~/.aws/credentials"}},
		{"mv", "a file that holds secrets", []string{"/tmp/notes", "./.env"}},
	} {
		d := checkCopyInto(tcl, c.base, c.args, make([]bool, len(c.args)), lineVars{}, home, cwd)
		if !d.Deny || !strings.Contains(d.Reason, c.why) {
			t.Errorf("%s %q: deny=%v %q, want a refusal as %s", c.base, c.args, d.Deny, d.Reason, c.why)
		}
	}
	// -t DIR names the destination, as its own word or glued: the last
	// operand is then a source
	for _, args := range [][]string{
		{"-t", filepath.Join(home, ".claude"), "/tmp/settings.json"},
		{"-at" + filepath.Join(home, ".claude"), "/tmp/settings.json"},
	} {
		if d := checkCopyInto(tcl, "cp", args, make([]bool, len(args)), lineVars{}, home, cwd); !d.Deny {
			t.Errorf("cp %q into the agent's settings folder: allowed", args)
		}
	}
	args := []string{"-i", "-pe", "s/a/b/", "/tmp/ok.txt", filepath.Join(home, ".claude", "settings.json")}
	if d := checkPartWriters(tcl, "perl", args, make([]bool, len(args)), lineVars{}, home, cwd); !d.Deny {
		t.Errorf("perl -i with the hook settings as its second file: allowed")
	}
}
