package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

func wantSensitive(t *testing.T, what string, err error) {
	t.Helper()
	var e *out.Error
	if !errors.As(err, &e) || e.Code != "SENSITIVE_FILE" {
		t.Errorf("%s: want SENSITIVE_FILE, got %v", what, err)
	}
}

// An agent's write is placed where the system places it: a relative path
// from the working folder, a .. after a link where the link leads, and the
// process environment of /proc. The walk up the folders of a path ends.
func TestLocalWriteProtectedPlacesThePath(t *testing.T) {
	home, _ := agentWriteHome(t)
	t.Chdir(home)
	if why := localWriteProtected(tcl, filepath.Join(".ssh", "id_new")); why == "" {
		t.Error("a relative path into ~/.ssh, from the working folder")
	}
	if why := localWriteProtected(tcl, filepath.Join("proj", "a.txt")); why != "" {
		t.Errorf("a relative path to an ordinary folder: %q", why)
	}
	if why := localWriteProtected(tcl, "/proc/self/environ"); why != procEnv {
		t.Errorf("/proc/self/environ: got %q, want %q", why, procEnv)
	}

	// a .. after a link leaves from where the link leads
	base := t.TempDir()
	deep := filepath.Join(base, "real", "deep")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(deep, filepath.Join(base, "lnk")); err != nil {
		t.Fatal(err)
	}
	through := filepath.Join(base, "lnk") + string(filepath.Separator) + ".." + string(filepath.Separator) + "x"
	if why := localWriteProtected(tcl, through); why != dotDotThroughLink {
		t.Errorf("a .. after a link: got %q, want %q", why, dotDotThroughLink)
	}
	sep := string(filepath.Separator)
	plain := base + sep + "real" + sep + ".." + sep + "y"
	if why := localWriteProtected(tcl, plain); why != "" {
		t.Errorf("a .. after a plain folder: got %q", why)
	}

	within(t, "localWriteProtected", func() {
		if why := localWriteProtected(tcl, filepath.Join(base, "a", "b", "c")); why != "" {
			t.Errorf("a path in a temp folder: %q", why)
		}
	})
}

// guardLocalWrite checks an agent's destination only: not an empty path, not -
// (standard output), and not a person.
func TestGuardLocalWriteChecksAnAgentsRealDestination(t *testing.T) {
	home, protected := agentWriteHome(t)
	t.Chdir(filepath.Join(home, ".ssh")) // so an empty path or - that were read as files would be in ~/.ssh
	for _, p := range []string{"", "-"} {
		if err := guardLocalWrite(tcl, p); err != nil {
			t.Errorf("guardLocalWrite(%q) = %v, want none", p, err)
		}
	}
	wantSensitive(t, "a file of ~/.ssh by a relative name", guardLocalWrite(tcl, "id_new"))
	wantSensitive(t, "a file of ~/.ssh by its full path", guardLocalWrite(tcl, protected[2]))
	noAgent(t)
	if err := guardLocalWrite(tcl, protected[2]); err != nil {
		t.Errorf("a person is not stopped: %v", err)
	}
}

// mkdirLocal and guardDownload check before they act: a folder in a protected
// place is not made, a sensitive remote file is not fetched.
func TestMkdirLocalAndGuardDownloadCheckFirst(t *testing.T) {
	home, protected := agentWriteHome(t)
	made := filepath.Join(home, ".ssh", "newdir")
	wantSensitive(t, "mkdirLocal in ~/.ssh", mkdirLocal(tcl, made))
	if _, err := os.Stat(made); err == nil {
		t.Error("the folder in ~/.ssh was made")
	}
	ok := filepath.Join(t.TempDir(), "a", "b")
	if err := mkdirLocal(tcl, ok); err != nil {
		t.Fatalf("mkdirLocal of an ordinary folder: %v", err)
	}
	if fi, err := os.Stat(ok); err != nil || !fi.IsDir() {
		t.Errorf("the folder was not made: %v", err)
	}

	wantSensitive(t, "a download to ~/.ssh", guardDownload(tcl, "web1:/srv/app/a.txt", protected[2]))
	if err := guardDownload(tcl, "web1:/home/u/.env", filepath.Join(t.TempDir(), "env.txt")); err == nil {
		t.Error("a download of a file that is secret by its name must be refused")
	}
	if err := guardDownload(tcl, "web1:/srv/app/a.txt", filepath.Join(t.TempDir(), "a.txt")); err != nil {
		t.Errorf("an ordinary download: %v", err)
	}
}

// writeAtomic checks the destination first, before it makes or fills anything,
// and again just before the file is put in place; a write that goes through
// leaves the complete file.
func TestWriteAtomicChecksTwiceAndWrites(t *testing.T) {
	home, protected := agentWriteHome(t)
	called := 0
	fill := func(tmp string) error {
		called++
		return os.WriteFile(tmp, []byte("data\n"), 0o600)
	}
	wantSensitive(t, "writeAtomic into ~/.ssh", writeAtomic(tcl, protected[2], fill))
	if called != 0 {
		t.Error("the destination is checked before anything is filled")
	}

	// a destination that turns into a link to ~/.ssh while the file is filled
	dest := filepath.Join(t.TempDir(), "out.txt")
	swap := func(tmp string) error {
		if err := os.WriteFile(tmp, []byte("data\n"), 0o600); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(home, ".ssh", "authorized_keys2"), dest)
	}
	wantSensitive(t, "a destination that became a link to ~/.ssh", writeAtomic(tcl, dest, swap))

	// an ordinary destination: the file is there and complete, for an agent and a person
	for _, person := range []bool{false, true} {
		if person {
			noAgent(t)
		}
		p := filepath.Join(t.TempDir(), "new.txt")
		if err := writeAtomic(tcl, p, fill); err != nil {
			t.Fatalf("person=%v: %v", person, err)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != "data\n" {
			t.Errorf("person=%v: the file is %q (%v)", person, b, err)
		}
	}
}

// What cp, mv, install, rsync, tar, unzip, git and sqlite3 write is read by
// their options, so a destination of an option does not look like a source.
func TestGuardLinesOfWritingProgramsReadTheirOptions(t *testing.T) {
	home, proj := gapHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	checkLines(t, home, proj, []string{
		// the destination by an option
		`cp --target-directory ~/.ssh a.txt`,
		`cp --target-directory=~/.ssh a.txt`,
		`cp -t ~/.ssh a.txt`,
		`cp -t~/.ssh a.txt`,
		`cp -at ~/.ssh a.txt`,
		`mv -t ~/.ssh a.txt`,
		`install -m 644 a.txt ~/.ssh/authorized_keys2`,
		`install -t ~/.ssh a.txt`,
		`cp -r src ~/.ssh`,
		`rsync -a src/ ~/.ssh/`,
		// a source that is a secret
		`cp ~/.ssh/id_ed25519 out.txt`,
		`cp -- ~/.ssh/id_ed25519 out.txt`,
		// archives and the names that come out of them
		`tar -xf a.tar -C ~/.ssh`,
		`tar xf a.tar -C ~/.ssh`,
		`tar -C ~/.ssh -xf a.tar`,
		`tar --directory=~/.ssh -xf a.tar`,
		`tar -cf ~/.ssh/a.tar src`,
		`tar cf ~/.komando/a.tar src`,
		`unzip a.zip -d ~/.ssh`,
		`git clone https://example.com/y.git ~/.ssh/y`,
		`git -C ~/.ssh init`,
		`git worktree add ~/.ssh/w`,
		`git bundle create ~/.ssh/b.bundle HEAD`,
		`sqlite3 ~/.komando/store.db "select 1"`,
		`perl -i -pe 's/a/b/' ~/.ssh/authorized_keys2`,
		`ruby -i -pe 1 ~/.ssh/authorized_keys2`,
	}, true)
	checkLines(t, home, proj, []string{
		`cp a.txt /tmp/out`,
		`cp --target-directory /tmp/out a.txt`,
		`cp -t /tmp/out a.txt b.txt`,
		`cp a.txt --target-directory`,
		`install -m 644 a.txt /tmp/out/a.txt`,
		`mv a.txt b.txt`,
		`rsync -a src/ /tmp/dest/`,
		`tar -xf a.tar -C /tmp/out`,
		`tar xzf a.tar`,
		`tar -tf a.tar`,
		`tar -cf /tmp/a.tar src`,
		`unzip a.zip -d /tmp/out`,
		`unzip -l a.zip`,
		`git clone https://example.com/y.git /tmp/y`,
		`git -C /tmp/r status`,
		`git status`,
		`git worktree add /tmp/w`,
		`git bundle create /tmp/b.bundle HEAD`,
		`sqlite3 /tmp/x.db "select 1"`,
		`perl -i -pe 1 /tmp/a`,
		`ruby -i -pe 1 /tmp/a`,
	}, false)
}

// tar's letters that take a value take the next words in turn, I among
// them (bsdtar 3.5, run on 2026-12-01: tar xfIC A LIST DIR extracts into
// DIR). After a letter only one tar reads with a value (GNU -H, bsdtar
// -s), the folder may be either of two words: both are checked.
func TestGuardTarClusterValuesInTurn(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`tar xfIC a.tar list.txt ~`,
		`tar xIfC list.txt a.tar ~`,
		`tar xfIC a.tar list.txt ~/.ssh`,
		`tar cIf list.txt ~/.bashrc notes.txt`,
		`tar xfHC a.tar posix ~`,
		`tar xfsC a.tar ,x,y, ~`,
		`tar xfHC a.tar ~ /tmp/out`,
	}, true)
	checkLines(t, home, repo, []string{
		`tar xfIC a.tar list.txt /tmp/out`,
		`tar xzvf a.tar.gz -C /tmp/out`,
		`tar czf /tmp/a.tgz src`,
		`tar -xf a.tar -H posix -C /tmp/out`,
		`tar xfHC a.tar posix /tmp/out`,
		`tar xfsC a.tar ,x,y, /tmp/out`,
	}, false)
}
