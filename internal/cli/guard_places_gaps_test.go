package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On a case-insensitive file system ~/.KOMANDO, ~/.SSH and a hook file in
// another case are the same places; on a case-sensitive one they are other
// names. The tests set caseFoldFS, so every system runs both. Where Go's
// filepath.Rel itself compares names in any case (Windows), the folder
// checks fold whatever caseFoldFS says, and that system never keeps case
// for the guard: there the half with case kept wants them folded.
func TestPlacesAreReadInAnyCaseWhereTheFileSystemFolds(t *testing.T) {
	home, _ := gapHome(t)
	komando := filepath.Join(home, ".KOMANDO", "state.json")
	ssh := filepath.Join(home, ".SSH", "notes.txt")
	docker := filepath.Join(home, ".DOCKER", "CONFIG.JSON")
	hook := filepath.Join(home, ".CLAUDE", "SETTINGS.JSON")

	withCaseFold(t, true)
	for _, p := range []string{komando, ssh, docker} {
		if why := secretPath(tcl, p, home); why == "" {
			t.Errorf("%s: want a secret where case is folded", p)
		}
	}
	if why := guardSelfWhy(hook); why != hookFileWhy {
		t.Errorf("a hook file in capitals where case is folded: got %q", why)
	}
	if why := guardSelfWhy(filepath.Join(home, ".CLAUDE")); why != agentFolderWhy {
		t.Errorf("an agent folder in capitals where case is folded: got %q", why)
	}

	withCaseFold(t, false)
	if rel, err := filepath.Rel(strings.ToUpper(home), home); err == nil && rel == "." {
		for _, p := range []string{komando, ssh} {
			if why := secretPath(tcl, p, home); why == "" {
				t.Errorf("%s: want a secret where filepath.Rel folds case", p)
			}
		}
		return
	}
	for _, p := range []string{komando, ssh, docker} {
		if why := secretPath(tcl, p, home); why != "" {
			t.Errorf("%s: another name where case is kept, got %q", p, why)
		}
	}
	if why := guardSelfWhy(hook); why != "" {
		t.Errorf("a hook file in capitals where case is kept: got %q", why)
	}
}

// samePath: two names of one file are one path; a name that is not there is
// compared as a cleaned path.
func TestSamePathReadsIdentity(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a.txt")
	b := filepath.Join(root, "b.txt")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !samePath(a, a) || samePath(a, b) {
		t.Error("two files are the same path only when they are one file")
	}
	link := filepath.Join(root, "link")
	if err := os.Link(a, link); err == nil {
		if !samePath(a, link) {
			t.Error("a hard link is the same file")
		}
	}
	soft := filepath.Join(root, "soft")
	if err := os.Symlink(a, soft); err == nil {
		if !samePath(a, soft) {
			t.Error("a link to a file is the same file")
		}
	}
	gone := filepath.Join(root, "gone", "x")
	if !samePath(gone, filepath.Join(root, "gone", ".", "x")) {
		t.Error("a name that is not there is compared as written, cleaned")
	}
	if samePath(gone, filepath.Join(root, "gone", "y")) || samePath(a, gone) {
		t.Error("other names that are not there are other paths")
	}
}

// guardPathAt joins a relative path to the working folder when it is known; with
// none, or a lost one, it is only cleaned.
func TestGuardPathAtNeedsAKnownFolder(t *testing.T) {
	home, proj := gapHome(t)
	sep := string(filepath.Separator)
	if got := guardPathAt(tcl, "x"+sep+".."+sep+"y", home, ""); got != "y" {
		t.Errorf("no working folder: got %q, want y", got)
	}
	if got := guardPathAt(tcl, "y", home, lostDir); got != "y" {
		t.Errorf("a lost working folder: got %q, want y", got)
	}
	if got := guardPathAt(tcl, "y", home, proj); got != filepath.Join(proj, "y") {
		t.Errorf("a known working folder: got %q", got)
	}
	if got := guardPathAt(tcl, filepath.Join(home, "z"), home, proj); got != filepath.Join(home, "z") {
		t.Errorf("an absolute path stays: got %q", got)
	}
}

// holdsProtected: the home folder holds komando's and ssh's folders, a project
// does not, a relative path is not read, and the folder this process runs in
// is no protected place when KOMANDO_HOME is not set.
func TestHoldsProtectedReadsFolders(t *testing.T) {
	home, proj := gapHome(t)
	if !holdsProtected(tcl, home, home) {
		t.Error("the home folder holds ~/.ssh")
	}
	if holdsProtected(tcl, proj, home) {
		t.Error("a project folder holds none")
	}
	if holdsProtected(tcl, filepath.Join("proj", "x"), home) {
		t.Error("a relative path is not read")
	}
	if holdsProtected(tcl, filepath.Join(home, ".ssh"), home) {
		t.Error("~/.ssh itself is not a folder that holds the protected one: it is the protected one")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if holdsProtected(tcl, filepath.Dir(wd), home) {
		t.Error("with no KOMANDO_HOME, the folder this process runs in is no protected place")
	}
}

// The agent folders of a project are those in its working folder and above it;
// the walk up ends at the root, and a relative folder names none.
func TestAgentFoldersInUseWalksUp(t *testing.T) {
	home, proj := gapHome(t)
	if err := os.MkdirAll(filepath.Join(proj, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(proj, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	var got []string
	within(t, "agentFoldersInUse", func() { got = agentFoldersInUse(deep) })
	if len(got) != 1 || got[0] != filepath.Join(proj, ".claude") {
		t.Errorf("agentFoldersInUse(%s) = %v, want the project's .claude", deep, got)
	}
	if got := agentFoldersInUse(filepath.Join("a", "b")); got != nil {
		t.Errorf("a relative folder: got %v", got)
	}
	within(t, "agentFoldersInUse at the root", func() { _ = agentFoldersInUse(filepath.VolumeName(home) + string(filepath.Separator)) })
}

// A folder holds guard files when it is an agent's folder, the worktrees
// folder in it, or holds one; a project folder with none does not.
func TestHoldsGuardFilesReadsFolders(t *testing.T) {
	home, proj := gapHome(t)
	if err := os.MkdirAll(filepath.Join(home, ".claude", "worktrees"), 0o755); err != nil {
		t.Fatal(err)
	}
	vars := lineVars{}
	for p, want := range map[string]bool{
		home:                           true, // holds ~/.claude
		filepath.Join(home, ".claude"): true,
		filepath.Join(home, ".claude", "worktrees"): true,
		proj:                             false,
		filepath.Join(proj, "worktrees"): false,
	} {
		if got := holdsGuardFiles(p, home, vars); got != want {
			t.Errorf("holdsGuardFiles(%s) = %v, want %v", p, got, want)
		}
	}
}

// An option that glues its value (-oFILE, --output=FILE, of=FILE) names the
// file the program writes.
func TestGuardLinesReadAValueGluedToItsOption(t *testing.T) {
	home, repo := guardLineHome(t)
	settings := filepath.ToSlash(filepath.Join(home, ".claude", "settings.json"))
	checkLines(t, home, repo, []string{
		"cc -o" + settings + " x.c",
		"curl --output=" + settings + " http://example.test/x",
		"dd of=" + settings,
		"cc -vo" + settings + " x.c",
	}, true)
	checkLines(t, home, repo, []string{
		"cc -o/tmp/out x.c",
		"curl --output=/tmp/out http://example.test/x",
		"dd of=/tmp/out",
		"komando list -o json",
	}, false)
}
