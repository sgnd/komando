package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/storex"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSyncCopiesOnlyChanges(t *testing.T) {
	setGate(tcl, false, gateDryRun)
	src, dst := t.TempDir(), t.TempDir()
	writeTree(t, src, map[string]string{"a.txt": "one", "dir/b.txt": "two", ".git/HEAD": "x", "c.log": "log"})
	ctx := context.Background()
	o := syncOpts{exclude: []string{".git", "*.log"}}
	r, err := runSync(tcl, ctx, localSide{tcl, src}, localSide{tcl, dst}, "src", "dst", o)
	if err != nil || r.Copied != 2 || r.Updated != 0 {
		t.Fatalf("first sync: %+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".git/HEAD")); !os.IsNotExist(err) {
		t.Error("excluded folder was copied")
	}
	r, _ = runSync(tcl, ctx, localSide{tcl, src}, localSide{tcl, dst}, "src", "dst", o)
	if r.Copied+r.Updated != 0 || r.Unchanged != 2 {
		t.Errorf("second sync must copy nothing: %+v", r)
	}
	writeTree(t, src, map[string]string{"a.txt": "one, longer"})
	os.Remove(filepath.Join(src, "dir/b.txt"))
	writeTree(t, dst, map[string]string{"extra.txt": "only in dst"})
	r, _ = runSync(tcl, ctx, localSide{tcl, src}, localSide{tcl, dst}, "src", "dst", syncOpts{delete: true, exclude: o.exclude, emptied: []string{"dir"}}) // dir/ is empty on purpose (C124)
	if r.Updated != 1 || r.Deleted != 2 {
		t.Errorf("update + delete: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a.txt")); string(b) != "one, longer" {
		t.Errorf("a.txt = %q", b)
	}
}

func TestSyncDryRunAndOnlyNew(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	writeTree(t, src, map[string]string{"new.txt": "n", "same.txt": "changed in src"})
	writeTree(t, dst, map[string]string{"same.txt": "mine"})
	old := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(dst, "same.txt"), old, old)
	setGate(tcl, true, gateDryRun)
	r, _ := runSync(tcl, context.Background(), localSide{tcl, src}, localSide{tcl, dst}, "s", "d", syncOpts{})
	setGate(tcl, false, gateDryRun)
	if r.Copied != 1 || r.Updated != 1 {
		t.Errorf("dry run plan: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dst, "new.txt")); !os.IsNotExist(err) {
		t.Error("dry run wrote a file")
	}
	r, _ = runSync(tcl, context.Background(), localSide{tcl, src}, localSide{tcl, dst}, "s", "d", syncOpts{onlyNew: true})
	if r.Copied != 1 || r.Kept != 1 {
		t.Errorf("onlyNew: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "same.txt")); string(b) != "mine" {
		t.Error("onlyNew replaced an existing file")
	}
}

func TestExcluded(t *testing.T) {
	for rel, want := range map[string]bool{
		".git/HEAD": true, "src/.git/x": true, "app.log": true, "logs/app.log": true,
		"node_modules/a/b.js": true, "src/main.go": false, "README.md": false,
	} {
		if got := excluded(rel, []string{".git", "*.log", "node_modules"}); got != want {
			t.Errorf("excluded(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestRevokeTarget(t *testing.T) {
	st := testState()
	st.Keys = map[string]*store.Key{"old": {Name: "old", PublicKey: "ssh-ed25519 AAAAblob1 me@x"}}
	if blob, _, k, err := revokeTarget(st, "old"); err != nil || blob != "AAAAblob1" || k == nil {
		t.Errorf("keychain key: %q %v %v", blob, k, err)
	}
	if blob, _, k, err := revokeTarget(st, "ssh-rsa AAAAblob2 budi"); err != nil || blob != "AAAAblob2" || k != nil {
		t.Errorf("key line: %q %v", blob, err)
	}
	pub := filepath.Join(t.TempDir(), "k.pub")
	os.WriteFile(pub, []byte("ssh-ed25519 AAAAblob3 file\n"), 0o644)
	if blob, _, _, err := revokeTarget(st, pub); err != nil || blob != "AAAAblob3" {
		t.Errorf(".pub file: %q %v", blob, err)
	}
	if _, _, _, err := revokeTarget(st, "nonsense"); err == nil {
		t.Error("nonsense must be refused")
	}
}

// memSide is a remote sync side held in memory: its keys are exactly what
// a storage listing gives, so a test can hand sync any key.
type memSide struct {
	mu      *sync.Mutex
	files   map[string]syncFile
	written []string
	removed []string
}

func newMemSide(keys ...string) *memSide {
	m := &memSide{mu: &sync.Mutex{}, files: map[string]syncFile{}}
	for _, k := range keys {
		m.files[k] = syncFile{Size: 1}
	}
	return m
}

func (m *memSide) list(context.Context) (map[string]syncFile, error) { return m.files, nil }
func (m *memSide) open(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("x")), nil
}
func (m *memSide) write(_ context.Context, rel string, r io.Reader, _ syncFile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	io.Copy(io.Discard, r)
	m.written = append(m.written, rel)
	return nil
}
func (m *memSide) remove(_ context.Context, rel string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removed = append(m.removed, rel)
	return nil
}

// A source key that does not name one path the same way on both sides
// (an empty part, . or .., a slash at either end) stops the whole sync
// before anything is copied or deleted, in a dry run too.
func TestSyncRefusesUncleanSourceKey(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	for _, dry := range []bool{false, true} {
		setGate(tcl, dry, gateDryRun)
		for _, key := range []string{"a//b/x", "/x", "./x", "a/./x", "a/../x", "../x", "a/"} {
			dst := t.TempDir()
			writeTree(t, dst, map[string]string{"a/b/x": "x", "keep/y": "y"})
			r, err := runSync(tcl, context.Background(), newMemSide("keep/y", key), localSide{tcl, dst}, "files-s3:", "dst", syncOpts{delete: true})
			e := toErr(err)
			if e == nil || e.Code != "UNSAFE_PATH" || !strings.Contains(e.Message, `"`+key+`"`) || r != nil {
				t.Errorf("dry=%v key %q: %+v %v", dry, key, r, err)
				continue
			}
			if !exists(t, filepath.Join(dst, "a/b/x")) || !exists(t, filepath.Join(dst, "keep/y")) {
				t.Errorf("dry=%v key %q: a file was deleted", dry, key)
			}
		}
	}
	setGate(tcl, false, gateDryRun)

	// clean keys sync as before, down and up
	dst := t.TempDir()
	writeTree(t, dst, map[string]string{"a/b/x": "x", "old/z": "z"})
	r, err := runSync(tcl, context.Background(), newMemSide("a/b/x", "a/b/y", "old/z"), localSide{tcl, dst}, "files-s3:", "dst", syncOpts{delete: true})
	if err != nil || !exists(t, filepath.Join(dst, "a/b/y")) || !exists(t, filepath.Join(dst, "a/b/x")) {
		t.Fatalf("clean keys down: %+v %v", r, err)
	}
	// up: a destination key is never refused (it is removed or kept by its exact name)
	src := t.TempDir()
	writeTree(t, src, map[string]string{"a/x": "x"})
	up := newMemSide("a/x", "b//y")
	if r, err := runSync(tcl, context.Background(), localSide{tcl, src}, up, src, "files-s3:", syncOpts{}); err != nil || len(up.removed) != 0 {
		t.Fatalf("up beside a key with a double slash: %+v %v", r, err)
	}
}

// syncPaths is the plan of a sync as "op path" lines.
func syncPaths(r *syncResult) []string {
	var acts []string
	if r != nil {
		for _, a := range r.Actions {
			acts = append(acts, a.Op+" "+a.Path)
		}
	}
	return acts
}

// A server folder spelled with /./, // or a slash or /. at the end is
// the same folder: its files are named from it, so --delete removes only
// files the server does not have. Down (and as a dry run), and up to
// several servers, where the server is the destination.
func TestSyncSFTPFolderSpelling(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	sc := localSFTP(t)
	ctx := context.Background()
	base := t.TempDir()
	writeTree(t, filepath.Join(base, "site"), map[string]string{"a.txt": "a", "b/c.txt": "c"})
	spellings := []string{base + "/./site", base + "//site", base + "/site/.", base + "/site/", base + "/site"}
	for _, root := range spellings {
		for _, dry := range []bool{true, false} {
			setGate(tcl, dry, gateDryRun)
			dst := t.TempDir()
			writeTree(t, dst, map[string]string{"a.txt": "a", "old.txt": "o"})
			os.Chtimes(filepath.Join(dst, "a.txt"), time.Now().Add(time.Hour), time.Now().Add(time.Hour))
			r, err := runSync(tcl, ctx, sftpSide{cl: tcl, sc: sc, root: root}, localSide{tcl, dst}, "web1:"+root, dst, syncOpts{delete: true})
			if got := strings.Join(syncPaths(r), ", "); err != nil || got != "copy b/c.txt, delete old.txt" {
				t.Errorf("down from %s (dry %v): %s %v", root, dry, got, err)
				continue
			}
			if !exists(t, filepath.Join(dst, "a.txt")) || exists(t, filepath.Join(dst, "old.txt")) == !dry {
				t.Errorf("down from %s (dry %v): a.txt or old.txt wrong after the run", root, dry)
			}
		}
	}
	setGate(tcl, false, gateDryRun)
	src := t.TempDir()
	writeTree(t, src, map[string]string{"a.txt": "a"})
	os.Chtimes(filepath.Join(src, "a.txt"), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	for _, root := range spellings {
		root = base + strings.Replace(strings.TrimPrefix(root, base), "site", "up", 1)
		writeTree(t, filepath.Join(base, "up"), map[string]string{"a.txt": "a", "old.txt": "o"})
		r, err := runSync(tcl, ctx, localSide{tcl, src}, sftpSide{cl: tcl, sc: sc, root: root}, src, "web1:"+root, syncOpts{delete: true, multi: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || got != "delete old.txt" {
			t.Errorf("up to %s: %s %v", root, got, err)
		}
		if !exists(t, filepath.Join(base, "up", "a.txt")) || exists(t, filepath.Join(base, "up", "old.txt")) {
			t.Errorf("up to %s: a.txt or old.txt wrong after the run", root)
		}
	}
}

// A path the walk gives is named from the folder, and one outside it is
// refused.
func TestSFTPRel(t *testing.T) {
	for _, c := range []struct {
		root, p, rel string
		ok           bool
	}{
		{"/srv/site", "/srv/site/a.txt", "a.txt", true},
		{"/srv/site", "/srv/site/b/c.txt", "b/c.txt", true},
		{"/", "/a.txt", "a.txt", true},
		{"site", "site/a.txt", "a.txt", true},
		{"/srv/site", "/srv/sites/a.txt", "", false},
		{"/srv/site", "/srv/other/a.txt", "", false},
		{"/srv/site", "srv/site/a.txt", "", false},
		{".", "a.txt", "a.txt", true},
		{".", "b/c.txt", "b/c.txt", true},
		{".", ".hidden", ".hidden", true},
		{".", "..", "", false},
		{".", "../a.txt", "", false},
		{".", "/a.txt", "", false},
	} {
		if rel, ok := sftpRel(c.root, c.p); rel != c.rel || ok != c.ok {
			t.Errorf("sftpRel(%q, %q) = %q, %v", c.root, c.p, rel, ok)
		}
	}
}

// A server folder written as . (or ./, ./. or b/..) is the SSH user's
// working folder: the walk names its files without a ./ in front, and a
// name that starts with a dot keeps it. Down with --delete, and up.
func TestSyncSFTPFolderDot(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	sc := localSFTP(t)
	ctx := context.Background()
	base := t.TempDir()
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	writeTree(t, filepath.Join(base, "site"), map[string]string{"a.txt": "a", "b/c.txt": "c", ".hidden": "h"})
	t.Chdir(filepath.Join(base, "site"))
	for _, root := range []string{".", "./", "./.", "b/.."} {
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"a.txt": "a", ".hidden": "h", "old.txt": "o"})
		os.Chtimes(filepath.Join(dst, "a.txt"), later, later)
		os.Chtimes(filepath.Join(dst, ".hidden"), later, later)
		r, err := runSync(tcl, ctx, sftpSide{cl: tcl, sc: sc, root: root}, localSide{tcl, dst}, "web1:"+root, dst, syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || got != "copy b/c.txt, delete old.txt" {
			t.Errorf("down from %s: %s %v", root, got, err)
		}
		if !exists(t, filepath.Join(dst, ".hidden")) || exists(t, filepath.Join(dst, "hidden")) {
			t.Errorf("down from %s: .hidden was not kept by its name", root)
		}
	}
	src := t.TempDir()
	writeTree(t, src, map[string]string{"a.txt": "a", ".keep": "k"})
	os.Chtimes(filepath.Join(src, "a.txt"), earlier, earlier)
	os.Chtimes(filepath.Join(src, ".keep"), earlier, earlier)
	if err := os.Mkdir(filepath.Join(base, "up"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(base, "up"))
	for _, root := range []string{".", "./"} {
		writeTree(t, filepath.Join(base, "up"), map[string]string{"a.txt": "a", ".keep": "k", "old.txt": "o"})
		r, err := runSync(tcl, ctx, localSide{tcl, src}, sftpSide{cl: tcl, sc: sc, root: root}, src, "web1:"+root, syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || got != "delete old.txt" {
			t.Errorf("up to %s: %s %v", root, got, err)
		}
	}
}

// A storage conn on an SFTP server keeps files in folders: a prefix
// written with /./ or // lists its files by their cleaned paths. A key
// that is not under the prefix as written stops the sync before anything
// is copied or deleted; --delete never runs from such a listing.
func TestSyncStoragePrefixSpelling(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	sc := localSFTP(t)
	base := t.TempDir()
	writeTree(t, filepath.Join(base, "x", "site"), map[string]string{"a.txt": "a", "b/c.txt": "c"})
	b := storex.NewSFTP(sc, strings.TrimPrefix(filepath.ToSlash(base), "/")+"/", nil)
	later := time.Now().Add(time.Hour)
	for _, prefix := range []string{"x/./site", "x//site", "x/site/."} {
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"a.txt": "a", "old.txt": "o"})
		os.Chtimes(filepath.Join(dst, "a.txt"), later, later)
		r, err := runSync(tcl, context.Background(), bucketSide{b: b, prefix: folderKey(prefix)}, localSide{tcl, dst}, "files:"+prefix, dst, syncOpts{delete: true})
		got := strings.Join(syncPaths(r), ", ")
		if e := toErr(err); err != nil && e.Code != "UNSAFE_PATH" || err == nil && got != "copy b/c.txt, delete old.txt" {
			t.Errorf("down from %s: %s %v", prefix, got, err)
		}
		if !exists(t, filepath.Join(dst, "a.txt")) || err != nil && !exists(t, filepath.Join(dst, "old.txt")) {
			t.Errorf("down from %s: a local file was deleted (%s %v)", prefix, got, err)
		}
	}
}

// A server folder that is a symbolic link (current -> releases/42, as
// deploy tools make it) is the folder it names, as a local one is: its
// files are synced down from it, and up into it, however it is written.
func TestSyncSFTPFolderThroughSymlink(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	sc := localSFTP(t)
	ctx := context.Background()
	base := t.TempDir()
	real := filepath.Join(base, "releases", "42")
	writeTree(t, real, map[string]string{"a.txt": "a", "b/c.txt": "c"})
	if err := os.Symlink(real, filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	spellings := []string{base + "/current", base + "/current/", base + "/current/."}
	for _, root := range spellings {
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"a.txt": "a", "old.txt": "o"})
		os.Chtimes(filepath.Join(dst, "a.txt"), later, later)
		r, err := runSync(tcl, ctx, sftpSide{cl: tcl, sc: sc, root: root}, localSide{tcl, dst}, "web1:"+root, dst, syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || got != "copy b/c.txt, delete old.txt" {
			t.Errorf("down from %s: %s %v", root, got, err)
		}
	}
	src := t.TempDir()
	writeTree(t, src, map[string]string{"a.txt": "a", "b/c.txt": "c"})
	os.Chtimes(filepath.Join(src, "a.txt"), earlier, earlier)
	os.Chtimes(filepath.Join(src, "b", "c.txt"), earlier, earlier)
	for _, root := range spellings {
		writeTree(t, real, map[string]string{"old.txt": "o"})
		r, err := runSync(tcl, ctx, localSide{tcl, src}, sftpSide{cl: tcl, sc: sc, root: root}, src, "web1:"+root, syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || got != "delete old.txt" {
			t.Errorf("up to %s: %s %v", root, got, err)
		}
		if exists(t, filepath.Join(real, "old.txt")) || !exists(t, filepath.Join(real, "a.txt")) {
			t.Errorf("up to %s: old.txt kept or a.txt gone", root)
		}
	}
}
