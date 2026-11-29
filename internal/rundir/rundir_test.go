package rundir

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDirIsMadePrivate(t *testing.T) {
	base := filepath.Join(t.TempDir(), "run")
	saved := Base
	Base = func() (string, error) { return base, nil }
	t.Cleanup(func() { Base = saved })
	d, err := Dir()
	if err != nil || d != base {
		t.Fatalf("Dir: %q, %v", d, err)
	}
	fi, err := os.Lstat(d)
	if err != nil || !fi.IsDir() {
		t.Fatalf("no folder: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("mode %o, want 700", fi.Mode().Perm())
	}
}

func TestDirRefusesALinkOrAWideMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the folder is in the user's own LocalAppData")
	}
	root := t.TempDir()
	real := filepath.Join(root, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	wide := filepath.Join(root, "wide")
	os.Mkdir(wide, 0o700)
	os.Chmod(wide, 0o755)
	saved := Base
	t.Cleanup(func() { Base = saved })
	for name, p := range map[string]string{"symlink": link, "mode 755": wide} {
		Base = func() (string, error) { return p, nil }
		if _, err := Dir(); err == nil {
			t.Errorf("%s: want a refusal", name)
		}
	}
}

func TestCreateIsExclusiveAndPrivate(t *testing.T) {
	dir := t.TempDir()
	f, err := Create(dir, "restore")
	if err != nil || f == nil {
		t.Fatalf("Create: %v", err)
	}
	defer f.Close()
	n := filepath.Base(f.Name())
	if filepath.Dir(f.Name()) != dir || !strings.HasPrefix(n, "restore-") || !strings.HasSuffix(n, ".tmp") {
		t.Errorf("name %s", f.Name())
	}
	fi, _ := os.Lstat(f.Name())
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o, want 600", fi.Mode().Perm())
	}
	// O_EXCL: a name that exists (a planted link) is never opened
	if _, err := create(f.Name()); err == nil {
		t.Error("an existing name was opened")
	}
}

func TestSweepRemovesOldLeftovers(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "restore-abc.tmp")
	fresh := filepath.Join(dir, "restore-def.tmp")
	other := filepath.Join(dir, "keep.tmp")
	for _, p := range []string{old, fresh, other} {
		os.WriteFile(p, nil, 0o600)
	}
	past := timeAgo(2 * Stale)
	os.Chtimes(old, past, past)
	os.Chtimes(other, past, past)
	Sweep(dir, "restore")
	if _, err := os.Lstat(old); err == nil {
		t.Error("the old leftover stayed")
	}
	for _, p := range []string{fresh, other} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
}

func timeAgo(d time.Duration) time.Time { return time.Now().Add(-d) }

func TestAppendIsPrivateAndKeepsWhatWasThere(t *testing.T) {
	dir := t.TempDir()
	for _, line := range []string{"one\n", "two\n"} {
		f, err := Append(dir, "approval-debug.log")
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		f.WriteString(line)
		f.Close()
	}
	p := filepath.Join(dir, "approval-debug.log")
	if b, _ := os.ReadFile(p); string(b) != "one\ntwo\n" {
		t.Errorf("content %q, want both lines", b)
	}
	fi, _ := os.Lstat(p)
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o, want 600", fi.Mode().Perm())
	}
}

func TestAppendNarrowsAWideFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "approval-debug.log")
	os.WriteFile(p, []byte("old\n"), 0o600)
	os.Chmod(p, 0o644)
	f, err := Append(dir, "approval-debug.log")
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	f.Close()
	if fi, _ := os.Lstat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o, want 600", fi.Mode().Perm())
	}
}

func TestAppendRefusesALinkOrAFolder(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "folder.log"), 0o700)
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, nil, 0o600)
	names := []string{"folder.log"}
	if err := os.Symlink(target, filepath.Join(dir, "link.log")); err == nil {
		names = append(names, "link.log")
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, n := range names {
		if f, err := Append(dir, n); err == nil {
			f.Close()
			t.Errorf("%s: want a refusal", n)
		}
	}
	if b, _ := os.ReadFile(target); len(b) != 0 {
		t.Error("the link's target was written")
	}
}

// Open keeps Append's rules: a link or a folder is refused, a new file is
// 0600 and a wide one is narrowed to 0600.
func TestOpenHasAppendsRules(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "folder.lock"), 0o700)
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, nil, 0o600)
	names := []string{"folder.lock"}
	if err := os.Symlink(target, filepath.Join(dir, "link.lock")); err == nil {
		names = append(names, "link.lock")
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, n := range names {
		if f, err := Open(dir, n); err == nil {
			f.Close()
			t.Errorf("%s: want a refusal", n)
		}
	}
	wide := filepath.Join(dir, "wide.lock")
	os.WriteFile(wide, nil, 0o600)
	os.Chmod(wide, 0o644)
	for _, n := range []string{"new.lock", "wide.lock"} {
		f, err := Open(dir, n)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		f.Close()
		if fi, _ := os.Lstat(filepath.Join(dir, n)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %o, want 600", n, fi.Mode().Perm())
		}
	}
}
