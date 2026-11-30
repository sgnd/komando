package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The part of a path that exists ends where the first missing folder is;
// below it the path is read as missing, and a link above it is followed.
func TestLinkEndOfAMissingPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, ".komando")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no links here: ", err)
	}
	e := linkEndOf(filepath.Join(link, "new1", "new2", "file"))
	if e.real != target || e.n != len(link) {
		t.Errorf("linkEndOf = %+v, want the real folder %q after %d bytes", e, target, len(link))
	}
	// the same, with the lookups of a running check
	defer beginLookups()()
	if e := linkEndOf(filepath.Join(link, "new1", "new2", "file")); e.real != target || e.n != len(link) {
		t.Errorf("in a check: %+v", e)
	}
	// a path that exists is its own end
	if e := linkEndOf(link); e.real != target || e.n != len(link) {
		t.Errorf("the link itself: %+v", e)
	}
}

func TestParentPath(t *testing.T) {
	sep := string(filepath.Separator)
	vol := ""
	if runtime.GOOS == "windows" {
		vol = `C:`
	}
	for _, c := range []struct{ p, want string }{
		{vol + sep + "a", vol + sep},
		{vol + sep + "a" + sep + "b", vol + sep + "a"},
		{vol + sep + "a" + sep + "b" + sep + "c", vol + sep + "a" + sep + "b"},
		{vol + sep, vol + sep},
	} {
		if got := parentPath(c.p); got != c.want {
			t.Errorf("parentPath(%q) = %q, want %q", c.p, got, c.want)
		}
	}
}

// Checks that run inside one another share what they read: the memo and
// the count stay while any of them runs, and the last to end drops the
// memo and keeps the count for the tests.
func TestLookupsNested(t *testing.T) {
	lookups.mu.Lock()
	idle := lookups.users == 0
	lookups.mu.Unlock()
	if !idle {
		t.Skip("a check from another test is still running")
	}
	endOuter := beginLookups()
	lookups.mu.Lock()
	memo, before := lookups.memo, lookups.last
	lookups.mu.Unlock()
	if memo == nil {
		t.Fatal("no memo while a check runs")
	}
	countRead()
	countRead()
	endInner := beginLookups()
	lookups.mu.Lock()
	sameMemo, reads := lookups.memo == memo, lookups.reads
	lookups.mu.Unlock()
	if !sameMemo || reads != 2 {
		t.Errorf("a check inside a check: the same memo %v, %d reads; want true, 2", sameMemo, reads)
	}
	countRead()
	endInner()
	lookups.mu.Lock()
	kept, last := lookups.memo == memo, lookups.last
	lookups.mu.Unlock()
	if !kept || last != before {
		t.Errorf("the inner check ended: the memo is kept for the outer %v, count %d (was %d)", kept, last, before)
	}
	endOuter()
	lookups.mu.Lock()
	dropped, last := lookups.memo == nil, lookups.last
	lookups.mu.Unlock()
	if !dropped || last != 3 {
		t.Errorf("the last check ended: the memo is dropped %v, count %d; want true, 3", dropped, last)
	}
}

// The programs the guard hook runs are found once for the checks that run
// and every time when none runs, with nothing kept (no memo to write to).
func TestKeptProgramsOutsideCheck(t *testing.T) {
	lookups.mu.Lock()
	idle := lookups.users == 0
	lookups.mu.Unlock()
	if !idle {
		t.Skip("a check from another test is still running")
	}
	calls := 0
	find := func() []string { calls++; return []string{"/a/komando", "/b/komando"} }
	for range 2 {
		if got := keptPrograms(find); len(got) != 2 || cap(got) != 2 {
			t.Errorf("no check running: %v", got)
		}
	}
	if calls != 2 {
		t.Errorf("no check running: %d finds for 2 calls, want 2", calls)
	}
	end := beginLookups()
	defer end()
	for range 3 {
		if got := keptPrograms(find); len(got) != 2 || cap(got) != 2 {
			t.Errorf("in a check: %v", got)
		}
	}
	if calls != 3 {
		t.Errorf("in a check: %d finds in all, want one more (3)", calls)
	}
}
