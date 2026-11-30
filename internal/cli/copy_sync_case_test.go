package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// foldsAt makes the destination folder fold case (true) or not, for the
// rest of the test, whatever this computer's file system does.
func foldsAt(t *testing.T, fold bool) {
	t.Helper()
	saved := caseFoldsAt
	caseFoldsAt = func(string) bool { return fold }
	t.Cleanup(func() { caseFoldsAt = saved })
}

// --delete never removes a destination file whose name is a source
// file's in another case: on a folder that folds case it is the file the
// copy just wrote. Kept on every system.
func TestSyncDeleteKeepsCaseVariant(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	for _, fold := range []bool{false, true} {
		foldsAt(t, fold)
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"dir/x.txt": "old", "dir/y": "y", "dir/old": "o"})
		r, err := runSync(tcl, context.Background(), newMemSide("dir/X.txt", "dir/y"), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete dir/x.txt") || !strings.Contains(got, "delete dir/old") {
			t.Errorf("fold=%v: %s %v", fold, got, err)
		}
		if !exists(t, filepath.Join(dst, "dir", "x.txt")) {
			t.Errorf("fold=%v: dir/x.txt was deleted", fold)
		}
	}
}

// Two source files whose names differ only by case cannot both land in a
// folder that folds case: the sync stops before it copies or deletes
// anything (also as a dry run). Where the folder tells them apart, both
// are copied.
func TestSyncRefusesCaseTwins(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	for _, dry := range []bool{false, true} {
		setGate(tcl, dry, gateDryRun)
		foldsAt(t, true)
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"a/keep": "k", "old": "o"})
		r, err := runSync(tcl, context.Background(), newMemSide("a/X.txt", "a/x.txt", "a/keep"), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
		e := toErr(err)
		if e == nil || e.Code != "CASE_NAME_CONFLICT" || e.Exit != out.ExitConflict || !strings.Contains(e.Message, `"a/X.txt" and "a/x.txt"`) || r != nil {
			t.Errorf("dry=%v: %+v %v", dry, r, err)
		}
		if !exists(t, filepath.Join(dst, "old")) || exists(t, filepath.Join(dst, "a", "x.txt")) {
			t.Errorf("dry=%v: the destination changed", dry)
		}
	}
	setGate(tcl, false, gateDryRun)
	// excluded and skipped files are not copied, so they do not collide
	foldsAt(t, true)
	src := newMemSide("a/X.log", "a/x.log", "a/y")
	src.files["a/Y"] = syncFile{Skip: true}
	if _, err := runSync(tcl, context.Background(), src, localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{exclude: []string{"*.log"}}); err != nil {
		t.Errorf("excluded and skipped twins: %v", err)
	}
	// a folder that tells them apart takes both
	foldsAt(t, false)
	if r, err := runSync(tcl, context.Background(), newMemSide("a/X.txt", "a/x.txt"), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{}); err != nil || r.Copied != 2 {
		t.Errorf("case-sensitive folder: %+v %v", r, err)
	}
}

// macOS and Windows fold case by default; Linux and the BSDs do not. On
// this computer the test logs whether the temp folder folds case.
func TestSystemFoldsCase(t *testing.T) {
	for goos, want := range map[string]bool{"darwin": true, "windows": true, "linux": false, "freebsd": false} {
		if systemFoldsCase(goos) != want {
			t.Errorf("%s: %v", goos, !want)
		}
	}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"x": "x"})
	_, err := os.Stat(filepath.Join(dir, "X"))
	t.Logf("this temp folder folds case: %v; komando takes it as %v", err == nil, caseFoldsAt(dir))
}

// An accented name can be spelled two ways in Unicode: é as one letter
// (NFC, as Linux servers and storage keys usually hold it) or as e and an
// accent (NFD, as older Mac disks wrote it). macOS takes both spellings as
// one file, like names that differ only by case: --delete keeps the
// other spelling, and two spellings in one source stop a sync into a
// folder that folds them.
func TestSyncDeleteKeepsUnicodeSpelling(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	const nfc, nfd = "dir/café.txt", "dir/café.txt"
	// the NFD name sorts first: a source in NFD is copied before the local
	// NFC name would be deleted, which on macOS is the file just written
	for _, names := range [][2]string{{nfd, nfc}, {nfc, nfd}} {
		srcName, dstName := names[0], names[1]
		for _, fold := range []bool{false, true} {
			foldsAt(t, fold)
			dst := t.TempDir()
			writeTree(t, dst, map[string]string{dstName: "local", "dir/old": "o"})
			r, err := runSync(tcl, context.Background(), newMemSide(srcName), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
			if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete "+dstName) || !strings.Contains(got, "delete dir/old") {
				t.Errorf("source %+q, fold=%v: %s %v", srcName, fold, got, err)
			}
			if !exists(t, filepath.Join(dst, filepath.FromSlash(dstName))) {
				t.Errorf("source %+q, fold=%v: the file was deleted", srcName, fold)
			}
		}
	}
	foldsAt(t, true)
	dst := t.TempDir()
	r, err := runSync(tcl, context.Background(), newMemSide(nfc, nfd), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
	if e := toErr(err); e == nil || e.Code != "CASE_NAME_CONFLICT" || r != nil {
		t.Errorf("two spellings in one source: %+v %v", r, err)
	}
}

// macOS folds case as Unicode does in full, not only to lower case: ſ is
// s, ς is σ, ß is ss and ﬁ is fi there (checked on APFS), while İ and i
// stay two names. --delete keeps such a name, and two of them in one
// source stop a sync into a folder that folds case.
func TestSyncDeleteKeepsFullCaseFold(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	foldsAt(t, true)
	for _, p := range [][2]string{{"dir/s.txt", "dir/ſ.txt"}, {"dir/σ.txt", "dir/ς.txt"}, {"dir/ss.txt", "dir/ß.txt"}, {"dir/fi.txt", "dir/ﬁ.txt"}, {"dir/k.txt", "dir/\u212a.txt"}, {"dir/STRASSE.txt", "dir/straße.txt"}} {
		for _, names := range [][2]string{p, {p[1], p[0]}} {
			srcName, dstName := names[0], names[1]
			dst := t.TempDir()
			writeTree(t, dst, map[string]string{dstName: "local", "dir/old": "o"})
			r, err := runSync(tcl, context.Background(), newMemSide(srcName), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
			if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete "+dstName) || !strings.Contains(got, "delete dir/old") {
				t.Errorf("source %+q beside %+q: %s %v", srcName, dstName, got, err)
			}
			if !exists(t, filepath.Join(dst, filepath.FromSlash(dstName))) {
				t.Errorf("source %+q beside %+q: the file was deleted", srcName, dstName)
			}
		}
		r, err := runSync(tcl, context.Background(), newMemSide(p[0], p[1]), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{delete: true})
		if e := toErr(err); e == nil || e.Code != "CASE_NAME_CONFLICT" || r != nil {
			t.Errorf("%+q and %+q in one source: %+v %v", p[0], p[1], r, err)
		}
	}
	if r, err := runSync(tcl, context.Background(), newMemSide("dir/i", "dir/İ"), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{}); err != nil || r.Copied != 2 {
		t.Errorf("i and İ are two names: %+v %v", r, err)
	}
}

// Cherokee has small and capital letters (ꭰ U+AB70, Ꭰ U+13A0; ᏸ U+13F8,
// Ᏸ U+13F0), and APFS takes each pair as one name (checked on this Mac).
// Unicode case folding maps them to the capital, but x/text's cases.Fold
// swaps them instead of folding them to one form: the two names must
// still fold the same, or --delete removes the file the copy just wrote.
func TestSyncDeleteKeepsCherokeeCase(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	foldsAt(t, true)
	for _, p := range [][2]string{{"dir/ꭰ.txt", "dir/Ꭰ.txt"}, {"dir/ᏸ.txt", "dir/Ᏸ.txt"}} {
		if foldName(p[0]) != foldName(p[1]) {
			t.Errorf("%+q and %+q fold apart: %+q, %+q", p[0], p[1], foldName(p[0]), foldName(p[1]))
		}
		for _, names := range [][2]string{p, {p[1], p[0]}} {
			srcName, dstName := names[0], names[1]
			dst := t.TempDir()
			writeTree(t, dst, map[string]string{dstName: "local", "dir/old": "o"})
			r, err := runSync(tcl, context.Background(), newMemSide(srcName), localSide{tcl, dst}, "files-s3:", dst, syncOpts{delete: true})
			if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete "+dstName) {
				t.Errorf("source %+q beside %+q: %s %v", srcName, dstName, got, err)
			}
		}
	}
}

// U+0345 (iota subscript) is a combining mark that case folding turns
// into the letter ι. A name with it before an accent and a name with it
// after the accent are one name in NFC and on APFS, so they must fold the
// same: the name is put in one spelling first, then folded.
func TestSyncDeleteKeepsIotaSubscriptSpelling(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	foldsAt(t, true)
	const before, after = "dir/ᾴ.txt", "dir/ᾴ.txt"
	if foldName(before) != foldName(after) {
		t.Errorf("%+q and %+q fold apart: %+q, %+q", before, after, foldName(before), foldName(after))
	}
	// a fake destination that lists the other spelling: no file system
	// decides the result, so it holds on every system
	for _, names := range [][2]string{{before, after}, {after, before}} {
		srcName, dstName := names[0], names[1]
		dst := newMemSide(dstName, "dir/old")
		r, err := runSync(tcl, context.Background(), newMemSide(srcName), dst, "files-s3:", "fake", syncOpts{delete: true})
		if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete "+dstName) || !strings.Contains(got, "delete dir/old") {
			t.Errorf("source %+q beside %+q: %s %v", srcName, dstName, got, err)
		}
		for _, rm := range dst.removed {
			if rm == dstName {
				t.Errorf("source %+q beside %+q: the file was deleted", srcName, dstName)
			}
		}
	}
	r, err := runSync(tcl, context.Background(), newMemSide(before, after), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{delete: true})
	if e := toErr(err); e == nil || e.Code != "CASE_NAME_CONFLICT" || r != nil {
		t.Errorf("two spellings in one source: %+v %v", r, err)
	}
}

// Windows drops a dot or a space at the end of each part of a name, so a
// file written as dir./x.txt is dir/x.txt there. --delete keeps a
// destination name that is a source name that way on every system, and a
// source with two such names stops a sync into a folder on Windows (and
// not into a folder that keeps them apart).
func TestSyncDeleteKeepsWindowsTrailingDot(t *testing.T) {
	noAgent(t)
	resetGuardFlags(t)
	setGate(tcl, true, gateAllowDangerous)
	foldsAt(t, true)
	for _, p := range [][2]string{{"dir./x.txt", "dir/x.txt"}, {"dir /x.txt", "dir/x.txt"}, {"dir/x.txt.", "dir/x.txt"}, {"dir/x.txt ", "dir/x.txt"}} {
		for _, names := range [][2]string{p, {p[1], p[0]}} {
			srcName, dstName := names[0], names[1]
			// a file at the top keeps every folder from looking emptied
			dst := newMemSide(dstName, "top", "old")
			r, err := runSync(tcl, context.Background(), newMemSide(srcName, "top"), dst, "files-s3:", "fake", syncOpts{delete: true})
			if got := strings.Join(syncPaths(r), ", "); err != nil || strings.Contains(got, "delete "+dstName) || !strings.Contains(got, "delete old") {
				t.Errorf("source %+q beside %+q: %s %v", srcName, dstName, got, err)
			}
			for _, rm := range dst.removed {
				if rm == dstName {
					t.Errorf("source %+q beside %+q: the file was deleted", srcName, dstName)
				}
			}
		}
	}
	stripsDotsAt(t, true)
	r, err := runSync(tcl, context.Background(), newMemSide("dir./x.txt", "dir/x.txt"), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{delete: true})
	if e := toErr(err); e == nil || e.Code != "CASE_NAME_CONFLICT" || r != nil {
		t.Errorf("two such names in one source, for Windows: %+v %v", r, err)
	}
	stripsDotsAt(t, false)
	if r, err := runSync(tcl, context.Background(), newMemSide("dir./x.txt", "dir/x.txt"), localSide{tcl, t.TempDir()}, "files-s3:", "dst", syncOpts{}); err != nil || r.Copied != 2 {
		t.Errorf("a folder that keeps them apart takes both: %+v %v", r, err)
	}
}

func stripsDotsAt(t *testing.T, strips bool) {
	t.Helper()
	saved := dropsTrailingDots
	dropsTrailingDots = func() bool { return strips }
	t.Cleanup(func() { dropsTrailingDots = saved })
}
