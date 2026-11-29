package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// A read lists what the package manager already knows. Run as root, dnf,
// yum and zypper refresh an expired index on their own, which rule 3.1
// rates as a change (row C648, review finding #11 and #12). These tests
// run the real remote text in a real sh, with fake package managers that
// write down how they were called.

// pkgTools are what the remote texts need besides the package manager.
var pkgTools = []string{"id", "stat", "sort", "tail", "head", "date", "awk", "sed", "grep", "tr", "cut", "wc", "cat", "uname", "dirname", "basename", "sleep", "ls", "printf"}

// pkgRun is what one run of a remote text printed and called.
type pkgRun struct {
	rr  *sshx.RunResult
	log []string // one line per package manager call: "dnf -q -C check-update"
}

// runPkgText runs text in sh with only the fake package manager pm on the
// PATH (plus the tools above, and a sudo that always refuses, so the text
// stays the login user). env NOCACHE=1 makes the fake's -C calls fail the
// way dnf does without a cache (NOCACHE=yum3 the way yum 3 does), BROKEN=1
// the way it does when its repositories fail.
func runPkgText(t *testing.T, pm, text string, env ...string) pkgRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	dir := t.TempDir()
	for _, tool := range pkgTools {
		if p, err := exec.LookPath(tool); err == nil {
			if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
	script := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script("sudo", "exit 1\n")
	if runtime.GOOS == "darwin" { // the servers' stat is GNU or BusyBox: -c %Y is the BSD -f %m
		if err := os.Remove(filepath.Join(dir, "stat")); err != nil {
			t.Fatal(err)
		}
		script("stat", `[ "$1" = -c ] && [ "$2" = %Y ] && { shift 2; exec /usr/bin/stat -f %m "$@"; }
exec /usr/bin/stat "$@"
`)
	}
	log := filepath.Join(t.TempDir(), "calls")
	script(pm, `echo "`+pm+` $*" >> "$LOG"
case "$*" in
*check-update*)
  [ -n "$BROKEN" ] && { echo "Error: Failed to download metadata for repo 'baseos'" >&2; exit 1; }
  case " $* " in *" -C "*)
    [ "$NOCACHE" = yum3 ] && { echo "Caching enabled but no local cache of /var/cache/yum/x86_64/7/base/repomd.xml from base" >&2; exit 1; }
    [ -n "$NOCACHE" ] && { echo "Error: Cache-only enabled but no cache for 'baseos'" >&2; exit 1; } ;; esac
  echo "bash.x86_64    5.1.8-9.el9    baseos"; exit 100 ;;
*list-updates*)
  echo "v | repo | bash | 5.1-1 | 5.1-2 | x86_64" ;;
esac
exit 0
`)
	cmd := exec.Command("sh", "-c", text)
	cmd.Env = []string{"PATH=" + dir, "LOG=" + log, "HOME=" + t.TempDir(), "LC_ALL=C"}
	cmd.Env = append(cmd.Env, env...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	b, _ := os.ReadFile(log)
	var calls []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			calls = append(calls, l)
		}
	}
	return pkgRun{rr: &sshx.RunResult{Stdout: so.String(), Stderr: se.String(), ExitCode: code}, log: calls}
}

// snippetText is the Unix text of the built-in name with no variables.
func snippetText(t *testing.T, name string) string {
	t.Helper()
	text, err := snippet.Fill(production(name), snippet.Unix, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	return text
}

var refreshingCall = regexp.MustCompile(`\b(makecache|refresh|clean|upgrade|install|update|patch)\b`)

// The two Read snippets that list updates call dnf, yum and zypper in
// their no-refresh forms, and call nothing that refreshes, installs or
// upgrades (rule 3.1: a new package index is a change).
func TestReadPackageSnippetsNeverRefreshTheIndex(t *testing.T) {
	for _, pm := range []string{"dnf", "yum", "zypper"} {
		for _, name := range []string{"pkg-upgradable", "pkg-security"} {
			t.Run(pm+"/"+name, func(t *testing.T) {
				r := runPkgText(t, pm, snippetText(t, name))
				if len(r.log) == 0 {
					t.Fatalf("the text never called %s (stderr %q)", pm, r.rr.Stderr)
				}
				for _, call := range r.log {
					switch {
					case refreshingCall.MatchString(strings.ReplaceAll(call, "--no-refresh", "")) && !strings.Contains(call, "list-updates") && !strings.Contains(call, "check-update"):
						t.Errorf("a Read snippet calls %q", call)
					case pm == "zypper" && !strings.Contains(call, "--no-refresh"):
						t.Errorf("zypper refreshes its repositories as root unless it is told not to: %q", call)
					case pm != "zypper" && !strings.Contains(call, " -C "):
						t.Errorf("%s refreshes an expired index as root unless it is run from the cache (-C): %q", pm, call)
					}
				}
			})
		}
	}
}

// pkg-security-refresh is the Change: with it the same text does refresh,
// so the test above is not passing on a text that calls nothing.
func TestRefreshSnippetStillRefreshes(t *testing.T) {
	for pm, verb := range map[string]string{"dnf": "makecache", "yum": "makecache", "zypper": "refresh"} {
		r := runPkgText(t, pm, snippetText(t, "pkg-security-refresh"))
		if !strings.Contains(strings.Join(r.log, "\n"), verb) {
			t.Errorf("%s: pkg-security-refresh made no %s call: %q", pm, verb, r.log)
		}
	}
}

// A server with no package cache says so: index_age never and the warning
// that points at --refresh, an empty list and no failure.
func TestNoPackageCacheIsIndexNever(t *testing.T) {
	for _, pm := range []string{"dnf", "yum"} {
		up := runPkgText(t, pm, snippetText(t, "pkg-upgradable"), "NOCACHE=1")
		if up.rr.ExitCode != 0 || !strings.Contains(up.rr.Stderr, "# index-age: never") {
			t.Errorf("%s pkg-upgradable: exit %d, stderr %q", pm, up.rr.ExitCode, up.rr.Stderr)
		}
		d, e := pkgUpgradableResult(up.rr, false)
		w, ok := d.(opsWarnings)
		if e != nil || !ok || w.data.(pkgUpgradable).IndexAge != "never" || len(w.warnings) != 1 || !strings.Contains(w.warnings[0], "--refresh") {
			t.Errorf("%s pkg-upgradable result: %+v, %v", pm, d, e)
		}
		sec := runPkgText(t, pm, snippetText(t, "pkg-security"), "NOCACHE=1")
		if row := pkgSecParse(nil, "", sec.rr, false, false); row.IndexAge != "never" || row.Error != nil {
			t.Errorf("%s pkg-security: index age %q, error %v", pm, row.IndexAge, row.Error)
		}
	}
}

// An error that is not a missing cache still fails, and a dry run of an
// upgrade has no cache to read: it fails too, never "nothing to upgrade".
func TestPackageListFailuresStayFailures(t *testing.T) {
	up := "ACTION=upgradable PKGS=''; " + pkgShell
	if r := runPkgText(t, "dnf", up); r.rr.ExitCode != 0 || !strings.Contains(r.rr.Stdout, "bash.x86_64") {
		t.Errorf("a normal run: exit %d, stdout %q, stderr %q", r.rr.ExitCode, r.rr.Stdout, r.rr.Stderr)
	}
	if r := runPkgText(t, "dnf", up, "BROKEN=1"); r.rr.ExitCode == 0 || strings.Contains(r.rr.Stderr, "index-age: never") {
		t.Errorf("a failing repository: exit %d, stderr %q", r.rr.ExitCode, r.rr.Stderr)
	}
	sim := runPkgText(t, "dnf", "ACTION=simulate PKGS=''; "+pkgShell, "NOCACHE=1")
	if sim.rr.ExitCode == 0 {
		t.Errorf("pkg upgrade --dry-run without a cache exits 0: %q", sim.rr.Stderr)
	}
	for _, call := range sim.log {
		if !strings.Contains(call, " -C ") {
			t.Errorf("the dry run refreshes the index: %q", call)
		}
	}
}

// inRoot moves the remote text's cache paths under root, where a test lays
// out the package manager's metadata files.
func inRoot(root, text string) string {
	return strings.ReplaceAll(text, "/var/cache/", root+"/var/cache/")
}

// dnf, yum and zypper read the cache, so they say how old it is: the newest
// repository metadata file. An old one earns the --refresh warning (C720).
func TestPackageCacheAgeFromRepoMetadata(t *testing.T) {
	old := time.Now().Add(-10 * 24 * time.Hour)
	for pm, meta := range map[string]string{
		"dnf":    "var/cache/dnf/baseos-1a2b/repodata/repomd.xml",
		"yum":    "var/cache/yum/x86_64/7/base/repomd.xml",
		"zypper": "var/cache/zypp/raw/repo-oss/repodata/repomd.xml",
	} {
		root := t.TempDir()
		p := filepath.Join(root, meta)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("<repomd/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		up := runPkgText(t, pm, inRoot(root, snippetText(t, "pkg-upgradable")))
		d, e := pkgUpgradableResult(up.rr, false)
		w, ok := d.(opsWarnings)
		if e != nil || !ok || w.data.(pkgUpgradable).IndexAge != "10d" || len(w.warnings) != 1 || !strings.Contains(w.warnings[0], "10d old") {
			t.Errorf("%s pkg-upgradable: %+v, %v (stderr %q)", pm, d, e, up.rr.Stderr)
		}
		sec := runPkgText(t, pm, inRoot(root, snippetText(t, "pkg-security")))
		row := pkgSecParse(nil, "", sec.rr, false, false)
		if row.IndexAge != "10d" || !slices.ContainsFunc(row.Warnings, func(s string) bool { return strings.Contains(s, "10d old") }) {
			t.Errorf("%s pkg-security: index age %q, warnings %q (stderr %q)", pm, row.IndexAge, row.Warnings, sec.rr.Stderr)
		}
	}
}

// zypper with no metadata at all has never refreshed: its list is empty
// because nothing is known, not because nothing is pending.
func TestZypperWithoutMetadataIsIndexNever(t *testing.T) {
	root := t.TempDir()
	up := runPkgText(t, "zypper", inRoot(root, snippetText(t, "pkg-upgradable")))
	if d, _ := pkgUpgradableResult(up.rr, false); d == nil || !strings.Contains(up.rr.Stderr, "# index-age: never") {
		t.Errorf("pkg-upgradable: %+v (stderr %q)", d, up.rr.Stderr)
	}
	sec := runPkgText(t, "zypper", inRoot(root, snippetText(t, "pkg-security")))
	if row := pkgSecParse(nil, "", sec.rr, false, false); row.IndexAge != "never" {
		t.Errorf("pkg-security: index age %q", row.IndexAge)
	}
}

// With no cache at all dnf cannot tell whether its repositories publish
// security notices: the result says the index was never refreshed, and
// nothing about notices (C720 P2).
func TestNoCacheSaysNothingAboutNotices(t *testing.T) {
	for _, pm := range []string{"dnf", "yum"} {
		sec := runPkgText(t, pm, snippetText(t, "pkg-security"), "NOCACHE=1")
		row := pkgSecParse(nil, "", sec.rr, false, false)
		if slices.ContainsFunc(row.Warnings, func(s string) bool { return strings.Contains(s, "security notices") }) {
			t.Errorf("%s: a warning about notices next to index age never: %q", pm, row.Warnings)
		}
		if !slices.ContainsFunc(row.Warnings, func(s string) bool { return strings.Contains(s, "never refreshed") }) {
			t.Errorf("%s: no never-refreshed warning: %q", pm, row.Warnings)
		}
	}
}

// yum 3 (EL7) words a missing cache in its own way; it is index age never
// too, not a failure (C720 P3; the wording is from yum's source, not from a
// live EL7).
func TestYum3NoCacheIsIndexNever(t *testing.T) {
	up := runPkgText(t, "yum", snippetText(t, "pkg-upgradable"), "NOCACHE=yum3")
	if up.rr.ExitCode != 0 || !strings.Contains(up.rr.Stderr, "# index-age: never") {
		t.Errorf("pkg-upgradable: exit %d, stderr %q", up.rr.ExitCode, up.rr.Stderr)
	}
	sec := runPkgText(t, "yum", snippetText(t, "pkg-security"), "NOCACHE=yum3")
	if row := pkgSecParse(nil, "", sec.rr, false, false); row.IndexAge != "never" || row.Error != nil {
		t.Errorf("pkg-security: index age %q, error %v", row.IndexAge, row.Error)
	}
}
