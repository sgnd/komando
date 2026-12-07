package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
	"github.com/sgnd/komando/internal/version"
)

// putNewestFile writes newest.json by hand, as a release check or a
// person editing it would leave it.
func putNewestFile(t *testing.T, body string) {
	t.Helper()
	if err := os.MkdirAll(store.Home(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.Path("newest.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// putNotice writes the copy of update_notice by hand: "on", "off" or
// anything a person might leave there.
func putNotice(t *testing.T, v string) {
	t.Helper()
	if err := os.MkdirAll(store.Home(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(noticePath(), []byte(v+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// noticeIs fails t unless the copy of update_notice reads want ("on" or
// "off").
func noticeIs(t *testing.T, want, when string) {
	t.Helper()
	if on, ok := readNotice(); !ok || on != (want == "on") {
		t.Errorf("%s: the copy of update_notice reads %v, %v; want %s", when, on, ok, want)
	}
}

func runningAs(t *testing.T, v string) {
	t.Helper()
	old := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = old })
}

// Only a release tag is ever taken from the cache: text, escape sequences
// or control characters someone put there are ignored, never printed.
func TestNewestCacheTakesOnlyATag(t *testing.T) {
	setHome(t, t.TempDir())
	putNotice(t, "on")
	for _, tag := range []string{"v0.27.0", "v1.0.0-rc.1"} {
		putNewestFile(t, `{"tag":"`+tag+`","checked_at":"2026-12-07T09:12:00Z"}`)
		if c, ok := readNewest(tcl); !ok || c.Tag != tag {
			t.Errorf("%s: read %+v, %v", tag, c, ok)
		}
	}
	for _, tag := range []string{"v0.27.0\\u001b[31m", "v0.27.0\\nrun this", "hello", "", "0.27.0", "v0.27.0 ", "v0.27"} {
		putNewestFile(t, `{"tag":"`+tag+`","checked_at":"2026-12-07T09:12:00Z"}`)
		if c, ok := readNewest(tcl); ok {
			t.Errorf("%q: taken as %+v", tag, c)
		}
	}
	putNewestFile(t, "not json")
	if _, ok := readNewest(tcl); ok {
		t.Error("a file that is not JSON was taken")
	}
}

// version's JSON gives the cached answer: the tag, whether it is newer
// than this komando, and when it was checked; nothing when nothing is
// cached or the notice is off.
func TestVersionGivesNewest(t *testing.T) {
	invHome(t)
	runningAs(t, "v0.25.0")
	putNotice(t, "on")
	newest := func() map[string]any {
		t.Helper()
		d, e := invRun(t, "version")
		if e != nil {
			t.Fatal(e)
		}
		n, _ := d["newest"].(map[string]any)
		return n
	}
	if n := newest(); n != nil {
		t.Errorf("nothing cached, newest %v", n)
	}
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if n := newest(); n["tag"] != "v0.27.0" || n["newer"] != true || n["checked_at"] != "2026-12-07T09:12:00Z" {
		t.Errorf("a newer release cached: %v", n)
	}
	putNewestFile(t, `{"tag":"v0.24.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if n := newest(); n["tag"] != "v0.24.0" || n["newer"] != false {
		t.Errorf("an older release cached: %v", n)
	}
	putNewestFile(t, `{"tag":"v0.26.0-rc.1","checked_at":"2026-12-07T09:12:00Z"}`)
	if n := newest(); n["newer"] != false {
		t.Errorf("a pre-release is newer only for a pre-release: %v", n)
	}
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	putNotice(t, "off")
	if n := newest(); n != nil {
		t.Errorf("notice off, newest %v", n)
	}
	putNotice(t, "on")
	t.Setenv("KOMANDO_UPDATE_NOTICE", "off")
	if n := newest(); n != nil {
		t.Errorf("KOMANDO_UPDATE_NOTICE=off, newest %v", n)
	}
}

// version needs no store: its output holds no secret.
func TestVersionOpensNoStore(t *testing.T) {
	invHome(t)
	if err := vault.Set(store.Save(), "office-pass", "made-up-office-pass"); err != nil {
		t.Fatal(err)
	}
	store.Close()
	before, loads := store.OpenTries(), vault.Loads()
	if _, e := invRun(t, "version"); e != nil {
		t.Fatal(e)
	}
	if n := store.OpenTries() - before; n != 0 {
		t.Errorf("version tried to open the store %d times; want none", n)
	}
	if n := vault.Loads() - loads; n != 0 {
		t.Errorf("version read the vault %d times; want none", n)
	}
}

// The line for a person under the first line of komando alone: only for
// a newer release, naming the command to run.
func TestNewerLine(t *testing.T) {
	setHome(t, t.TempDir())
	runningAs(t, "v0.25.0")
	putNotice(t, "on")
	if l := newerLine(tcl); l != "" {
		t.Errorf("nothing cached: %q", l)
	}
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`)
	if l := newerLine(tcl); l != "A newer version is out: v0.27.0 (this is v0.25.0). Update with: komando update" {
		t.Errorf("newer cached: %q", l)
	}
	putNewestFile(t, `{"tag":"v0.25.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if l := newerLine(tcl); l != "" {
		t.Errorf("the same release: %q", l)
	}
	runningAs(t, "dev")
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if l := newerLine(tcl); l != "" {
		t.Errorf("a build from source is not told to update: %q", l)
	}
}

// The person's screen carries the line under its first line.
func TestPersonScreenHasTheNewerLine(t *testing.T) {
	setHome(t, t.TempDir())
	runningAs(t, "v0.25.0")
	putNotice(t, "on")
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	lines := strings.Split(personHelpLine(0, newerLine(tcl)), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "komando: one safe command line") || lines[2] != newerLine(tcl) {
		t.Errorf("first lines %q", lines[:min(3, len(lines))])
	}
}

// update reads the newest tag anyway: it keeps it for the notice, also in
// a dry run (the apps' on-demand check).
func TestUpdateKeepsTheNewest(t *testing.T) {
	f := &fakeReleases{newest: "v0.7.0", tags: []string{"v0.7.0"}}
	updateLab(t, "v0.6.0", f)
	putNotice(t, "on") // without the copy of update_notice the notice is off
	updateJSON(t, "--dry-run")
	if c, ok := readNewest(tcl); !ok || c.Tag != "v0.7.0" || time.Since(c.CheckedAt) > time.Minute {
		t.Errorf("after update --dry-run the cache holds %+v, %v", c, ok)
	}
}

// The hidden check makes the one request and keeps the tag; a failure
// keeps only the time of the try, so the next one waits a day.
func TestNewestCheck(t *testing.T) {
	f := &fakeReleases{newest: "v0.7.0", tags: []string{"v0.7.0"}}
	updateLab(t, "v0.6.0", f)
	putNotice(t, "on")
	if _, e := invRun(t, "newest-check"); e != nil {
		t.Fatal(e)
	}
	c, ok := readNewest(tcl)
	if !ok || c.Tag != "v0.7.0" || time.Since(c.CheckedAt) > time.Minute || time.Since(c.TriedAt) > time.Minute {
		t.Fatalf("after the check the cache holds %+v, %v", c, ok)
	}
	putNewestFile(t, `{}`) // nothing kept yet
	f.newest = "not-a-tag"
	if _, e := invRun(t, "newest-check"); e != nil {
		t.Errorf("a failed check is silent, got %v", e)
	}
	if c, ok := readNewestFile(); !ok || c.Tag != "" || time.Since(c.TriedAt) > time.Minute {
		t.Errorf("after a failed check the cache holds %+v, %v", c, ok)
	}
}

// A check is due at most once a day, never when the notice is off.
func TestNewestCheckDue(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		cache newestCache
		due   bool
	}{
		{newestCache{}, true},
		{newestCache{TriedAt: now.Add(-23 * time.Hour)}, false},
		{newestCache{TriedAt: now.Add(-25 * time.Hour)}, true},
		{newestCache{TriedAt: now.Add(time.Hour)}, true}, // a clock set back: try, rather than never again
	} {
		if got := newestCheckDue(tcl, c.cache, now); got != c.due {
			t.Errorf("%+v: due %v, want %v", c.cache, got, c.due)
		}
	}
	t.Setenv("KOMANDO_UPDATE_NOTICE", "off")
	if newestCheckDue(tcl, newestCache{}, now) {
		t.Error("due with KOMANDO_UPDATE_NOTICE=off")
	}
}

// update_notice is set and shown like any setting (a display setting,
// outside the safety rows); newest.notice holds a copy, so the notice reads
// it without the store.
func TestUpdateNoticeSetting(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "off", "config set off")
	if d, e := invRun(t, "config", "show"); e != nil || !holdsSetting(d, "update_notice", "off") {
		t.Errorf("config show after off: %v, %v", d, e)
	}
	if _, e := invRun(t, "config", "set", "update_notice", "on"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "on", "config set on")
	if _, e := invRun(t, "config", "set", "update_notice", "maybe"); e == nil || e.Code != "USAGE" {
		t.Errorf("a value that is not on or off: %v", e)
	}
}

// holdsSetting says whether config show's keys give key the value.
func holdsSetting(d map[string]any, key, value string) bool {
	rows, _ := d["keys"].([]any)
	for _, r := range rows {
		if m, _ := r.(map[string]any); m["key"] == key {
			return m["value"] == value
		}
	}
	return false
}

// spawns counts the hidden checks a test's commands start; nothing runs.
func spawns(t *testing.T) *int {
	t.Helper()
	n := 0
	saved, savedProgram := newestSpawn, newestCheckProgram
	newestSpawn = func(*call, string) error { n++; return nil }
	newestCheckProgram = func() (string, error) { return "komando", nil } // cli_test.go starts none by default
	t.Cleanup(func() { newestSpawn, newestCheckProgram = saved, savedProgram })
	return &n
}

// A missing or unreadable copy of update_notice means off: no line, no
// newest, no check, until a command that reads the store writes it.
func TestNewestOffWithoutTheNotice(t *testing.T) {
	setHome(t, t.TempDir())
	runningAs(t, "v0.25.0")
	n := spawns(t)
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	for _, notice := range []string{"", "maybe", "on on"} {
		if notice != "" {
			putNotice(t, notice)
		}
		if _, ok := readNewest(tcl); ok {
			t.Errorf("copy %q: readNewest", notice)
		}
		if l := newerLine(tcl); l != "" {
			t.Errorf("copy %q: a line %q", notice, l)
		}
		if startNewestCheck(tcl) || *n != 0 {
			t.Errorf("copy %q: a check started", notice)
		}
	}
}

// A command that reads the store writes a missing copy of update_notice,
// and rewrites one that says another value than the store (a write that
// failed, a copy from another computer). Nothing creates the data folder.
func TestStoreCommandRepairsTheNotice(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	if err := os.Remove(noticePath()); err != nil {
		t.Fatal(err)
	}
	if _, e := invRun(t, "host", "ssh", "list"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "off", "missing, after a store command")
	putNotice(t, "on") // the store says off
	if _, e := invRun(t, "host", "ssh", "list"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "off", "on against the store's off, after a store command")
	if _, e := invRun(t, "config", "set", "update_notice", "on"); e != nil {
		t.Fatal(e)
	}
	putNotice(t, "off") // the store says on
	if _, e := invRun(t, "host", "ssh", "list"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "on", "off against the store's on, after a store command")
	putNotice(t, "off")
	if _, e := invRun(t, "--dry-run", "config", "set", "parallel", "5"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "off", "a dry run changes nothing, also not the copy")
	missing := filepath.Join(t.TempDir(), "never")
	t.Setenv("KOMANDO_HOME", missing)
	if err := setNotice(true); err == nil {
		t.Error("setNotice wrote into a data folder that did not exist")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("the data folder was created")
	}
}

// The command that makes the store writes the copy of update_notice, as on
// by default: the line can show from then on, not only after a second
// command.
func TestNewStoreWritesTheNoticeOn(t *testing.T) {
	invHome(t)
	if _, ok := readNotice(); ok {
		t.Fatal("a copy before any store")
	}
	if _, e := invRun(t, "config", "set", "parallel", "5"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "on", "after the command that made the store")
}

// config set says so when the copy cannot be written, and the store keeps
// the value it took.
func TestConfigSetSaysWhenTheCopyFails(t *testing.T) {
	invHome(t)
	if err := os.MkdirAll(noticePath(), 0o700); err != nil { // a folder in its place: the rename fails
		t.Fatal(err)
	}
	d, e := invRun(t, "config", "set", "update_notice", "off")
	if e != nil {
		t.Fatal(e)
	}
	if w := fmt.Sprint(d["_meta"]); !strings.Contains(w, "newest.notice could not be written") {
		t.Errorf("no warning about the copy: %v", d)
	}
	if st, err := loadState(); err != nil || st.Settings.UpdateNotice != "off" {
		t.Errorf("the store holds %v (%v)", st.Settings.UpdateNotice, err)
	}
}

// The check writes newest.json alone: a tag it keeps never puts back an
// old value of the switch.
func TestKeepNewestLeavesTheNotice(t *testing.T) {
	setHome(t, t.TempDir())
	putNotice(t, "off")
	keepNewest("v0.9.0", time.Now())
	noticeIs(t, "off", "after keepNewest")
	b, _ := os.ReadFile(newestPath())
	if !strings.Contains(string(b), "v0.9.0") || strings.Contains(string(b), "off") {
		t.Errorf("newest.json holds %s", b)
	}
}

// config set writes the mirror only after the store took the setting: its
// setter, which also runs on a copy to check the value, writes nothing.
func TestConfigSetCopiesAfterTheCommit(t *testing.T) {
	invHome(t)
	putNotice(t, "on")
	s, err := findSetting(tcl, "update_notice")
	if err != nil {
		t.Fatal(err)
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.set(tcl, st, "off"); err != nil {
		t.Fatal(err)
	}
	noticeIs(t, "on", "the setter, before the store commit")
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	noticeIs(t, "off", "config set, after the commit")
}

// The check starts for a person at most once a day; an AI agent, CI, the
// off switch (setting or variable, in each spelling) and root never start
// it, and root writes nothing.
func TestNewestCheckStartsOnlyWhenAllowed(t *testing.T) {
	setHome(t, t.TempDir())
	n := spawns(t)
	putNotice(t, "on")
	if !startNewestCheck(tcl) || *n != 1 {
		t.Fatalf("a person's first check of the day did not start (%d)", *n)
	}
	if c, _ := readNewestFile(); c.TriedAt.IsZero() {
		t.Error("the check started without today's try written")
	}
	if startNewestCheck(tcl) || *n != 1 {
		t.Errorf("a second check the same day started (%d)", *n)
	}
	for _, c := range []struct {
		name string
		set  func(t *testing.T)
	}{
		{"agent", func(t *testing.T) { asAgent(t, false, true) }},
		{"CI", func(t *testing.T) { t.Setenv("CI", "true") }},
		{"variable off", func(t *testing.T) { t.Setenv("KOMANDO_UPDATE_NOTICE", "off") }},
		{"variable 0", func(t *testing.T) { t.Setenv("KOMANDO_UPDATE_NOTICE", "0") }},
		{"variable FALSE", func(t *testing.T) { t.Setenv("KOMANDO_UPDATE_NOTICE", "FALSE") }},
		{"setting off", func(t *testing.T) { putNotice(t, "off") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			setHome(t, t.TempDir())
			putNotice(t, "on")
			c.set(t)
			before := *n
			if startNewestCheck(tcl) || *n != before {
				t.Errorf("%s started the check", c.name)
			}
		})
	}
	t.Run("root", func(t *testing.T) {
		setHome(t, t.TempDir())
		putNotice(t, "on")
		putNewestFile(t, `{}`)
		saved := asRoot
		asRoot = func() bool { return true }
		t.Cleanup(func() { asRoot = saved })
		b, _ := os.ReadFile(newestPath())
		old := time.Now().Add(-time.Hour) // a lock a crashed check left: anyone else would take it over
		if err := os.WriteFile(newestLockPath(), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(newestLockPath(), old, old); err != nil {
			t.Fatal(err)
		}
		before := *n
		if startNewestCheck(tcl) || *n != before {
			t.Error("root started the check")
		}
		if fi, err := os.Stat(newestLockPath()); err != nil || !fi.ModTime().Equal(old) {
			t.Error("root touched newest.lock")
		}
		keepNewest("v9.9.9", time.Now())
		if after, _ := os.ReadFile(newestPath()); string(after) != string(b) {
			t.Error("root wrote newest.json")
		}
		lastSeenNotice.Store(&seenNotice{home: store.Home(), value: "off"}) // as if root's command read off
		syncNotice(tcl)
		noticeIs(t, "on", "root's repair")
		if err := setNotice(false); err == nil {
			t.Error("root wrote newest.notice")
		}
	})
}

// A data folder komando cannot write to starts no check: without a try
// time written, every command would start one.
func TestNewestCheckReadOnlyHome(t *testing.T) {
	unixOnly(t, "file modes")
	home := t.TempDir()
	setHome(t, home)
	n := spawns(t)
	putNotice(t, "on")
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(home, 0o700) })
	if os.Getuid() == 0 {
		t.Skip("root writes any folder")
	}
	first := startNewestCheck(tcl)
	second := startNewestCheck(tcl) // the second command would start one if the first had not claimed the try
	if first || second || *n != 0 {
		t.Errorf("a read-only data folder started %d checks", *n)
	}
}

// The hidden check run by hand asks once when it is due, and honours the
// off switch, the daily limit and root.
func TestNewestCheckByHand(t *testing.T) {
	f := &fakeReleases{newest: "v0.7.0", tags: []string{"v0.7.0"}}
	updateLab(t, "v0.6.0", f)
	putNotice(t, "on")
	asks := func(t *testing.T, want int32, when string) {
		t.Helper()
		before := f.requests.Load()
		if _, e := invRun(t, "newest-check"); e != nil || f.requests.Load()-before != want {
			t.Errorf("%s: %v, %d requests; want %d", when, e, f.requests.Load()-before, want)
		}
	}
	asks(t, 1, "due") // the control: the same call asks when nothing stops it
	putNewestFile(t, `{}`)
	putNotice(t, "off")
	asks(t, 0, "off")
	putNotice(t, "on")
	putNewestFile(t, `{"tried_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`)
	asks(t, 0, "tried an hour ago or less")
	putNewestFile(t, `{}`)
	t.Run("agent", func(t *testing.T) {
		putNewestFile(t, `{}`) // due
		asAgent(t, false, true)
		asks(t, 0, "an AI agent runs it by hand")
	})
	t.Run("CI", func(t *testing.T) {
		putNewestFile(t, `{}`) // due
		t.Setenv("CI", "true")
		asks(t, 0, "CI runs it by hand")
	})
	putNewestFile(t, `{}`)
	asks(t, 1, "due again") // the control: the same call still asks for a person
	putNewestFile(t, `{}`)
	if err := os.WriteFile(newestLockPath(), nil, 0o600); err != nil { // as a parent's claim: root's own guard must stop it
		t.Fatal(err)
	}
	saved := asRoot
	asRoot = func() bool { return true }
	t.Cleanup(func() { asRoot = saved })
	asks(t, 0, "root")
}

// version starts the check only for a person at a terminal, or for an app
// that says so (KOMANDO_UPDATE_CHECK=1); a pipe, JSON for a script, cron
// never start it, and komando alone in a pipe prints no line.
func TestVersionStartsTheCheckOnlyWhenAsked(t *testing.T) {
	invHome(t)
	runningAs(t, "v0.25.0")
	n := spawns(t)
	putNotice(t, "on")
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z","tried_at":"2026-12-01T00:00:00Z"}`)
	if _, e := invRun(t, "version"); e != nil || *n != 0 {
		t.Errorf("version -o json for a script started %d checks (%v)", *n, e)
	}
	t.Setenv("KOMANDO_UPDATE_CHECK", "1")
	if _, e := invRun(t, "version"); e != nil || *n != 1 {
		t.Errorf("version for an app that asked started %d checks (%v)", *n, e)
	}
	root := newRoot(tcl)
	t.Cleanup(endCommand)
	root.SetArgs([]string{"-o", "text"})
	var buf bytes.Buffer
	saved := tcl.out.W
	tcl.out.W = &buf
	defer func() { tcl.out.W = saved }()
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "A newer version is out") {
		t.Errorf("komando alone in a pipe printed the line:\n%s", buf.String())
	}
}

// When today's try cannot be written after the lock was made (the folder
// turned read-only), nothing starts: the try time is what keeps it daily.
func TestNewestCheckNoStartWithoutTheTry(t *testing.T) {
	unixOnly(t, "file modes")
	if os.Getuid() == 0 {
		t.Skip("root writes any folder")
	}
	home := t.TempDir()
	setHome(t, home)
	n := spawns(t)
	putNotice(t, "on")
	newestCheckProgram = func() (string, error) { // runs after the lock, before the try is written
		return "komando", os.Chmod(home, 0o500)
	}
	t.Cleanup(func() { os.Chmod(home, 0o700) })
	if startNewestCheck(tcl) || *n != 0 {
		t.Errorf("a check started without today's try written (%d)", *n)
	}
}

// Two commands at the same moment start one check: a fresh newest.lock
// (the other command's claim) starts nothing, and a stale one (a crashed
// check) is taken over once.
func TestNewestCheckOneAtATime(t *testing.T) {
	setHome(t, t.TempDir())
	n := spawns(t)
	putNotice(t, "on")
	if err := os.WriteFile(newestLockPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if startNewestCheck(tcl) || *n != 0 {
		t.Errorf("a check started beside another command's (%d)", *n)
	}
	old := time.Now().Add(-newestLockStale - time.Minute)
	if err := os.Chtimes(newestLockPath(), old, old); err != nil {
		t.Fatal(err)
	}
	if !startNewestCheck(tcl) || *n != 1 {
		t.Errorf("a stale lock was not taken over (%d)", *n)
	}
}

// The store tells the repair what a read found and what a write step
// committed, with the data folder it was in.
func TestStoreTellsTheNotice(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "parallel", "5"); e != nil {
		t.Fatal(e)
	}
	lastSeenNotice.Store(nil)
	if err := storeUpdate(tcl, func(st *store.State) error { st.Settings.UpdateNotice = "off"; return nil }); err != nil {
		t.Fatal(err)
	}
	if s := lastSeenNotice.Load(); s == nil || s.value != "off" || s.home != store.Home() {
		t.Errorf("after a commit: %+v", s)
	}
	lastSeenNotice.Store(nil)
	if _, err := loadState(); err != nil {
		t.Fatal(err)
	}
	if s := lastSeenNotice.Load(); s == nil || s.value != "off" {
		t.Errorf("after a read: %+v", s)
	}
}

// A long command (exec, a tunnel in the foreground, serve) read on; while
// it ran, config set turned the notice off and wrote the copy. When the
// long command ends, its repair must not write its old on back: it writes
// only what the store holds then.
func TestRepairNeverWritesAnOldRead(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "on"); e != nil {
		t.Fatal(e)
	}
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil { // meanwhile, from another terminal
		t.Fatal(e)
	}
	noticeIs(t, "off", "after config set off")
	lastSeenNotice.Store(&seenNotice{home: store.Home(), value: "on"}) // what the long command read before
	syncNotice(tcl)
	noticeIs(t, "off", "the long command's repair at its end")
}

// The repair at the end of a command never opens the store: no passphrase
// question and no keychain wait. When this process no longer holds the
// store open (a long command outlived the handle), it skips; the next
// command that reads the store repairs the copy.
func TestRepairNeverOpensTheStore(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	putNotice(t, "on")
	store.Close() // the handle is gone, as for a command that outlived it
	saved := store.KeySource
	store.KeySource = func(map[string]string, bool) ([]byte, map[string]string, error) {
		t.Error("the repair asked for the store's key")
		return nil, nil, errors.New("no key in this test")
	}
	t.Cleanup(func() { store.KeySource = saved })
	before := store.OpenTries()
	lastSeenNotice.Store(&seenNotice{home: store.Home(), value: "off"})
	syncNotice(tcl)
	if n := store.OpenTries() - before; n != 0 {
		t.Errorf("the repair opened the store %d times", n)
	}
	noticeIs(t, "on", "a repair without an open store skips")
}

// The repair never waits for another command's write step: while the lock
// every write step takes first is held, it skips at once.
func TestRepairNeverWaits(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	putNotice(t, "on")
	unlock, err := store.Lock(".runtime.lock") // the lock a write step takes first (store/runtime.go)
	if err != nil {
		t.Fatal(err)
	}
	lastSeenNotice.Store(&seenNotice{home: store.Home(), value: "off"})
	done := make(chan struct{})
	go func() { syncNotice(tcl); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the repair waited for another command's write step")
	}
	unlock()
	<-done
	noticeIs(t, "on", "a repair beside a write step skips")
}
