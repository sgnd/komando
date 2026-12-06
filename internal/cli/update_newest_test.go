package cli

import (
	"os"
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
	for _, tag := range []string{"v0.27.0", "v1.0.0-rc.1"} {
		putNewestFile(t, `{"tag":"`+tag+`","checked_at":"2026-12-07T09:12:00Z"}`)
		if c, ok := readNewest(); !ok || c.Tag != tag {
			t.Errorf("%s: read %+v, %v", tag, c, ok)
		}
	}
	for _, tag := range []string{"v0.27.0\\u001b[31m", "v0.27.0\\nrun this", "hello", "", "0.27.0", "v0.27.0 ", "v0.27"} {
		putNewestFile(t, `{"tag":"`+tag+`","checked_at":"2026-12-07T09:12:00Z"}`)
		if c, ok := readNewest(); ok {
			t.Errorf("%q: taken as %+v", tag, c)
		}
	}
	putNewestFile(t, "not json")
	if _, ok := readNewest(); ok {
		t.Error("a file that is not JSON was taken")
	}
}

// version's JSON gives the cached answer: the tag, whether it is newer
// than this komando, and when it was checked; nothing when nothing is
// cached or the notice is off.
func TestVersionGivesNewest(t *testing.T) {
	invHome(t)
	runningAs(t, "v0.25.0")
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
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z","off":true}`)
	if n := newest(); n != nil {
		t.Errorf("notice off in the file, newest %v", n)
	}
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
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
	if l := newerLine(); l != "" {
		t.Errorf("nothing cached: %q", l)
	}
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`)
	if l := newerLine(); l != "A newer komando is out: v0.27.0 (this is v0.25.0). Update with: komando update" {
		t.Errorf("newer cached: %q", l)
	}
	putNewestFile(t, `{"tag":"v0.25.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if l := newerLine(); l != "" {
		t.Errorf("the same release: %q", l)
	}
	runningAs(t, "dev")
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	if l := newerLine(); l != "" {
		t.Errorf("a build from source is not told to update: %q", l)
	}
}

// The person's screen carries the line under its first line.
func TestPersonScreenHasTheNewerLine(t *testing.T) {
	setHome(t, t.TempDir())
	runningAs(t, "v0.25.0")
	putNewestFile(t, `{"tag":"v0.27.0","checked_at":"2026-12-07T09:12:00Z"}`)
	lines := strings.Split(personHelpAt(0), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "komando: one safe command line") || lines[2] != newerLine() {
		t.Errorf("first lines %q", lines[:min(3, len(lines))])
	}
}

// update reads the newest tag anyway: it keeps it for the notice, also in
// a dry run (the apps' on-demand check).
func TestUpdateKeepsTheNewest(t *testing.T) {
	f := &fakeReleases{newest: "v0.7.0", tags: []string{"v0.7.0"}}
	updateLab(t, "v0.6.0", f)
	updateJSON(t, "--dry-run")
	if c, ok := readNewest(); !ok || c.Tag != "v0.7.0" || time.Since(c.CheckedAt) > time.Minute {
		t.Errorf("after update --dry-run the cache holds %+v, %v", c, ok)
	}
}

// The hidden check makes the one request and keeps the tag; a failure
// keeps only the time of the try, so the next one waits a day.
func TestNewestCheck(t *testing.T) {
	f := &fakeReleases{newest: "v0.7.0", tags: []string{"v0.7.0"}}
	updateLab(t, "v0.6.0", f)
	if _, e := invRun(t, "newest-check"); e != nil {
		t.Fatal(e)
	}
	c, ok := readNewest()
	if !ok || c.Tag != "v0.7.0" || time.Since(c.CheckedAt) > time.Minute || time.Since(c.TriedAt) > time.Minute {
		t.Fatalf("after the check the cache holds %+v, %v", c, ok)
	}
	if err := os.Remove(newestPath()); err != nil {
		t.Fatal(err)
	}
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
		{newestCache{Off: true}, false},
	} {
		if got := newestCheckDue(c.cache, now); got != c.due {
			t.Errorf("%+v: due %v, want %v", c.cache, got, c.due)
		}
	}
	t.Setenv("KOMANDO_UPDATE_NOTICE", "off")
	if newestCheckDue(newestCache{}, now) {
		t.Error("due with KOMANDO_UPDATE_NOTICE=off")
	}
}

// update_notice is set and shown like any setting (a display setting,
// outside the safety rows); newest.json mirrors it, so the notice reads
// it without the store.
func TestUpdateNoticeSetting(t *testing.T) {
	invHome(t)
	if _, e := invRun(t, "config", "set", "update_notice", "off"); e != nil {
		t.Fatal(e)
	}
	if c, ok := readNewestFile(); !ok || !c.Off {
		t.Errorf("off: the file holds %+v, %v", c, ok)
	}
	if d, e := invRun(t, "config", "show"); e != nil || !holdsSetting(d, "update_notice", "off") {
		t.Errorf("config show after off: %v, %v", d, e)
	}
	if _, e := invRun(t, "config", "set", "update_notice", "on"); e != nil {
		t.Fatal(e)
	}
	if c, _ := readNewestFile(); c.Off {
		t.Error("on: the file still says off")
	}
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
