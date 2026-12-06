package cli

import (
	"os"
	"testing"
	"time"
)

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
