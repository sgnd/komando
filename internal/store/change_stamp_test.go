package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// stampHome is a fresh data folder for one test.
func stampHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KOMANDO_HOME", home)
	t.Cleanup(Close) // before the folder goes: Windows cannot remove an open file
	return home
}

func stampOf(t *testing.T, version string) string {
	t.Helper()
	s, err := ChangeStamp(version)
	if err != nil {
		t.Fatalf("ChangeStamp: %v", err)
	}
	if s == "" {
		t.Fatal("ChangeStamp gave an empty stamp")
	}
	return s
}

// A home with nothing in it yet has a stamp too, and it stays the same
// until something is saved.
func TestChangeStampOfAFreshHome(t *testing.T) {
	stampHome(t)
	first := stampOf(t, "1.0.0")
	if again := stampOf(t, "1.0.0"); again != first {
		t.Errorf("the stamp of an empty home moved with nothing saved: %s, then %s", first, again)
	}
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	if made := stampOf(t, "1.0.0"); made == first {
		t.Error("the stamp did not move when the store was made")
	}
}

// Opening the store and reading it change nothing, so the stamp stays the
// same: each command opens the store anew.
func TestChangeStampSameWithoutChange(t *testing.T) {
	stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	Close()
	before := stampOf(t, "1.0.0")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	Close()
	if after := stampOf(t, "1.0.0"); after != before {
		t.Errorf("a read moved the stamp: %s, then %s", before, after)
	}
}

// Every write step to the records moves it.
func TestChangeStampMovesOnStoreWrite(t *testing.T) {
	stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	before := stampOf(t, "1.0.0")
	update(t, func(s *State) { s.Hosts["db"] = &Host{Name: "db"} })
	if after := stampOf(t, "1.0.0"); after == before {
		t.Error("adding a server did not move the stamp")
	}
}

// What runs (VPN sessions, tunnels, logins) lives in runtime.json, which a
// write step to the records does not touch: a change there moves it too.
func TestChangeStampMovesOnRuntimeWrite(t *testing.T) {
	stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	before := stampOf(t, "1.0.0")
	if err := UpdateRuntime(Save(), func(s *State) error {
		s.Sessions["office"] = &VpnSession{Vpn: "office", PID: 42}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if after := stampOf(t, "1.0.0"); after == before {
		t.Error("a new VPN session in runtime.json did not move the stamp")
	}
}

// A store put back in place (a restore) moves it, even with the same size
// and the same modification time as the one it replaced.
func TestChangeStampMovesWhenTheStoreIsReplaced(t *testing.T) {
	home := stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	Close()
	path := filepath.Join(home, StoreFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	before := stampOf(t, "1.0.0")
	time.Sleep(20 * time.Millisecond) // a later change time for the copy
	copyPath := path + ".copy"
	if err := os.WriteFile(copyPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(copyPath, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(copyPath, path); err != nil {
		t.Fatal(err)
	}
	if after := stampOf(t, "1.0.0"); after == before {
		t.Error("a store put back with the same bytes, size and modification time did not move the stamp")
	}
}

// Another komando may read the same records differently: an update of
// komando moves it.
func TestChangeStampMovesWithTheVersion(t *testing.T) {
	stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	if stampOf(t, "1.0.0") == stampOf(t, "1.0.1") {
		t.Error("the stamp is the same for two versions of komando")
	}
}

// The stamp is worked out from the files alone: it never opens the store.
func TestChangeStampOpensNoStore(t *testing.T) {
	stampHome(t)
	update(t, func(s *State) { s.Hosts["web"] = &Host{Name: "web"} })
	Close()
	stampOf(t, "1.0.0")
	if storeIsOpen() {
		t.Error("ChangeStamp opened the store")
	}
}

// storeIsOpen says whether this process holds any store open.
func storeIsOpen() bool {
	dbMu.Lock()
	defer dbMu.Unlock()
	return len(dbOpen)+len(lookOpen)+len(retired) > 0
}
