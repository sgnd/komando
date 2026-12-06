package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
	"github.com/sgnd/komando/internal/version"
)

// statusChangedHome is a home with a server and a credential (made-up
// value), its store closed.
func statusChangedHome(t *testing.T) {
	t.Helper()
	invHome(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["web"] = &store.Host{Name: "web"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set(store.Save(), "office-pass", "made-up-office-pass"); err != nil {
		t.Fatal(err)
	}
	store.Close()
}

// `status --changed` answers the stamp of the files (store.ChangeStamp)
// for this komando, in data.stamp.
func TestStatusChangedGivesTheStamp(t *testing.T) {
	statusChangedHome(t)
	data, e := invRun(t, "status", "--changed")
	if e != nil {
		t.Fatalf("status --changed: %v", e)
	}
	want, err := store.ChangeStamp(version.Version)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := data["stamp"].(string); got != want {
		t.Errorf("data.stamp = %q, want store.ChangeStamp's %q", got, want)
	}
	for k := range data {
		if k != "stamp" && k != "_meta" {
			t.Errorf("data holds %q; --changed answers the stamp alone", k)
		}
	}
}

// It never opens the store and never reads the vault: no key, no hide
// list. A store that cannot be opened (its file cannot be read) does not
// stop it, where the full status stops.
func TestStatusChangedOpensNoStore(t *testing.T) {
	unixOnly(t, "file modes")
	statusChangedHome(t)
	db := store.Path(store.StoreFile)
	if err := os.Chmod(db, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(db, 0o600) })
	if os.Getuid() == 0 {
		t.Skip("root reads any file")
	}
	if _, e := invRun(t, "status"); e == nil {
		t.Fatal("the full status ran with a store it cannot read: this home does not test what it should")
	}
	store.Close()
	before, opensBefore := vault.Loads(), store.OpenTries()
	data, e := invRun(t, "status", "--changed")
	if e != nil {
		t.Fatalf("status --changed with a store it cannot read: %v", e)
	}
	if s, _ := data["stamp"].(string); s == "" {
		t.Error("no stamp")
	}
	if reads := vault.Loads() - before; reads != 0 {
		t.Errorf("status --changed read the vault %d times; want none", reads)
	}
	// an open whose error is dropped (closing idle VPNs drops it) shows
	// nothing above: count the tries
	if opens := store.OpenTries() - opensBefore; opens != 0 {
		t.Errorf("status --changed tried to open the store %d times; want none", opens)
	}
}

// Nothing changed between two calls: the same stamp. A change: another.
func TestStatusChangedMovesOnlyOnAChange(t *testing.T) {
	statusChangedHome(t)
	first, e := invRun(t, "status", "--changed")
	if e != nil {
		t.Fatal(e)
	}
	again, e := invRun(t, "status", "--changed")
	if e != nil {
		t.Fatal(e)
	}
	if first["stamp"] != again["stamp"] {
		t.Errorf("the stamp moved with nothing changed: %v, then %v", first["stamp"], again["stamp"])
	}
	if _, e := invRun(t, "host", "ssh", "add", "db", "--address", "192.0.2.10", "--user", "deploy"); e != nil {
		t.Fatal(e)
	}
	after, e := invRun(t, "status", "--changed")
	if e != nil {
		t.Fatal(e)
	}
	if after["stamp"] == again["stamp"] {
		t.Error("adding a server did not move the stamp")
	}
}

// The reads an app makes at launch, on activation and on its timer change
// nothing, so they leave the stamp as it was: an app that read again on
// every new stamp would otherwise read in a loop on its own reads.
func TestStatusChangedStaysOverReads(t *testing.T) {
	statusChangedHome(t)
	mustRun(t, "snippet", "create", "deploy", "systemctl restart app")
	stamp := func() string {
		t.Helper()
		store.Close() // as when a command's process ends
		s, err := store.ChangeStamp(version.Version)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := stamp()
	for _, read := range [][]string{
		{"version"}, {"list"}, {"status"}, {"status", "--changed"}, {"doctor"}, {"audit", "list", "--limit", "8"},
		{"snippet", "list"}, {"export", "kind:host"}, {"credential", "list"}, {"schema"}, {"vpn", "socks", "status"},
		{"host", "ssh", "list"}, {"group", "list"}, {"policy", "list"}, {"credential", "key", "list"},
	} {
		invRun(t, read...) // a read that fails changes nothing either
		if after := stamp(); after != before {
			t.Errorf("komando %s moved the stamp", strings.Join(read, " "))
			before = after
		}
	}
}

// In text it prints the stamp alone, for a script.
func TestStatusChangedText(t *testing.T) {
	statusChangedHome(t)
	want, err := store.ChangeStamp(version.Version)
	if err != nil {
		t.Fatal(err)
	}
	root := newRoot(tcl)
	t.Cleanup(endCommand)
	root.SetArgs([]string{"-o", "text", "status", "--changed"})
	var buf bytes.Buffer
	saved := tcl.out.W
	tcl.out.W = &buf
	defer func() { tcl.out.W = saved }()
	if err := root.Execute(); err != nil {
		t.Fatalf("status --changed -o text: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != want {
		t.Errorf("text output %q, want the stamp %q alone", got, want)
	}
}

// --changed and --short answer different questions: together they are a
// usage error.
func TestStatusChangedWithShort(t *testing.T) {
	statusChangedHome(t)
	_, e := invRun(t, "status", "--changed", "--short")
	if e == nil || e.Code != "USAGE" {
		t.Fatalf("status --changed --short: %v, want USAGE", e)
	}
	if !strings.Contains(e.Message, "--changed") || !strings.Contains(e.Message, "--short") {
		t.Errorf("the usage error %q does not name both flags", e.Message)
	}
}
