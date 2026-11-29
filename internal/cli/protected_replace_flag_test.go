package cli

import (
	"fmt"
	"strings"
	"testing"
)

// add --overwrite --protected=false on a protected entry replaces it, keeps
// the mark and says so in one line that names the edit that removes it; that
// edit works as named. Without the typed flag nothing is said.
func TestAddOverwriteProtectedFalseSaysTheMarkStays(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.1")
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	protectAll(t, "w1", "r1", "cloud")
	for _, c := range []struct {
		name string
		add  []string
		edit string
	}{
		{"w1", []string{"host", "ssh", "add", "w1", "u@10.0.0.9"}, "komando host ssh edit w1 --protected=false"},
		{"r1", []string{"cache", "redis", "add", "r1", "redis://127.0.0.1:6380/0"}, "komando cache redis edit r1 --protected=false"},
		{"cloud", []string{"vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "bob"}, "komando vpn ikev2 edit cloud --protected=false"},
	} {
		if w := fmt.Sprint(mustRun(t, append(c.add, "--overwrite", "--yes")...)["warnings"]); strings.Contains(w, "stays protected") {
			t.Errorf("%v without --protected=false: no line, got %s", c.add, w)
		}
		w := fmt.Sprint(mustRun(t, append(c.add, "--overwrite", "--yes", "--protected=false")...)["warnings"])
		want := c.name + " stays protected: remove the mark with `" + c.edit + "`"
		if !strings.Contains(w, want) || strings.Count(w, "stays protected") != 1 {
			t.Errorf("%v --protected=false: warnings %s, want one line %q", c.add, w, want)
		}
	}
	wantProtectedAfterReplace(t, "w1", "r1", "cloud")
	for _, c := range [][]string{
		{"host", "ssh", "edit", "w1", "--protected=false", "--yes"},
		{"cache", "redis", "edit", "r1", "--protected=false", "--yes"},
		{"vpn", "ikev2", "edit", "cloud", "--protected=false", "--yes"},
	} {
		mustRun(t, c...)
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	closeStoreAtEnd(t)
	if st.Hosts["w1"].Protected || st.Conns["r1"].Protected || st.Vpns["cloud"].Protected {
		t.Errorf("the named edits did not take the mark off: %v %v %v", st.Hosts["w1"].Protected, st.Conns["r1"].Protected, st.Vpns["cloud"].Protected)
	}
}

// The dry run of add --overwrite shows the mark the real run keeps, and the
// line for a typed --protected=false.
func TestAddOverwriteDryRunShowsTheKeptMark(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.1")
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	protectAll(t, "w1", "r1", "cloud")
	for _, c := range []struct {
		name, key string
		add       []string
	}{
		{"w1", "", []string{"host", "ssh", "add", "w1", "u@10.0.0.9"}},
		{"r1", "", []string{"cache", "redis", "add", "r1", "redis://127.0.0.1:6380/0"}},
		{"cloud", "would_add", []string{"vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "bob"}},
	} {
		d := mustRun(t, append(c.add, "--overwrite", "--yes", "--dry-run", "--protected=false")...)
		shown := d
		if c.key != "" {
			shown, _ = d[c.key].(map[string]any)
		}
		if shown["protected"] != true {
			t.Errorf("%v --dry-run shows protected %v, want true: %v", c.add, shown["protected"], d)
		}
		if w := fmt.Sprint(d["warnings"]); !strings.Contains(w, c.name+" stays protected") {
			t.Errorf("%v --dry-run: warnings %s lack the line", c.add, w)
		}
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	closeStoreAtEnd(t)
	if st.Hosts["w1"].Address != "10.0.0.1" || st.Conns["r1"].URL != "redis://127.0.0.1:6379/0" || st.Vpns["cloud"].User != "alice" {
		t.Errorf("a dry run changed the entries")
	}
}
