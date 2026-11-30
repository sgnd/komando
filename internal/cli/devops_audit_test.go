package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
)

// devopsHome is a komando home with web1 (logs in as deploy) and the
// Windows server win1; nothing is reached, every run is checked offline.
func devopsHome(t *testing.T) {
	t.Helper()
	invHome(t)
	t.Setenv("KOMANDO_NO_DIALOG", "1")
	mustRun(t, "host", "ssh", "add", "web1", "deploy@10.255.255.1")
	mustRun(t, "host", "ssh", "add", "web2", "ops@10.255.255.2")
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["win1"] = &store.Host{Name: "win1", Address: "10.255.255.3", User: "Administrator", OS: store.OSWindows}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPkgUpdateTakesNoPackages(t *testing.T) {
	devopsHome(t)
	e := wantCode(t, "USAGE", "pkg", "update", "web1", "nginx", "--dry-run")
	if !strings.Contains(e.Hint, "pkg upgrade web1 nginx") {
		t.Errorf("hint %q", e.Hint)
	}
	mustRun(t, "pkg", "update", "web1", "--dry-run")
}

func TestWaitTakesDurations(t *testing.T) {
	for in, want := range map[string]time.Duration{"10s": 10 * time.Second, "2m": 2 * time.Minute, "1d": 24 * time.Hour} {
		var d time.Duration
		if err := (&durFlag{d: &d}).Set(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	for d, want := range map[time.Duration]string{0: "0", 10 * time.Minute: "10m", time.Hour: "1h", 90 * time.Second: "1m30s"} {
		if got := (&durFlag{d: &d}).String(); got != want {
			t.Errorf("%v shows as %s, want %s", d, got, want)
		}
	}
}
