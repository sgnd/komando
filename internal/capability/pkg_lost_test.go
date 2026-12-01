package capability

import (
	"os"
	"strings"
	"testing"
)

// What pkg did and nothing does now is worded once: the Lost texts of the
// replaced IDs and the changelog's Breaking line carry the same words, each
// with its stand-in.
func TestPkgLossesAreWordedOnce(t *testing.T) {
	log, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, loss := range []string{pkgLostChanged, pkgLostDependents, pkgLostDryRun, pkgLostRollout} {
		if !strings.Contains(string(log), loss) {
			t.Errorf("CHANGELOG.md does not say: %s", loss)
		}
	}
	want := map[string][]string{
		"pkg.install": {pkgLostChanged},
		"pkg.rm":      {pkgLostChanged, pkgLostDependents},
		"pkg.upgrade": {pkgLostDryRun, pkgLostRollout},
	}
	for _, r := range Replacements() {
		losses, ok := want[r.Today]
		if !ok {
			continue
		}
		delete(want, r.Today)
		if r.Lost != strings.Join(losses, "; ") {
			t.Errorf("%s: Lost is %q, want %q", r.Today, r.Lost, strings.Join(losses, "; "))
		}
	}
	for id := range want {
		t.Errorf("%s is not a replaced ID", id)
	}
}
