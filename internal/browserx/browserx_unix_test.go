//go:build !windows

package browserx

import "testing"

// Outside Windows Find never looks in Windows folders and takes no
// Windows browser.
func TestNoWindowsBrowsersHere(t *testing.T) {
	if roots := windowsBrowserRoots(); roots != nil {
		t.Errorf("windowsBrowserRoots() = %v, want none", roots)
	}
	if browserSafe(browserCandidate{path: "/usr/bin/chromium"}) {
		t.Error("browserSafe took a browser outside Windows")
	}
}
