//go:build !e2elab

package cloud

import (
	"os/exec"
	"strings"
	"testing"
)

// sso_lab.go is left out of a normal build, so a released komando reads no
// variable that sends the AWS login elsewhere (store/home_nolab_test.go
// checks that releases never name the e2elab tag).
func TestNoLabSSOInReleases(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.GoFiles}} | {{.IgnoredGoFiles}}", ".").Output()
	if err != nil {
		t.Fatal("go list: ", err)
	}
	built, ignored, _ := strings.Cut(string(out), "|")
	if strings.Contains(built, "sso_lab.go") || !strings.Contains(ignored, "sso_lab.go") {
		t.Errorf("sso_lab.go is in a normal build: %s", out)
	}
}
