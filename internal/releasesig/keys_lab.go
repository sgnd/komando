//go:build e2elab

package releasesig

import "os"

// The e2e lab's install area (test/e2e/checks/install.sh) signs its
// releases with a key made for the run. Only a komando built for the lab
// (go build -tags e2elab) reads that key from KOMANDO_E2E_RELEASE_KEY, and
// then trusts no other. A released komando has no such variable
// (scripts/no-lab-build.sh).
func init() { useLabKey() }

func useLabKey() {
	if k := os.Getenv("KOMANDO_E2E_RELEASE_KEY"); k != "" {
		Keys = []string{k}
	}
}
