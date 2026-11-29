//go:build e2elab

package cloud

import "os"

// The e2e lab (test/e2e/checks/login.sh) runs `komando login aws` and
// `logout aws` against its own fake IAM Identity Center (test/e2e/sso).
// Only a komando built for the lab (go build -tags e2elab, see
// store/home_lab.go) reads the endpoints from these variables; a released
// komando has no way to send a login elsewhere.
func init() { useLabSSO() }

func useLabSSO() {
	if u := os.Getenv("KOMANDO_E2E_SSO_OIDC"); u != "" {
		ssoOIDCEndpoint = u
	}
	if u := os.Getenv("KOMANDO_E2E_SSO"); u != "" {
		ssoEndpoint = u
	}
}
