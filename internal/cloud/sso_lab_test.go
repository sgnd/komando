//go:build e2elab

package cloud

import "testing"

// A komando built for the e2e lab sends the SSO login and logout to the
// lab's fake IAM Identity Center named by KOMANDO_E2E_SSO_OIDC and
// KOMANDO_E2E_SSO.
func TestLabSSOEndpoints(t *testing.T) {
	savedOIDC, savedPortal := ssoOIDCEndpoint, ssoEndpoint
	t.Cleanup(func() { ssoOIDCEndpoint, ssoEndpoint = savedOIDC, savedPortal })
	t.Setenv("KOMANDO_E2E_SSO_OIDC", "http://127.0.0.1:1/oidc")
	t.Setenv("KOMANDO_E2E_SSO", "http://127.0.0.1:1/portal")
	useLabSSO()
	if ssoOIDCEndpoint != "http://127.0.0.1:1/oidc" || ssoEndpoint != "http://127.0.0.1:1/portal" {
		t.Fatalf("endpoints %q %q", ssoOIDCEndpoint, ssoEndpoint)
	}
}
