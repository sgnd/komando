package cli

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/registry"
	"github.com/sgnd/komando/internal/transport"
)

// A registry that sends its blobs on to storage over plain http gets an
// error code of its own and a hint to serve that storage over https; the
// message names the hop by scheme and host only and speaks of no login.
func TestRegistryStorageOverHTTP(t *testing.T) {
	down := &url.Error{Op: "Get", URL: "https://cdn.example.com/blob?X-Amz-Signature=made-up",
		Err: &transport.DowngradeError{Target: "http://storage.example.com:9000"}}
	err := fmt.Errorf("copy: %w", &registry.StorageHTTPError{Target: "http://storage.example.com:9000", Err: down})
	e, ok := registryErr(err).(*out.Error)
	if !ok || e.Code != "REGISTRY_STORAGE_DENIED" || !strings.Contains(e.Hint, "serve that storage over https") {
		t.Fatalf("got %+v", registryErr(err))
	}
	// as printed or stored (out cuts the hop's URL there)
	if shown := out.HideRedirectText(e.Message); strings.Contains(shown, "made-up") || strings.Contains(shown, "/blob") || strings.Contains(shown, "login") {
		t.Errorf("message %q", shown)
	}
}

// Any other refused redirect of a registry command (its token service,
// /v2/, a proxy in front, an unreadable Location) gets a neutral message
// and hint, not the storage ones.
func TestRegistryOtherRefusedRedirect(t *testing.T) {
	for _, target := range []string{"http://auth.example.com", ""} {
		err := &url.Error{Op: "Get", URL: "https://registry.example.com/v2/", Err: &transport.DowngradeError{Target: target}}
		e, ok := registryErr(err).(*out.Error)
		if !ok || e.Code != "REGISTRY_ERROR" || strings.Contains(e.Hint+e.Message, "storage") || !strings.Contains(e.Hint, "https") {
			t.Errorf("target %q: %+v", target, registryErr(err))
		}
	}
}
