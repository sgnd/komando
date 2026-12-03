package cli

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/transport"
)

// A registry that sends its blobs on to storage over plain http gets an
// error code of its own and a hint to serve that storage over https; the
// message names the hop by scheme and host only and speaks of no login.
func TestRegistryStorageOverHTTP(t *testing.T) {
	err := fmt.Errorf("copy: %w", &url.Error{Op: "Get", URL: "https://cdn.example.com/blob?X-Amz-Signature=made-up",
		Err: &transport.DowngradeError{Target: "http://storage.example.com:9000"}})
	e, ok := registryErr(err).(*out.Error)
	if !ok || e.Code != "REGISTRY_STORAGE_DENIED" || !strings.Contains(e.Hint, "serve that storage over https") {
		t.Fatalf("got %+v", registryErr(err))
	}
	if strings.Contains(e.Message, "made-up") || strings.Contains(e.Message, "/blob") || strings.Contains(e.Message, "login") {
		t.Errorf("message %q", e.Message)
	}
}
