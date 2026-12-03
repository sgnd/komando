package out

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

type refusal struct{}

func (refusal) Error() string    { return "refusing a redirect from https to http://storage:9000" }
func (refusal) RedirectRefused() {}

// A refused redirect names the request it came from (an https hop the
// server chose, with a signed query) by scheme and host only, also inside
// another error and through Errf; any other error is left as it is.
func TestHideRedirectURLs(t *testing.T) {
	const secret = "made-up-signature"
	hop := &url.Error{Op: "Get", URL: "https://cdn.example.com/blob?X-Amz-Signature=" + secret, Err: refusal{}}
	wrapped := fmt.Errorf("registry: %w", hop)
	for _, got := range []string{HideRedirectURLs(wrapped).Error(), Errf(ExitRemote, "X", "", "copy failed: %v", wrapped).Message} {
		if strings.Contains(got, secret) || strings.Contains(got, "/blob") || !strings.Contains(got, `"https://cdn.example.com"`) {
			t.Errorf("got %q", got)
		}
	}
	other := &url.Error{Op: "Get", URL: "https://api.example.com/v2/?page=2", Err: fmt.Errorf("timeout")}
	if got := HideRedirectURLs(other).Error(); got != other.Error() {
		t.Errorf("another error changed: %q", got)
	}
}
