package out

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// refusedHop is the text net/http gives a refused redirect whose request
// was an https hop the server chose, with a signed query.
const (
	secret     = "made-up-signature"
	refusedHop = `Get "https://cdn.example.com/blob/sha256:abc?X-Amz-Signature=` + secret + `": refusing a redirect from https to http://storage.example.com:9000: komando does not leave https once a request is on it`
)

// Every way an error's text reaches output or a stored record names a
// refused redirect's URLs by scheme and host only: an error flattened to a
// string first (komando update, the AWS login check), a joined error that
// reaches Fail as it is, a field of the data (a copy's list of failures),
// the audit record, and a printer that hides nothing else (NoRedact).
func TestRefusedRedirectURLsInEveryOutput(t *testing.T) {
	flat := fmt.Errorf("cannot reach komando's releases: %s", refusedHop)
	joined := errors.Join(errors.New("first try failed"), errors.New(refusedHop))
	run := func(f func(p *Printer)) string {
		var out, errOut bytes.Buffer
		for _, format := range []string{"json", "text"} {
			f(&Printer{Format: format, W: &out, Err: &errOut})
		}
		return out.String() + errOut.String()
	}
	for name, got := range map[string]string{
		"a flattened error": run(func(p *Printer) { p.Fail("update", flat) }),
		"a joined error":    run(func(p *Printer) { p.Fail("update", joined) }),
		"an Errf message":   run(func(p *Printer) { p.Fail("copy", Errf(ExitRemote, "X", "", "%s", refusedHop)) }),
		"a field of the data": run(func(p *Printer) {
			p.Print("copy", map[string]any{"errors": []any{map[string]any{"message": refusedHop}}}, nil)
		}),
		"the stored record":       (&Printer{}).Stored(refusedHop),
		"a printer that hides no": (&Printer{NoRedact: true}).Redact(refusedHop),
	} {
		if strings.Contains(got, secret) || strings.Contains(got, "/blob") {
			t.Errorf("%s: the hop's path or query is in %q", name, got)
		}
		if !strings.Contains(got, "cdn.example.com") || !strings.Contains(got, "refusing a redirect") {
			t.Errorf("%s: the refusal or its host is gone from %q", name, got)
		}
	}
	other := `Get "https://api.example.com/v2/?page=2": context deadline exceeded`
	if got := HideRedirectText(other); got != other {
		t.Errorf("another error changed: %q", got)
	}
}
