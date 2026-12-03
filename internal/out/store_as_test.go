package out

import (
	"bytes"
	"strings"
	"testing"
)

// A line StoreAs names is stored (Stored) and sent to an AI agent (text
// and JSON) as its masked twin, and reaches a person whole; the next
// command forgets it.
func TestStoreAsSwapsOnlyWhatIsStoredOrSent(t *testing.T) {
	shown := "runs `kubelogin --oidc-client-secret S3cret-9157 'a\"b'` to log in"
	stored := "runs `kubelogin --oidc-client-secret '[hidden]' 'a\"b'` to log in"
	for _, mask := range []bool{false, true} {
		var w bytes.Buffer
		p := &Printer{Format: "json", W: &w, Mask: mask}
		p.StoreAs(shown, stored)
		if got := p.Stored("the stop: " + shown); strings.Contains(got, "S3cret") || !strings.Contains(got, "--oidc-client-secret") {
			t.Errorf("mask %v: stored as %q", mask, got)
		}
		text := p.Redact(shown)
		p.Fail("cluster", Errf(ExitPolicy, "SAFETY_SETTING", "", "%s", shown))
		if leaked := strings.Contains(text, "S3cret") || strings.Contains(w.String(), "S3cret"); leaked != !mask {
			t.Errorf("mask %v: text %q, JSON %s", mask, text, w.String())
		}
		if !strings.Contains(w.String(), "--oidc-client-secret") {
			t.Errorf("mask %v: the JSON lost the line: %s", mask, w.String())
		}
		p.ForgetAdded()
		if got := p.Stored(shown); strings.Contains(got, "[hidden]") {
			t.Errorf("mask %v: a line of the command before is still swapped: %q", mask, got)
		}
	}
}

// A line that holds another is swapped whole, whatever order StoreAs got
// them in: swapped part by part, the longer line would no longer match and
// keep what only its own twin hides.
func TestStoreAsSwapsTheLongestLineFirst(t *testing.T) {
	short := "`x --secret S3cretAAA`"
	long := short + " through `y --token T0kenBBB`"
	p := &Printer{}
	p.StoreAs(short, "`x --secret [hidden]`")
	p.StoreAs(long, "`x --secret [hidden]` through `y --token [hidden]`")
	if got := p.Stored("the stop: " + long); strings.Contains(got, "S3cret") || strings.Contains(got, "T0ken") {
		t.Errorf("stored as %q", got)
	}
}
