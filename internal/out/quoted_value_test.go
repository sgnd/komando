package out

import (
	"encoding/json"
	"strings"
	"testing"
)

// A stored value with a single quote in it, written into a command line
// as one quoted shell or PowerShell word (exec's words after --, a pod's
// argument vector), is hidden there too: in text output, in JSON output
// and in the audit line (which hides stored values exactly).
func TestQuotedValueIsHidden(t *testing.T) {
	const v = "pa'ss-word-9157"
	p := &Printer{Secrets: func() map[string]string { return map[string]string{"db": v} }}
	asJSON := func(s string) string {
		b, _ := json.Marshal(map[string]string{"would_run": s})
		return string(p.redactJSON(b, true))
	}
	for _, line := range []string{
		`mysql -p'pa'"'"'ss-word-9157' app`, // sh, as sshx.Q quotes
		`mysql -p'pa'\''ss-word-9157' app`,  // sh, the other common way
		`& 'mysql' '-ppa''ss-word-9157'`,    // PowerShell, as sshx.PSQ quotes
		"mysql -p" + v + " app",             // as typed
	} {
		for name, got := range map[string]string{"text": p.Redact(line), "audit": p.RedactExact(line), "JSON": asJSON(line)} {
			if strings.Contains(got, "ss-word") || !strings.Contains(got, "[credential:db]") {
				t.Errorf("%s of %q = %q", name, line, got)
			}
		}
	}
	// a value without a quote has no other form: nothing more is hidden
	q := &Printer{Secrets: func() map[string]string { return map[string]string{"db": "plain-word-9157"} }}
	if got := q.RedactExact("echo 'plain' x"); got != "echo 'plain' x" {
		t.Errorf("a value without a quote: %q", got)
	}
}

// PowerShell's quoting (sshx.PSQ) doubles the typographic single quotes
// too: a stored value with one stays hidden in that form.
func TestPowerShellQuotedValueIsHidden(t *testing.T) {
	const v = "pa’ss-word-9157"
	p := &Printer{Secrets: func() map[string]string { return map[string]string{"db": v} }}
	line := "& 'mysql' '-ppa’’ss-word-9157'"
	b, _ := json.Marshal(map[string]string{"would_run": line})
	for name, got := range map[string]string{"text": p.Redact(line), "audit": p.RedactExact(line), "JSON": string(p.redactJSON(b, true))} {
		if strings.Contains(got, "ss-word") {
			t.Errorf("%s: %q", name, got)
		}
	}
}
