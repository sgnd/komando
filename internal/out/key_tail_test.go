package out

import (
	"strings"
	"testing"
)

// The end of a private key, without its BEGIN line (a read of the end of a
// file), is hidden too, numbered or not.
func TestKeyTailIsHidden(t *testing.T) {
	body := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\nb3BlbnNzaC1rZXk\n-----END RSA PRIVATE KEY-----\n"
	for _, s := range []string{
		body,
		"log line\n" + body,
		"    41\tMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n    42\t-----END PRIVATE KEY-----\n",
	} {
		got := MaskSecrets(s)
		if strings.Contains(got, "MIIE") || strings.Contains(got, "b3Bl") || !strings.Contains(got, "[hidden: private key]") {
			t.Errorf("MaskSecrets(%q) = %q", s, got)
		}
	}
}
