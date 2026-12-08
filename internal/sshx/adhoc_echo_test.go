package sshx

import (
	"strings"
	"testing"
)

// An ad-hoc target keeps its text as its name, so a password typed in it must
// be refused before there is a name: as a login name, or as a port.
func TestParseAdhocRefusesAPassword(t *testing.T) {
	for _, s := range []string{"deploy:PWTOK91@10.0.0.5", "deploy:PWTOK91@10.0.0.5:22", "deploy@10.0.0.5:PWTOK91", "10.0.0.5:PWTOK91"} {
		h, err := ParseAdhoc(s)
		if err == nil {
			t.Errorf("%s: read as a target named %q", s, h.Name)
			continue
		}
		if strings.Contains(err.Error(), "PWTOK91") {
			t.Errorf("%s: the error repeats the password: %v", s, err)
		}
	}
	if h, err := ParseAdhoc("deploy@10.0.0.5:2222"); err != nil || h.User != "deploy" || h.Port != 2222 || h.Name != "deploy@10.0.0.5:2222" {
		t.Errorf("a valid target: %+v, %v", h, err)
	}
}
