package cli

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// pastedSecret is main's function, unchanged (decision of the chief,
// 2026-12-02): what main refuses the screen refuses, what main lets through
// the screen lets through. The golden holds main's answers (clean value and
// found) for 3586 values, made by running main's function
// (testdata/pasted_secret/gen.go, which holds a byte copy of it). The head's
// function must give exactly them.
func TestPastedSecretGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/pasted_secret_golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) < 2000 {
		t.Fatalf("the golden holds %d values, want at least 2000", len(lines))
	}
	for _, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("bad golden line %q", line)
		}
		v, err1 := strconv.Unquote(f[0])
		want, err2 := strconv.Unquote(f[1])
		if err1 != nil || err2 != nil {
			t.Fatalf("bad golden line %q", line)
		}
		got, found := pastedSecret(v)
		if got != want || found != (f[2] == "true") {
			t.Errorf("pastedSecret(%q) = %q %v, main gives %q %s", v, got, found, want, f[2])
		}
		if credentialShaped(v) != found {
			t.Errorf("credentialShaped(%q) = %v, pastedSecret says %v", v, !found, found)
		}
	}
}

// The function in the program is the text of main's: the same bytes as the
// copy in the generator (which is origin/main's, v0.19.0).
func TestPastedSecretIsMains(t *testing.T) {
	text := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i := strings.Index(s, "// pastedSecret takes the password out of")
		if i < 0 {
			t.Fatalf("%s has no pastedSecret", path)
		}
		j := strings.Index(s[i:], "\n}\n")
		return s[i : i+j+3]
	}
	if a, b := text("form_check.go"), text("testdata/pasted_secret/gen.go"); a != b {
		t.Errorf("pastedSecret is not main's text:\n%s\nmain's:\n%s", a, b)
	}
}
