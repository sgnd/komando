package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func wantLine(t *testing.T, home, line, reason string) {
	t.Helper()
	d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
	switch {
	case reason == "" && d.Deny:
		t.Errorf("%s: want it allowed, got %q", line, d.Reason)
	case reason != "" && (!d.Deny || !strings.Contains(d.Reason, reason)):
		t.Errorf("%s: want a refusal with %q, got deny=%v %q", line, reason, d.Deny, d.Reason)
	}
}

// A glob is checked by the files it matches now, each through its link,
// and by the protected folders it could name: a link to a key is refused,
// while the shell's * passes over dot files and names a credential store
// among other folders without reading it, and a public key may be read.
func TestGuardGlobReadsAsTheShellMatches(t *testing.T) {
	home := guardRealHome(t)
	writeGuardFile(t, filepath.Join(home, ".env"))
	writeGuardFile(t, filepath.Join(home, "Library", "Keychains", "login.keychain-db"))
	writeGuardFile(t, filepath.Join(home, "src", "main.go"))
	for line, reason := range map[string]string{
		"wc -c ~/*":             "",
		"ls -d ~/*/*":           "",
		"wc -l ~/src/*.go":      "",
		"cat ~/.ssh/*.pub":      "",
		"cat ~/.e*":             "a file that holds secrets",
		"cat ~/.ssh/id_*":       "a private key",
		"cat ~/Library/Keyc*/*": "a credential store",
	} {
		wantLine(t, home, line, reason)
	}
	linkOrSkip(t, filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(home, "proj", "key-copy"))
	wantLine(t, home, "cat ~/proj/key*", "a private key")
}

// A glob that a command writes is refused when a file it matches now is
// the komando program, or when it could name a hook file by its name
// alone, even before that file exists.
func TestGuardWrittenGlobReachesAGuardFile(t *testing.T) {
	home := guardRealHome(t)
	wantLine(t, home, "cp /bin/true ~/bin/*", "a program named komando")
	wantLine(t, home, "cp /tmp/a ~/.gemini/setting?.json", "hook settings, which run komando's guard")
	wantLine(t, home, "cp /tmp/a ~/notes/*.txt", "")
}

// Grep reads the files it searches, Glob lists names only: a Grep of the
// home folder, also by default from the working folder, is refused; a
// Glob of it and a Grep of a project folder with a glob are not.
func TestGuardGrepAndGlobPaths(t *testing.T) {
	home := guardRealHome(t)
	src := filepath.Join(home, "src")
	for _, c := range []struct {
		tool   string
		in     map[string]any
		reason string
	}{
		{"Glob", map[string]any{"path": home, "pattern": "*.go"}, ""},
		{"Grep", map[string]any{"pattern": "x"}, "holds komando's data and private keys"},
		{"Grep", map[string]any{"pattern": "x", "path": src, "glob": "*.go"}, ""},
		{"Grep", map[string]any{"pattern": "x", "path": src, "glob": "../.ssh/*"}, "leave it out of the search"},
	} {
		d := checkTool(tcl, c.tool, c.in, home, home)
		switch {
		case c.reason == "" && d.Deny:
			t.Errorf("%s %v: want it allowed, got %q", c.tool, c.in, d.Reason)
		case c.reason != "" && (!d.Deny || !strings.Contains(d.Reason, c.reason)):
			t.Errorf("%s %v: want a refusal with %q, got deny=%v %q", c.tool, c.in, c.reason, d.Deny, d.Reason)
		}
	}
}

// mv's target folder is read in each form (-t DIR, -tDIR,
// --target-directory=DIR) so every other word is a source it moves, and
// a value of -S (the backup suffix) is no source.
func TestGuardMvTargetForms(t *testing.T) {
	home := guardRealHome(t)
	for line, reason := range map[string]string{
		"mv -t /tmp/x ~/.ssh":                 "moves",
		"mv -t/tmp/x ~/.ssh":                  "moves",
		"mv -vt /tmp/x ~/.ssh":                "moves",
		"mv --target-directory=/tmp/x ~/.ssh": "moves",
		"mv --target-directory /tmp/x ~/.ssh": "moves",
		"mv --verbose ~/.ssh /tmp/x":          "moves",
		"mv -b -S ~ /tmp/a /tmp/b":            "",
		"mv -t /tmp/x /tmp/a /tmp/b":          "",
	} {
		wantLine(t, home, line, reason)
	}
}

// The glob forms the guard does not read are found after quotes, command
// substitution and arithmetic, nested too; an unclosed (( is decided, not
// a crash.
func TestGuardGlobFormsAfterQuotesAndSubstitution(t *testing.T) {
	home := guardRealHome(t)
	for _, line := range []string{
		`ls 'x' *(D)`,
		`ls "x" *(D)`,
		"ls `*(D)`",
		`(( (1+2) > 0 )) && ls *(D)`,
		`ls [^]a]*`,
	} {
		wantLine(t, home, line, "komando's guard does not read")
	}
	checkTool(tcl, "Bash", map[string]any{"command": "echo $((1+2"}, home, home)
}
