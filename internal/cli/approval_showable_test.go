package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestApprovalShowable: the window shows every character that runs. Text
// that is not valid, too long, with a long run of spaces, a line break, a
// control or invisible character, a combining mark or a letter that draws
// nothing cannot be shown as it is; the command line writes such
// characters as escapes.
func TestApprovalShowable(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
	}{
		{"plain", "komando host ssh exec web1 -- uptime", ""},
		{"letters of other scripts", "echo café 日本 €", ""},
		{"not text", "echo \xff", "it is not valid text"},
		{"500 characters", strings.Repeat("x", approvalMaxLen), ""},
		{"501 characters", strings.Repeat("é", approvalMaxLen+1), "it is 501 characters long, more than the 500 the window shows"},
		{"16 spaces", "a" + strings.Repeat(" ", maxSpaces) + "b", ""},
		{"17 spaces", "a" + strings.Repeat(" ", maxSpaces+1) + "b", "it has a long run of spaces, which can push a part of it out of view"},
		{"runs of 16, apart", "a" + strings.Repeat(" ", maxSpaces) + "b" + strings.Repeat(" ", maxSpaces) + "c", ""},
		{"line break", "a\nb", "it has a line break"},
		{"carriage return", "a\rb", "it has a line break"},
		{"control", "a\x1b[8mb", "it has the control character U+001B"},
		{"bidi override", "a\u202eb", "it has the invisible character U+202E"},
		{"zero width", "a\u200bb", "it has the invisible character U+200B"},
		{"combining mark", "e\u0301", "it has the character U+0301, which may not show as it runs"},
		{"no-break space", "a\u00a0b", "it has the character U+00A0, which may not show as it runs"},
		{"ideographic space", "a\u3000b", "it has the character U+3000, which may not show as it runs"},
		{"HANGUL FILLER", "a\u3164b", "it has the character U+3164, which may not show as it runs"},
	} {
		if got := unshowable(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// the fillers and blank patterns: letters (Lo, So) that draw nothing
	for _, r := range []rune{0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0} {
		if plainRune(r) {
			t.Errorf("%U is plain", r)
		}
		if got := commandLineOf([]string{"echo", "a" + string(r)}); !strings.Contains(got, `\u`) {
			t.Errorf("%U: written as itself: %q", r, got)
		}
	}
	for _, r := range []rune{' ', 'a', '~', '`', 'é', 'ß', '日', '€', '٣', 0x0903 /* a spacing mark */} {
		if !plainRune(r) {
			t.Errorf("%U is not plain", r)
		}
	}
	for _, r := range []rune{0x0301, 0x20dd, 0x200b, 0x00a0, 0x2028, 0x0085, 0x7f, '\t'} {
		if plainRune(r) {
			t.Errorf("%U is plain", r)
		}
	}
}

// The command line writes a long run of spaces as \x20, each space of it,
// and keeps a short run as spaces, also in an argument written with
// escapes for another reason.
func TestApprovalShowableSpaces(t *testing.T) {
	sp := func(n int) string { return strings.Repeat(" ", n) }
	x20 := func(n int) string { return strings.Repeat(`\x20`, n) }
	for _, c := range []struct {
		arg, want string
	}{
		{"a" + sp(maxSpaces+4) + "b", `$'a` + x20(maxSpaces+4) + `b'`},
		{"a" + sp(maxSpaces+1) + "b" + sp(3) + "c", `$'a` + x20(maxSpaces+1) + `b   c'`},
		{"a\n" + sp(maxSpaces) + "b", `$'a\n` + sp(maxSpaces) + `b'`},
		{"a" + sp(maxSpaces) + "b", `'a` + sp(maxSpaces) + `b'`},
		{"x\u3164y", `$'x\u3164y'`},
	} {
		if got := commandLineOf([]string{c.arg}); got != "komando "+c.want {
			t.Errorf("%q:\n got %s\nwant komando %s", c.arg, got, c.want)
		}
	}
}

// systemTool finds a program in the system's folders, never a folder of
// that name.
func TestApprovalSystemTool(t *testing.T) {
	unixOnly(t, "the tools are in /usr/bin and /bin")
	p := systemTool("sh")
	if p == "" {
		t.Fatal("no sh")
	}
	if fi, err := os.Stat(p); err != nil || fi.IsDir() || filepath.Base(p) != "sh" {
		t.Errorf("sh: %s %v", p, err)
	}
	// a name that is a folder in /usr (lib, bin) is not a program in /usr/bin
	if p := systemTool(".."); p != "" {
		t.Errorf("a folder was taken for a program: %s", p)
	}
	if p := systemTool("komando-no-such-tool"); p != "" {
		t.Errorf("a missing tool: %s", p)
	}
}
