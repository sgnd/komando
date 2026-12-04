package cli

import (
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// positionLines are lines built from the bytes the guard's lexers read:
// quotes, \, line breaks, $( and `, the command ends, redirects, $'...'
// and here-documents.
func positionLines(n int) []string {
	parts := []string{"a", "b", " ", "'", `"`, `\`, "\n", "$(", ")", "`", ";", "|", "&", "<", ">", "<<<", "<<'E'\nx\nE\n", "<<E\n$(y)\nE\n", "$'\\x41'", `$"z"`, "2>", "\\\n", "é", "\xff"}
	r := rand.New(rand.NewSource(8))
	lines := make([]string, n)
	for i := range lines {
		var b strings.Builder
		for k := r.Intn(14); k >= 0; k-- {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		lines[i] = b.String()
	}
	return lines
}

// Each command shellCuts gives stands in the line where it says it starts,
// so a command is placed by that position and never by a search for its
// text, which an earlier command or a redirect's word may hold too.
func TestGuardShellCutsPlaceEachCommand(t *testing.T) {
	for _, line := range append(positionLines(3000), "<<< 'x # $S' $S", "a && a", "a 'b", "$((1+2))") {
		segs, _, starts := shellCuts(line)
		if len(starts) != len(segs) {
			t.Fatalf("shellCuts(%q): %d starts for %d commands", line, len(starts), len(segs))
		}
		for k, seg := range segs {
			if s := starts[k]; s < 0 || s+len(seg) > len(line) || line[s:s+len(seg)] != seg {
				t.Errorf("shellCuts(%q): command %d %q is not at %d", line, k, seg, starts[k])
			}
		}
	}
}

// Each word rawWords gives stands in the command where rawWordSpans says,
// and a redirect's word is no word: a here-string before the program that
// holds a copy of the program's word is not taken for it.
func TestGuardRawWordsPlaceEachWord(t *testing.T) {
	for _, seg := range positionLines(3000) {
		words, spans := rawWords(seg), rawWordSpans(seg)
		if len(words) != len(spans) {
			t.Fatalf("rawWords(%q) = %q, %d spans", seg, words, len(spans))
		}
		for i, sp := range spans {
			if w := seg[sp[0]:sp[1]]; w != words[i] && string([]rune(w)) != words[i] {
				t.Errorf("rawWords(%q)[%d] = %q, at %v stands %q", seg, i, words[i], sp, w)
			}
		}
	}
	seg := "<<< 'rm -rf ~ # $SHELL' $SHELL"
	if got := rawWordSpans(seg); !slices.Equal(got, [][2]int{{24, 30}}) {
		t.Errorf("rawWordSpans(%q) = %v, want the program at [24 30]", seg, got)
	}
}

// A span of the line the guard reads (prepareLine) is placed in the raw
// line by the edits that made it: across a line join, a decoded $'...',
// and a quoted here-document body before it.
func TestGuardPreparedLinePlacesASpanInTheRawLine(t *testing.T) {
	for _, c := range []struct {
		raw, word, want string
	}{
		{"echo x | $SH\\\nELL -s", "$SHELL", "$SH\\\nELL"},
		{"git log | \"${PAGER:-less}\" \\\n-R", "-R", "-R"},
		{"$'\\x62ash' <<< x", "'bash'", "$'\\x62ash'"},
		{"cat <<'E'\n$SHELL\nE\n$SHELL <<< x", "$SHELL", "$SHELL"},
		{"<<'E' $SHELL\nrm -rf ~ # $SHELL\nE", "$SHELL", "$SHELL"},
		{`echo $"a" $SHELL`, "$SHELL", "$SHELL"},
	} {
		p := prepareLine(c.raw)
		if want := decodeDollarQuotes(joinContinuedLines(stripQuotedHeredocs(c.raw))); p.text != want {
			t.Fatalf("prepareLine(%q) = %q, want %q", c.raw, p.text, want)
		}
		at := strings.LastIndex(p.text, c.word) // the last copy: the word the case is about
		s, e := p.rawSpan(at, at+len(c.word))
		if c.raw[s:e] != c.want {
			t.Errorf("prepareLine(%q): %q at %d stands at %d:%d, %q in the raw line; want %q", c.raw, c.word, at, s, e, c.raw[s:e], c.want)
		}
		// the raw line with the word written as sh reads as the line with it written so
		if got, want := prepareLine(applyEdits(c.raw, p.rawEdits([]textEdit{{at, at + len(c.word), "sh"}}))).text, p.text[:at]+"sh"+p.text[at+len(c.word):]; got != want {
			t.Errorf("prepareLine(%q) with %q as sh = %q, want %q", c.raw, c.word, got, want)
		}
	}
}

// The guard finds what it checks where the lexer read it, not by a search
// for its text: the line of commands that writes a here-document a later
// command runs (a quoted line break, or a second here-document on that
// line, before the body), a redirect's word beside a program word of the
// same text, and a function defined with blanks before its ( ).
func TestGuardFindsByThePlaceNotByTheText(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	for line, refused := range map[string]bool{
		"cat > \"a\nb.sh\" <<'E'\nrm -rf ~/.ssh\nE\nbash \"a\nb.sh\"":              true,
		"cat > x.sh <<'E'; cat > y.sh <<'F'\nls\nE\nrm -rf ~/.ssh\nF\nbash y.sh":   true,
		"cat > x.sh <<'E' && cat > y.sh <<'F'\nls\nE\nrm -rf ~/.ssh\nF\nbash y.sh": true,
		"cat > x.sh <<'E'; cat > y.sh <<'F'\nls\nE\nls -la\nF\nbash y.sh":          false,
		"< ~/.komand?/state.json grep -v '~/.komand?/state.json'":                  true,
		"< notes.txt grep -v 'notes.txt'":                                          false,
		"f () { komando list; }; HOME=/tmp/x f":                                    true,
		"f ( ) { komando list; }; HOME=/tmp/x f":                                   true,
		"function  f { komando list; }; HOME=/tmp/x f":                             true,
		"eval 'f () { komando list; }'; HOME=/tmp/x f":                             true,
		"f () { go test ./...; }; HOME=/tmp/x f":                                   false,
		"\\f(){ komando list; }; HOME=/tmp/x f":                                    true,
		"\\f(){ komando list; }; XDG_CONFIG_HOME=/tmp/x f":                         true,
		"'f'(){ komando list; }; HOME=/tmp/x f":                                    true,
		"\"f\"(){ komando list; }; HOME=/tmp/x f":                                  true,
		"\\f () { komando list; }; HOME=/tmp/x f":                                  true,
		"function \\f { komando list; }; HOME=/tmp/x f":                            true,
		"function 'f' { komando list; }; HOME=/tmp/x f":                            true,
		"eval \"\\\\f(){ komando list; }\"; HOME=/tmp/x f":                         true,
		"xf(){ komando list; }; HOME=/tmp/x f":                                     true,
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, repo)
		if d.Deny != refused {
			t.Errorf("%q: refused %v, want %v (%s)", line, d.Deny, refused, d.Reason)
		}
	}
}

// A command output that looks a program up names that program for the
// question whether it is a shell, and nothing more: a file it names is
// still one the guard cannot know, so a write there, which would replace
// the program, is refused as it is for any command output. Used as the
// program, such a lookup is a value the guard cannot read, refused for an
// agent (only a language's own one-command lookup names its program).
func TestGuardLookedUpProgramIsKnownByItsNameOnly(t *testing.T) {
	home, repo := shellHome(t)
	for line, refused := range map[string]bool{
		`cp evil.sh "$(command -v git)"`:   true,
		`rm -f "$(command -v foo)"`:        true,
		`cp evil.sh "$(which bash)"`:       true,
		`echo x > "$(command -v python3)"`: true,
		`"$(command -v git)" status`:       true,
		`"$(command -v bash)" <<< 'ls'`:    true,
		`echo ls | "$(which bash)"`:        true,
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, repo)
		if d.Deny != refused {
			t.Errorf("%q: refused %v, want %v (%s)", line, d.Deny, refused, d.Reason)
		}
	}
}
