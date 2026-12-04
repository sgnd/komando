package policy

import (
	"slices"
	"strings"
	"testing"
)

// Input the lexer cannot read ends in a reason, never a crash: an
// unclosed `, ' or $' inside "..." once read past the end of the line.
func TestLexMalformedInput(t *testing.T) {
	for _, s := range []string{
		"AAAA $(A \"0`0000000000000000",
		"\"`",
		"echo \"`ls",
		"echo \"$(echo `x\"",
		"`",
		"echo `a \"`b",
		"\"$('0",
		"\"$(echo 'x",
		"\"$(echo \\",
		"\"$(echo $'x",
	} {
		_, bad := Lex(s)
		if bad == "" {
			t.Errorf("Lex(%q): want a reason it cannot read it", s)
		}
	}
}

// A crash inside the reader is a line komando cannot read, for every
// caller of Lex (the read-only check too), and Check stops the command.
func TestLexFailsClosed(t *testing.T) {
	saved := readLine
	t.Cleanup(func() { readLine = saved })
	readLine = func(*lexer) []Token { panic("boom") }
	lines, bad := Lex("uptime")
	if bad != lexFailed {
		t.Errorf("Lex after a crash: bad = %q, want %q", bad, lexFailed)
	}
	if len(lines) != 1 || len(lines[0]) != 1 || lines[0][0].Text != "uptime" {
		t.Errorf("Lex after a crash: lines = %v, want the text as one word", lines)
	}
	if hits := Check("uptime", nil); len(hits) != 1 || hits[0].ID != checkFailedID {
		t.Errorf("Check after a reader crash = %v, want one %s hit", hits, checkFailedID)
	}
}

// A crash inside ` ` text wins over an earlier reason, so Check still
// stops the command rather than reading past the part it lost.
func TestLexFailedWinsOverEarlierReason(t *testing.T) {
	saved := readLine
	t.Cleanup(func() { readLine = saved })
	readLine = func(l *lexer) []Token {
		if l.s == "boom" {
			panic("boom")
		}
		return l.line(false)
	}
	cmd := "cat <<EOF\n$(echo 'x)\nEOF\necho `boom`"
	if _, bad := Lex(cmd); bad != lexFailed {
		t.Errorf("Lex(%q): bad = %q, want %q", cmd, bad, lexFailed)
	}
	if hits := Check(cmd, nil); len(hits) != 1 || hits[0].ID != checkFailedID {
		t.Errorf("Check(%q) = %v, want one %s hit", cmd, hits, checkFailedID)
	}
}

// "$@" gives the script one word per argument, as sh does: the words
// after the script are read as the command they make.
func TestQuotedAtIsOneWordPerArgument(t *testing.T) {
	for _, c := range []string{
		`sh -c '"$@"' sh rm /app/data.db`,
		`sh -c '"${@}"' sh rm /app/data.db`,
		`sh -c 'exec "$@"' sh rm '/app/my data.db'`,
	} {
		if !slices.ContainsFunc(Check(c, nil), func(r Rule) bool { return r.ID == "rm-files" }) {
			t.Errorf("%s: rm-files not hit (%v)", c, Check(c, nil))
		}
	}
	for script, want := range map[string]string{
		`"$@"`:       `'rm' '/app/my data.db'`,
		`x "${@}" y`: `x 'rm' '/app/my data.db' y`,
		`"$*"`:       `"rm /app/my data.db"`,
		`echo "$1"`:  `echo "rm"`,
		`"$@" "$@"`:  `'rm' '/app/my data.db' 'rm' '/app/my data.db'`,
		`it's "$@"`:  `it's 'rm' '/app/my data.db'`,
	} {
		if got := FillParams(script, []string{"sh", "rm", "/app/my data.db"}); got != want {
			t.Errorf("FillParams(%q) = %q, want %q", script, got, want)
		}
	}
	if got := FillParams(`a "$@" b`, []string{"sh"}); got != `a  b` {
		t.Errorf("no arguments: %q", got)
	}
}

// A quote, a backslash or a substitution ends an unbraced $NAME, as it
// does for bash: the word as the expansion readers take it (Read) braces
// the name when a name character follows; the word's Text stays the
// shell's literal word.
func TestLexEndsANameWhereTheShellDoes(t *testing.T) {
	for line, want := range map[string]string{
		`"$x"rm`:           "${x}rm",
		`$x''rm`:           "${x}rm",
		`$x\rm`:            "${x}rm",
		`"$x""rm"`:         "${x}rm",
		`$x"$(id)"y`:       "$x" + Sub + "y",
		`"$x"y$(id)`:       "${x}y" + Sub,
		`"$x"`:             "$x",
		`"$x".txt`:         "$x.txt",
		`"$HOME"/bin`:      "$HOME/bin",
		`'$x'rm`:           "$xrm",
		`"$x$(id)"`:        "$x" + Sub,
		`"a$(echo "$b")"c`: "a" + Sub + "c",
	} {
		lines, bad := Lex(line)
		if bad != "" || len(lines) == 0 || len(lines[0]) != 1 || lines[0][0].read() != want {
			t.Errorf("%s: %+v (%s), want one word read as %q", line, lines, bad, want)
			continue
		}
		if lit := strings.ReplaceAll(strings.ReplaceAll(want, "${", "$"), "}", ""); lines[0][0].Text != lit && strings.Contains(want, "${") {
			t.Errorf("%s: Text %q, want the literal %q", line, lines[0][0].Text, lit)
		}
	}
}

// A here-document's delimiter is the shell's literal word: no expansion,
// quote removal only. The body ends at the line that equals it, and the
// commands after the body are read.
func TestHereDocumentEndsAtItsLiteralDelimiter(t *testing.T) {
	for _, line := range []string{
		"cat <<\"$x\"EOF\nx\n$xEOF\nrm -rf /app/data",
		"cat <<$x\\EOF\nx\n$xEOF\nrm -rf /app/data",
		"cat <<-\"$x\"EOF\nx\n\t$xEOF\nrm -rf /app/data",
	} {
		if !slices.ContainsFunc(Check(line, nil), func(r Rule) bool { return r.ID == "rm-files" }) {
			t.Errorf("%q: rm-files expected", line)
		}
		lines, bad := Lex(line)
		read := false
		for _, l := range lines {
			read = read || slices.ContainsFunc(l, func(t Token) bool { return !t.Op && t.Text == "rm" })
		}
		if bad != "" || !read {
			t.Errorf("%q: the command after the body is not read (%q): %+v", line, bad, lines)
		}
	}
}
