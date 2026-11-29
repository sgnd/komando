package policy

import (
	"slices"
	"strings"
	"testing"
)

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in shell.go. Each test says
// what the mutated reader would have let through (or stopped by mistake).

func firstLineWords(t *testing.T, s string) []string {
	t.Helper()
	var out []string
	for _, tok := range Tokens(s)[0] {
		out = append(out, tok.Text)
	}
	return out
}

// What the lexer says it could not read: the first thing, and a crash wins.
func TestLexSaysWhatItCouldNotRead(t *testing.T) {
	for _, c := range []struct{ in, bad string }{
		{"echo 'abc", "an unclosed '"},
		{`echo "abc`, `an unclosed "`},
		{"echo `abc", "an unclosed `"},
		{"echo $(abc", "an unclosed $("},
		{"echo $'abc", "an unclosed $'"},
		{"echo $(foo 'bar", "an unclosed '"}, // the first failure is kept, not the last
		{"cat <<EOF\n$(echo 'x)\nEOF\n", "an unclosed '"},
		{"echo `echo 'x`", "an unclosed '"},
		{"echo ok", ""},
	} {
		if _, bad := Lex(c.in); bad != c.bad {
			t.Errorf("Lex(%q) bad = %q, want %q", c.in, bad, c.bad)
		}
	}
}

// A \ at the very end of the text escapes nothing and adds no character.
func TestLexTrailingBackslash(t *testing.T) {
	if got := firstLineWords(t, `echo a\`); !slices.Equal(got, []string{"echo", "a"}) {
		t.Errorf("words = %q, want echo and a", got)
	}
}

// A redirect to a file is not a here-document: the lines after it are commands.
func TestRedirectIsNotAHereDocument(t *testing.T) {
	runSteady(t, []carriedCase{
		{"line after a redirect to a file", "echo hi > out\nrm /srv/x\nout", "rm-files"},
		{"line after an append", "echo hi >> out\nrm /srv/x\nout", "rm-files"},
		{"line after a here-string", "cat <<< word\nrm /srv/x\nword", "rm-files"},
	})
}

// Leading tabs of the closing line go only for <<-.
func TestHereDocumentTabsOnlyForDash(t *testing.T) {
	runSteady(t, []carriedCase{
		{"<< needs the bare delimiter: the rm is body text", "cat <<EOF\n\tEOF\nrm /srv/x\nEOF", ""},
		{"<<- takes tabs: the rm runs", "cat <<-EOF\n\tEOF\nrm /srv/x", "rm-files"},
		{"<< closes on the bare delimiter: the rm runs", "cat <<EOF\nbody\nEOF\nrm /srv/x", "rm-files"},
	})
}

// Inside "...": what the backslash escapes, and what expands.
func TestDoubleQuoteReading(t *testing.T) {
	for _, c := range []struct {
		in      string
		text    string
		expands bool
	}{
		{`echo "a\$b"`, "a$b", false},
		{"echo \"a\\\nb\"", "ab", false},
		{`echo "a\"b"`, `a"b`, false},
		{`echo "a\\b"`, `a\b`, false},
		{`echo "a\xb"`, `a\xb`, false},
		{`echo "abc"`, "abc", false},
		{`echo "cost $"`, "cost $", false},
		{`echo "a $ b"`, "a $ b", false},
		{`echo "$x"`, "$x", true},
		{`echo "a$x"`, "a$x", true},
	} {
		toks := Tokens(c.in)[0]
		if len(toks) != 2 || toks[1].Text != c.text || toks[1].Expands != c.expands {
			t.Errorf("%s: token = %+v, want text %q expands %v", c.in, toks[1:], c.text, c.expands)
		}
	}
}

// A `...` has \$ \` and \\ unescaped, and nothing else.
func TestBackquoteUnescapes(t *testing.T) {
	lines, bad := Lex("echo `echo \\$HOME \\\\ \\n`")
	if bad != "" || len(lines) != 2 {
		t.Fatalf("Lex = %d lines, bad %q", len(lines), bad)
	}
	var got []string
	for _, tok := range lines[1] {
		got = append(got, tok.Text)
	}
	// the inner line is `echo $HOME \ \n`: \$ became $ and \\ became \, so the line has a
	// backslash-space (a space) and a backslash-n (n), one word
	if want := []string{"echo", "$HOME", " n"}; !slices.Equal(got, want) {
		t.Errorf("inner words = %q, want %q", got, want)
	}
}

// $'...' decodes as bash does.
func TestAnsiCQuoting(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`echo $'\x72m'`, "rm"},
		{`echo $'\x7m'`, "\x07m"},
		{`echo $'\18'`, "\x018"},
		{`echo $'\162\155'`, "rm"},
		{`echo $'a\tb'`, "a\tb"},
		{`echo $'a\nb'`, "a\nb"},
		{`echo $'\a\b\v\f\r'`, "\a\b\v\f\r"},
		{`echo $'\e'`, "\x1b"},
		{`echo $'\cA'`, "\x01"},
		{`echo $'\xe9'`, "\xe9"},
		{`echo $'é'`, "é"},
		{`echo $'\U0001F600'`, "\U0001F600"},
		{`echo $'\xg'`, `\xg`},
		{`echo $'\q'`, `\q`},
		{`echo $'\\'`, `\`},
		{`echo $'\''`, `'`},
	} {
		toks := Tokens(c.in)[0]
		if len(toks) != 2 || toks[1].Text != c.want {
			t.Errorf("%s: token = %+v, want %q", c.in, toks, c.want)
		}
	}
	// a \c at the very end reads nothing past it, and says the string is not closed
	if _, bad := Lex("echo $'\\c"); bad != "an unclosed $'" {
		t.Errorf("Lex of an unclosed \\c: bad = %q", bad)
	}
}

func TestIsShell(t *testing.T) {
	for _, n := range []string{"sh", "bash", "zsh", "su", "runuser", "dash"} {
		if !IsShell(n) {
			t.Errorf("IsShell(%q) = false", n)
		}
	}
	for _, n := range []string{"rm", "python", "", "BASH"} {
		if IsShell(n) {
			t.Errorf("IsShell(%q) = true", n)
		}
	}
}

// Plain: every write shown as >, paths cleaned, words with blanks quoted.
func TestPlainRedirectsAndPaths(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"echo x >& /etc/passwd", "echo x > /etc/passwd"},
		{"echo x >&2", "echo x >& 2"},
		{"echo x 2>&1", "echo x >& 1"},
		{"echo x >& ; ls", "echo x >& ; ls"},
		{"echo x &> /etc/passwd", "echo x > /etc/passwd"},
		{"echo x >| /etc/passwd", "echo x > /etc/passwd"},
		{"cat //etc/./passwd", "cat /etc/passwd"},
		{"cat /tmp/../etc/passwd", "cat /etc/passwd"},
		{`cat "/a b/../c"`, `cat '/a b/../c'`},
		{`echo ""`, `echo ''`},
		{`echo "a;b"`, `echo 'a;b'`},
		{"echo hi", "echo hi"},
	} {
		if got := Plain(c.in); got != c.want {
			t.Errorf("Plain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsDescriptorAndIsCFlag(t *testing.T) {
	for w, want := range map[string]bool{"-": true, "": false, "2": true, "12": true, "a": false, "1a": false, "--": false} {
		if got := IsDescriptor(w); got != want {
			t.Errorf("IsDescriptor(%q) = %v, want %v", w, got, want)
		}
	}
	for w, want := range map[string]bool{"-c": true, "-ec": true, "-lc": true, "-lic": true, "-e": false, "ec": false,
		"c": false, "-": false, "--": false, "--command": false, "-1c": false, "": false} {
		if got := IsCFlag(w); got != want {
			t.Errorf("IsCFlag(%q) = %v, want %v", w, got, want)
		}
	}
}

// su: a -c with nothing after it, or no user, is read without a crash.
func TestShellScriptOfSu(t *testing.T) {
	for _, c := range []struct {
		args   []string
		script string
		params []string
		ok     bool
	}{
		{[]string{"-c"}, "", nil, false},
		{[]string{"-lc"}, "", nil, false},
		{[]string{"-c", "rm /x"}, "rm /x", nil, true},
		{[]string{"-lc", "rm /x", "root"}, "rm /x", nil, true},
		{[]string{"root", "-c", "rm /x"}, "rm /x", nil, true},
		{[]string{"root", "-c", "rm /x", "a", "b"}, "rm /x", []string{"a", "b"}, true},
		{[]string{"--command=rm /x"}, "rm /x", nil, true},
		{[]string{"root"}, "", nil, false},
	} {
		script, params, ok := ShellScript("su", c.args)
		if script != c.script || ok != c.ok || !slices.Equal(params, c.params) {
			t.Errorf("ShellScript(su, %q) = %q, %q, %v; want %q, %q, %v", c.args, script, params, ok, c.script, c.params, c.ok)
		}
	}
}

func TestFillParams(t *testing.T) {
	for _, c := range []struct {
		script string
		params []string
		want   string
	}{
		{"rm $@", nil, "rm "},
		{"rm $@", []string{"sh"}, "rm "},
		{"rm $@", []string{"sh", "a", "b"}, "rm a b"},
		{"rm $*", []string{"sh", "a"}, "rm a"},
		{"rm $0", []string{"sh"}, "rm sh"},
		{"rm $5", []string{"a"}, "rm "},
		{"rm ${1}", []string{"sh", "a"}, "rm a"},
		{"rm $1", nil, "rm "},
	} {
		if got := FillParams(c.script, c.params); got != c.want {
			t.Errorf("FillParams(%q, %q) = %q, want %q", c.script, c.params, got, c.want)
		}
	}
}

// What a line hands to a shell.
func TestScriptsHandedToAShell(t *testing.T) {
	found := func(line string) []string { return scripts(Tokens(line)[0]) }
	if got := found(`sh -c 'rm "$0"' /x`); !slices.Contains(got, `rm "$0"`) || !slices.Contains(got, `rm "/x"`) {
		t.Errorf("sh -c with an argument: %q, want the script and the script with $0 filled in", got)
	}
	if got := found(`sh -c 'rm x'`); !slices.Equal(got, []string{"rm x"}) {
		t.Errorf("sh -c without arguments: %q, want the script alone", got)
	}
	// a redirect before -c does not end the command
	if got := found(`sh </dev/null -c 'rm /srv/x'`); !slices.Contains(got, "rm /srv/x") {
		t.Errorf("a redirect before -c hid the script: %q", got)
	}
	if got := found(`sh 2>/dev/null -c 'rm /srv/x'`); !slices.Contains(got, "rm /srv/x") {
		t.Errorf("a redirect before -c hid the script: %q", got)
	}
	// echo into a shell is the shell's input; echo then a shell is not
	if got := found(`echo 'rm /srv/x' | sh`); !slices.Contains(got, "rm /srv/x") {
		t.Errorf("echo piped into sh: %q", got)
	}
	// zsh copies output sent to a file into the pipe as well (MULTIOS)
	if got := found(`echo 'rm /srv/x' > f | sh`); !slices.Contains(got, "rm /srv/x") {
		t.Errorf("echo into a file and a pipe into sh: %q, want rm /srv/x read", got)
	}
	for _, line := range []string{`echo 'rm /srv/x' ; sh`, `echo 'rm /srv/x' && bash`, `echo 'rm /srv/x' >&- | sh`, `echo | sh`, `printf | sh`} {
		if got := found(line); len(got) != 0 {
			t.Errorf("%q: %q, want the echoed text not run", line, got)
		}
	}
	// a pipe with nothing before it is no crash
	if got := found(`| sh`); len(got) != 0 {
		t.Errorf("| sh: %q", got)
	}
	// what a ( ) group prints is the shell's input
	if got := found(`(echo hi) | sh`); !slices.Equal(got, []string{"hi"}) {
		t.Errorf("(echo hi) | sh: %q, want [hi]", got)
	}
	if got := found(`echo -n 'rm /srv/x' | sh`); !slices.Contains(got, "rm /srv/x") {
		t.Errorf("echo -n piped into sh: %q", got)
	}
	if got := found(`printf 'rm /srv/x\n' | bash`); !slices.Contains(got, "rm /srv/x\n") {
		t.Errorf("printf piped into bash: %q", got)
	}
}

// The line reader (Plain) leaves out text the command reader refuses as
// unreadable: text that grew past the budget is neither read in part nor
// shown as the mark.
func TestPlainLeavesOutTextPastTheReadingBudget(t *testing.T) {
	cmd := "sh -c '" + strings.Repeat("$1", 2000) + "' _ " + strings.Repeat("u", 100)
	if got := Plain(cmd); strings.Contains(got, "unreadable") {
		t.Errorf("Plain of a script filled past the budget shows the mark: %.80q", got)
	}
}

// Past the budget stays past it: arguments that are missing, and so empty,
// later in the text do not bring the size back under the limit and let the
// text through with parts left out.
func TestFillParamsPastTheBudgetStaysRefused(t *testing.T) {
	script := strings.Repeat("$1", 100) + strings.Repeat("${99}", 195)
	if got := FillParams(script, []string{"_", strings.Repeat("u", 1000)}); got != unreadableMark {
		t.Errorf("FillParams past the budget, then empty arguments: %d bytes, want the unreadable mark", len(got))
	}
}

// bodyOf is the body Tokens gives the here-document of the first line.
func bodyOf(t *testing.T, in string) string {
	t.Helper()
	toks := Tokens(in)[0]
	for i, tok := range toks {
		if tok.Op && tok.Text == "<<" && i+1 < len(toks) {
			return toks[i+1].Body
		}
	}
	t.Fatalf("%q: no here-document", in)
	return ""
}

// The body of a here-document as its program reads it: tabs gone after
// <<- (quoted or not), and in an unquoted body \$ \` \\ and a line join
// undone; a quoted one is kept as written.
func TestHereDocumentBodyAsItsProgramReadsIt(t *testing.T) {
	for _, c := range []struct{ name, in, body string }{
		{"<<- strips the tabs of every line", "cat <<-EOF\n\ta\n\t\tb\n\tEOF\n", "a\nb\n"},
		{"<<- strips them in a quoted body too", "cat <<-'EOF'\n\ta\n\tEOF\n", "a\n"},
		{"<< keeps the tabs", "cat <<EOF\n\ta\nEOF\n", "\ta\n"},
		{"quoted body keeps backslashes", "cat <<'EOF'\na\\$b\\\\c\nEOF\n", "a\\$b\\\\c\n"},
		{"unquoted body undoes \\$ and \\\\", "cat <<EOF\na\\$b\\\\c\nEOF\n", "a$b\\c\n"},
		{"unquoted body keeps a \\ before another character", "cat <<EOF\n\\x\nEOF\n", "\\x\n"},
		{"unquoted body joins a line", "cat <<EOF\nr\\\nm x\nEOF\n", "rm x\n"},
	} {
		if got := bodyOf(t, c.in); got != c.body {
			t.Errorf("%s: Tokens(%q) body = %q, want %q", c.name, c.in, got, c.body)
		}
	}
}

// What the shell runs from a here-document body: a quoted body is not
// unescaped, so a \$( in it stays text; an unquoted one is, and a line join
// in it makes one word.
func TestHereDocumentBodyIsRunAsItsProgramReadsIt(t *testing.T) {
	checkPairs(t, []casePair{
		{"bash <<'EOF'\necho \"\\$(rm /srv/app/x)\"\nEOF\n", "bash <<EOF\necho \"\\$(rm /srv/app/x)\"\nEOF\n", "rm-files"},
		{"bash <<EOF\nuptime\nEOF\n", "bash <<EOF\nr\\\nm /srv/app/x\nEOF\n", "rm-files"},
	})
}

// A \r between << and the delimiter word makes the end of the body unknown:
// the body is the unreadable mark, whatever else checks the line for \r.
func TestHereDocumentAfterACarriageReturnHasNoBody(t *testing.T) {
	for _, in := range []string{"bash <<\rEOF\nuptime\nEOF\n", "cat << \rEOF\nuptime\nEOF\n"} {
		if got := bodyOf(t, in); got != unreadableMark {
			t.Errorf("Tokens(%q) body = %q, want the unreadable mark", in, got)
		}
	}
	if got := bodyOf(t, "bash << EOF\nuptime\nEOF\n"); got != "uptime\n" {
		t.Errorf("a blank before the delimiter: body = %q, want uptime", got)
	}
}
