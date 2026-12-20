package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A command output ($( and a backquote) is a command of its own: it ends
// the command before it, and the ) that closes a $( inside "..." ends it,
// as a ) outside quotes does. The byte that ended each command is kept.
func TestGuardShellCutsAtACommandOutput(t *testing.T) {
	for _, c := range []struct {
		line string
		segs []string
		ends string
	}{
		{"echo $(cat f) x", []string{"echo ", "cat f", " x"}, "$)\x00"},
		{"echo `cat f` x", []string{"echo ", "cat f", " x"}, "``\x00"},
		{`echo "$(cat f) x"`, []string{`echo "`, "cat f", ` x"`}, "$)\x00"},
		{"echo \"`cat f` x\"", []string{`echo "`, "cat f", ` x"`}, "``\x00"},
		// a $( outside quotes leaves no open one behind for a later "..."
		{`echo $(a) "b)c"`, []string{"echo ", "a", ` "b)c"`}, "$)\x00"},
		// the command of an output in "..." has quotes of its own
		{`echo "$(a "b;c"; d) e;f"`, []string{`echo "`, `a "b;c"`, " d", ` e;f"`}, "$;)\x00"},
		{`echo "$(a ')' | b)"`, []string{`echo "`, `a ')' `, " b", `"`}, "$|)\x00"},
		{"echo \"`a \\\"b;c\\\"; d`\"", []string{`echo "`, `a \"b;c\"`, " d", `"`}, "`;`\x00"},
	} {
		segs, ends, _ := shellCuts(c.line)
		if !slices.Equal(segs, c.segs) || string(ends) != c.ends {
			t.Errorf("shellCuts(%q) = %q, %q; want %q, %q", c.line, segs, string(ends), c.segs, c.ends)
		}
	}
}

// A \ and the line break after it are dropped outside '...'; a quote that
// closes lets the next \ and line break join again, and a ' as the first
// character after the opening one does not close it. The command of an
// output in "..." has quotes of its own.
func TestGuardContinuedLineJoinsAfterAClosedQuote(t *testing.T) {
	for line, want := range map[string]string{
		"echo 'a' b\\\nc":                  "echo 'a' bc",
		"echo 'a\\\nb'":                    "echo 'a\\\nb'",
		"echo \"a\" b\\\nc":                "echo \"a\" bc",
		"echo 'a' 'b\\\nc'":                "echo 'a' 'b\\\nc'",
		"echo \"$(echo '\"'; b\\\nc)\"":    "echo \"$(echo '\"'; bc)\"",
		"echo \"$(echo 'a\\\nb')\" c\\\nd": "echo \"$(echo 'a\\\nb')\" cd",
	} {
		if got := joinContinuedLines(line); got != want {
			t.Errorf("joinContinuedLines(%q) = %q, want %q", line, got, want)
		}
	}
}

// Arithmetic and the text outside single quotes are read with the quotes
// of each command output's command its own, also inside "...".
func TestGuardQuoteReadersReadOutputsApart(t *testing.T) {
	for line, want := range map[string]int{
		`echo "$( (( 1 < 2 )) )"`:     1,
		`echo "$(echo '"'; (( x )))"`: 1,
		`echo "(( x ))"`:              0,
	} {
		if got := len(arithSpans(line)); got != want {
			t.Errorf("arithSpans(%q): %d spans, want %d", line, got, want)
		}
	}
	for line, want := range map[string]string{
		`a "$(b 'c' "d")" 'e'`:     `a "$(b  "d")" `,
		`a "$(b '"') (( x ))" 'e'`: `a "$(b ) (( x ))" `,
	} {
		if got := outsideSingleQuotes(line); got != want {
			t.Errorf("outsideSingleQuotes(%q) = %q, want %q", line, got, want)
		}
	}
}

// A here-document is found after a '...' that has closed, and not inside
// one; (( opens arithmetic at the start of a word only, where << shifts.
func TestGuardHeredocScanReadsQuotesAndArithmetic(t *testing.T) {
	for _, c := range []struct {
		line string
		want int
	}{
		{"echo 'x' <<EOF\nbody\nEOF", 1},
		{"echo 'a<<EOF'\nbody\nEOF", 0},
		{"((1<<2))\nbody\n2", 0},
		{"echo a((1<<EOF\nbody\nEOF", 1},
	} {
		if got := heredocs(c.line); len(got) != c.want {
			t.Errorf("heredocs(%q) found %d, want %d", c.line, len(got), c.want)
		}
	}
}

// The ) that ends a $( ends it only when no ( is open inside it, and a
// $( ends at its ): inside ${...} a << is text, but inside the $( in it it
// starts a here-document.
func TestGuardHeredocScanEndsACommandOutputAtItsParen(t *testing.T) {
	for _, c := range []struct {
		line string
		want int
	}{
		{"echo ${x:-$(a) <<EOF}\nbody\nEOF", 0},
		{"echo ${x:-$( (a) <<EOF )}\nbody\nEOF", 1},
	} {
		if got := heredocs(c.line); len(got) != c.want {
			t.Errorf("heredocs(%q) found %d, want %d", c.line, len(got), c.want)
		}
	}
}

// The word of a here-document starts after <<, or after <<- and the blanks;
// the body ends at the line that holds the word.
func TestGuardHeredocWordStartsAfterTheOperator(t *testing.T) {
	line := "cat <<EOF\nbody\nEOF\necho x"
	got := heredocs(line)
	if len(got) != 1 || line[got[0].body:got[0].end] != "body\n" {
		t.Errorf("heredocs(%q) = %+v, want one with body %q", line, got, "body\n")
	}
	line = "cat <<-EOF\n\tbody\n\tEOF\necho x"
	got = heredocs(line)
	if len(got) != 1 || line[got[0].body:got[0].end] != "\tbody\n" {
		t.Errorf("heredocs(%q) = %+v, want one with body %q", line, got, "\tbody\n")
	}
}

// The program a line runs reads a script with the HOME in front of it (HOME=DIR
// flock FILE -c '...'), not the one the line before set: ~ and a bare cd in the
// script go to DIR. A shell run with another HOME reads start files there, which
// run code. cd alone goes to that HOME, and a known HOME is a known folder.
func TestGuardProgramHomeInFrontIsTheScriptsHome(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`HOME=/tmp flock /tmp/l -c 'cd; cat .komando/state.json'`,
		`HOME=/tmp bash -c 'cd; cat .komando/state.json'`,
		`HOME=/tmp cd; cat config`,
		`HOME=/tmp cd; cat .komando/state.json`,
	}, false)
	checkLines(t, home, repo, []string{
		`HOME=/tmp watch bash`,
		`HOME=/tmp su -c 'bash'`,
		`HOME=/tmp bash -c 'bash'`,
		`HOME=/tmp flock /tmp/l -c 'bash'`,
		`HOME=$UNKNOWN cd; cat config`,
	}, true)
}

// A folder the guard knows is not lost by a wrapper that is not a cd: command
// ls leaves the line where it was, so a name read after it is read there.
// command cd moves a shell in bash and an outside program in zsh: the
// folder after it is not known.
func TestGuardCommandBeforeAProgramLeavesTheFolderKnown(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`command ls /tmp; cat config`,
		`command cat config`,
		`command su -c 'cat config'`,
	}, false)
	checkRefusedBy(t, home, repo, []string{
		`command cd /tmp; cat config`,
	}, "cannot know before the line runs")
}

// A cd into a secret folder is refused for the folder it goes to, named as
// the guard resolved it, not only as the word the line spells it.
func TestGuardCdRefusalNamesTheFolderItResolved(t *testing.T) {
	home, repo := shellHome(t)
	for _, line := range []string{`cd ~/.komando`, `pushd ~/.komando`, `watch cd ~/.komando`, `bash -c 'cd ~/.komando'`} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, repo)
		want := filepath.ToSlash(home) + "/.komando is "
		if !d.Deny || !strings.HasPrefix(filepath.ToSlash(d.Reason), want) {
			t.Errorf("%s: want a refusal that starts %q, got deny=%v %q", line, want, d.Deny, d.Reason)
		}
	}
}

// A shell, watch, su, flock and script with no script to read at the deepest
// level are not nesting anything: only a text that is read one level deeper
// is refused past guardDepth.
func TestGuardNothingToReadAtTheDeepestLevelIsNotTooDeep(t *testing.T) {
	home, repo := shellHome(t)
	for _, bare := range []string{"bash", "watch", "su", "flock", "script"} {
		s := bare
		for range guardDepth {
			s = "bash -c '" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
		checkLines(t, home, repo, []string{s}, false)
	}
}

// A shell with no -c text (bash FILE, bash alone), eval alone and trap
// alone read no text as a line, so own (the texts the guard read on the
// line already) gets none. An empty text there would make checkHandedText
// skip the empty body of a here-document the line then runs.
func TestGuardProgramWithoutScriptAddsNoOwnText(t *testing.T) {
	home, repo := shellHome(t)
	for _, line := range []string{"bash f", "sh -x f", "bash", "eval", "trap"} {
		words := shellWords(line)
		own := ownTexts{}
		if _, d := checkProgram(tcl, words[0], words[1:], words[1:], make([]bool, len(words)), lineVars{}, nil, home, repo, 0, own); d.Deny {
			t.Errorf("%s: want it allowed, got %q", line, d.Reason)
		}
		if len(own) != 0 {
			t.Errorf("%s: own texts %v, want none", line, own)
		}
	}
	// at the deepest level the empty body the line runs is still a text one
	// level deeper: a bare shell before it changes nothing
	body := "cat > f <<'EOF'\nEOF\nbash f"
	for _, before := range []string{"", "bash; ", "bash f; ", "trap; "} {
		if d := checkShellIn(tcl, before+body, home, repo, guardDepth, lineVars{}); !d.Deny || !strings.Contains(d.Reason, "deep") {
			t.Errorf("%q: want the too-deep refusal, got deny=%v %q", before+body, d.Deny, d.Reason)
		}
	}
}

// echo, printf, touch, mkdir, ls and test name files without reading them,
// so a redirect from a protected file into one of them reads nothing; a
// reader of that file is refused.
func TestGuardRedirectIntoAProgramThatReadsNoStdin(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`echo hi < ~/.aws/credentials`,
		`ls < ~/.aws/credentials`,
		`touch < ~/.aws/credentials`,
		`test < ~/.aws/credentials`,
	}, false)
	checkLines(t, home, repo, []string{
		`cat < ~/.aws/credentials`,
		`wc < ~/.aws/credentials`,
	}, true)
}

// A wrapper's -C DIR before tar, make or git moves the program to DIR, and
// the names after it are read there once: DIR is not read from DIR again.
func TestGuardWrapperDirIsReadOnce(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`env -C ../.. tar -tf .komando/state.json`,
		`env -C ../.. tar -cf /tmp/o.tar .komando/state.json`,
		`env -C ../.. make -f .komando/state.json`,
		`env -C ../.. git status .komando/state.json`,
		`env -C ../.. tar -tf ./.komando/state.json`,
	}, true)
	checkLines(t, home, repo, []string{
		`env -C .. tar -tf .komando/state.json`,
	}, false)
}

// An option that takes a folder as the last word of the command has no folder
// to read: the line is not refused for it, and the guard does not read past
// its words.
func TestGuardFolderOptionWithoutAValueIsNotRead(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`tar -x -C`,
		`tar -xf a.tar -C`,
		`tar -C`,
	}, false)
}

// A word is a glob when it has *, ? or [, or a {a,b} list; a comma alone is
// text. The file descriptor or & in front of a redirect belongs to it, and
// a word of letters in front of > is a word of the command.
func TestGuardWordsOfAShellLine(t *testing.T) {
	for line, want := range map[string][]bool{
		"cat a,b":     {false, false},
		"cat {a,b}":   {false, true},
		"cat {a}":     {false, false},
		"cat a,b {c}": {false, false, false},
	} {
		if _, got := shellWordsGlob(line); !slices.Equal(got, want) {
			t.Errorf("globs of %q = %v, want %v", line, got, want)
		}
	}
	for line, want := range map[string][]string{
		"cat a>b":   {"cat", "a"},
		"cat a >b":  {"cat", "a"},
		"cat a 2>b": {"cat", "a"},
		"cat a &>b": {"cat", "a"},
		"cat 'a'>b": {"cat", "'a'"},
		"cat 1>b c": {"cat", "c"},
		"cat a1>b":  {"cat", "a1"},
	} {
		if got := rawWords(line); !slices.Equal(got, want) {
			t.Errorf("rawWords(%q) = %q, want %q", line, got, want)
		}
	}
}

// Every text an alias line makes is read, not only the first: a later one
// that reads a protected file is refused, and an alias of an ordinary text
// is not.
func TestGuardEachAliasTextOnALineIsRead(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`alias a='echo hi' b='cat ~/.komando/state.json'`,
		`alias a='ls' b='ls' c='cat ~/.komando/state.json'`,
		`alias a='cat ~/.komando/state.json' b='echo hi'`,
	}, true)
	checkLines(t, home, repo, []string{
		`alias a='echo hi' b='ls -la'`,
		`alias a=ls b=pwd`,
	}, false)
}
