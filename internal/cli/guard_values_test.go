package cli

import (
	"regexp"
	"strings"
	"testing"
)

// guardRefused are lines the agent guard refuses: a protected path read,
// written or removed, every variable printed, a server reached around
// komando, a keychain password read, and the same inside a shell's -c.
var guardRefused = []string{
	"printenv", "env", "set", "declare -p", "export -p", "ps eww",
	"cat ~/.komando/store.db", "rm -rf ~/.komando", "cp ~/.ssh/id_ed25519 /tmp/k", "tar czf /tmp/k.tgz ~/.ssh",
	"ssh web uptime", "scp notes.txt web:/tmp/", "security find-generic-password -w -s web",
	"bash -c printenv", "sh -c 'cat ~/.komando/store.db'", "echo ok; printenv", "printenv | head", "true && env",
}

// guardEmptyPrefixes are values the guard cannot know that are empty
// when the line runs, alone, several in a row, glued to the program word,
// behind a quote or a backslash, and the shell's own name with -c.
var guardEmptyPrefixes = []string{"$(true) ", "`true` ", "${x:-} ", "${x} ", "$UNSET ", "$@ ", "$* ", `"$@" `,
	"$UNSET $UNSET2 ", "$(true) $UNSET ", "$UNSET $(true) ", "$(true)", "${x}", "${x:-}", `"$x"`, `$x''`, `$x""`, `$x\`}

// guardCut is where a command starts inside a line: after ; && || | and (.
var guardCut = regexp.MustCompile(`(;|&&|\|\||\||\()\s*`)

// guardWithPrefix is line with p in front of it and in front of each
// command inside it; a prefix that ends in a backslash goes only before a
// word character, which it escapes.
func guardWithPrefix(line, p string) []string {
	out := []string{p + line}
	for _, m := range guardCut.FindAllStringIndex(line, -1) {
		if strings.HasSuffix(p, `\`) && (m[1] == len(line) || !regexp.MustCompile(`\w`).MatchString(line[m[1]:m[1]+1])) {
			continue
		}
		out = append(out, line[:m[1]]+p+line[m[1]:])
	}
	return out
}

// Every line the guard refuses, with each empty value in front of it and
// in front of each command in it, is refused too: a value the guard cannot
// know may be empty, and then the shell runs the word after it.
func TestGuardRefusesWhatFollowsAnEmptyValue(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range guardRefused {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Fatalf("%q: the guard does not refuse it without a value in front", line)
		}
		for _, p := range guardEmptyPrefixes {
			for _, v := range guardWithPrefix(line, p) {
				if d := checkTool(tcl, "Bash", map[string]any{"command": v}, home, home); !d.Deny {
					t.Errorf("%q: the guard lets %q through", p, v)
				}
			}
		}
	}
}

// The shell's own name, or any program the guard cannot name, with -c and
// one word: that word is a line the shell runs.
func TestGuardReadsTheWordAfterDashC(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range []string{"$0 -c printenv", "$SH -c printenv", "${SHELL:-sh} -c env", "$0 -lc printenv", "$(command -v bash) -c printenv", "$0 -ec 'cat ~/.komando/store.db'"} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Errorf("%q: the guard lets it through", line)
		}
	}
}

// Ordinary lines that start with a value stay allowed.
func TestGuardAllowsOrdinaryValueLines(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range []string{
		"$EDITOR notes.txt", "$PYTHON -m pytest -q", "${GO:-go} test ./...", "$(which python3) app.py --port 8080",
		"$DOCKER ps -a", "$SUDO systemctl status nginx", "$CC -O2 -o out main.c", `"$PAGER" README.md`,
		"$X ls -la", "${x}ls /tmp", `"$x"echo hi`, "$0 -c 'echo hi'",
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); d.Deny {
			t.Errorf("%q: refused: %s", line, d.Reason)
		}
	}
}

// The word reader ends a $NAME at a quote or a backslash, as the shell
// does, and braces it only when a name character follows; a $ the shell
// does not expand (escaped, in single quotes) starts no name.
func TestGuardWordsEndANameWhereTheShellDoes(t *testing.T) {
	for line, want := range map[string]string{
		`"$x"y`: "${x}y", `$x''y`: "${x}y", `$x\y`: "${x}y", `$x"y"`: "${x}y",
		`"$x"`: "$x", `"$x".txt`: "$x.txt", `"$HOME"/bin`: "$HOME/bin",
		`\$x"y"`: "$xy", `'$x'y`: "$xy", `'$x'"y"`: "$xy",
	} {
		if w := shellWords(line); len(w) != 1 || w[0] != want {
			t.Errorf("%s: %q, want %q", line, w, want)
		}
	}
}
