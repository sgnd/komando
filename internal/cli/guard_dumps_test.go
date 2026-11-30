package cli

import (
	"strings"
	"testing"
)

// Every spelling that prints the values of all variables is refused, not
// only the plain ones. Seen with bash 3.2, bash 5 and zsh -f in a temp
// home, with an exported marker value counted in the output and never
// printed (2026-11-30): declare -xp, declare -p -x, declare +x, typeset -xp,
// typeset +x, export -p -n, export -n, env -0, env -u PATH, env A=1, env -v
// and, in zsh, typeset -m PATTERN and local -p print the marker; GNU env
// --null and printenv -0 do too (the BSD ones on macOS refuse the option).
// declare -i, readonly and zsh's set -A print every variable of one kind
// with its value, so they are refused too: only forms that cannot print
// a value are allowed.
func TestGuardVariableDumpForms(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"declare -xp", "declare -p -x", "declare -px", "declare +x", "declare -i", "declare -- ",
		"typeset -xp", "typeset +x", "typeset -m 'A*'", "typeset -m A",
		"export -p -n", "export -n", "local -p", "readonly", "readonly -p",
		"env -0", "env --null", "env -u PATH", "env -i", "env -i A=1", "env A=1", "env -v",
		"printenv -0", "set -A", "set +A",
		"sudo env -0", "nice env A=1", "env -u PATH env",
	}, true)
}

// The forms that set, unset or print one variable by its name, and env
// that runs a program, print no other variable's value.
func TestGuardVariableNameFormsStayAllowed(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"env FOO=1 uptime", "env -u FOO uptime", "env -0 uptime",
		"declare -p myvar", "declare -a list", "declare -x A=1", "export FOO=1", "export -n FOO",
		"export PATH=$PATH:/opt/bin", "typeset -i n", "typeset -Z 3 n", "local x=1", "readonly R=1",
		"declare -f myfn", "set -e", "set -euo pipefail", "set -- a b", "set -o", "set -A arr a b",
		"printenv PATH", "printenv -0 PATH", "compgen -v", "unset FOO",
		"set -x", "export PATH", "readonly X=1",
	}, false)
}

// A bare env piped into a filter still prints every variable to the
// filter: refused, with the way to read one variable.
func TestGuardEnvIntoAFilter(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{"env | grep TOKEN", "env -0 | grep -z TOKEN", "printenv | grep -i key"}, `echo "$NAME"`)
}

// The environment file of a process under /proc is refused in every form
// that reaches it: a variable, a redirect, xargs -a, a cd.
func TestGuardProcessEnvironmentFileForms(t *testing.T) {
	home, _ := guardLineHome(t)
	lines := []string{
		"P=PROC/self; cat $P/environ",
		"tr '\\0' '\\n' < PROC/self/environ",
		"xargs -0 -a PROC/1/environ echo",
		"cd PROC/self && cat environ",
		"D=PROC/self; tar -C $D -cf /tmp/x.tar environ",
		"cat PROC/$$/environ",
	}
	for i, l := range lines {
		lines[i] = strings.ReplaceAll(l, "PROC", "/"+"proc")
	}
	checkLines(t, home, home, lines, true)
}

// ps with the environment flag (a BSD-style e anywhere, macOS -E) prints
// every variable of the user's processes with its value: ps eww -p $$
// printed the marker in bash 3.2, bash 5 and zsh -f. ps -e on Linux and
// macOS lists every process, not their environment.
func TestGuardPsEnvironmentFlag(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{"ps eww -p 1", "ps auxe", "ps -p 1 e", "ps -E -p 1", "ps -AE"}, true)
	checkLines(t, home, home, []string{"ps aux", "ps -ef", "ps -e", "ps -p 1 -o pid,etime,command", "ps -o etime -p 1", "ps axo pid,comm", "ps -C sleep"}, false)
}
