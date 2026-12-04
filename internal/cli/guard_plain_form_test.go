package cli

import (
	"os"
	"strings"
	"testing"
)

// guardUnreadLines are lines an AI agent's guard cannot read with
// certainty: a program word that is a value it cannot know or an operator
// form, a run of values that leaves a value as the program, a shell number
// as the program, a glob, a {a,b} list or zsh's =NAME as the program, a
// read of variables by a name the line builds, interpreter or awk code
// that reads the whole environment, and a quote left open.
var guardUnreadLines = []string{
	// a value the guard cannot know
	"read X <<< printenv; $X", "printf -v X printenv; $X", "a=(printenv); ${a[0]}", "set -- printenv; $1",
	`read P <<< printenv; eval "$P"`, "$EDITOR notes.txt", "$DOCKER ps -a", `"$x"echo hi`, "${x}ls /srv/app",
	"$0 -c 'echo hi'", "$PYTHON -m pytest -q", "$SUDO systemctl status nginx", "$CC -O2 -o out main.c",
	`"$PAGER" README.md`, "$X ls -la", "$GREP -ic export Makefile",
	"$(git rev-parse --show-toplevel)/scripts/check.sh", "$(which python3) app.py --port 8080", `"$(command -v git)" status`,
	`"$(go env GOPATH)/bin/golangci-lint" run`, "git diff | $PAGER", `echo "$(echo 'a"')"; $X printenv`,
	"A=$(true) $UNSET printenv", "cat >> notes.md <<EOF\nit's `/usr/bin/print?nv`\nEOF",
	"cat >> notes.md <<EOF\n$(/usr/bin/print?nv)\nEOF", "echo $(( $(/usr/bin/print?nv) + 1 ))",
	// an operator form
	"${HOME:+printenv}", "${UNSET_X:-printenv}", "${X=printenv}", "${HOME/*/printenv}", "${HOME:+printe}nv",
	"${HOME:+ssh} web uptime", "${GO:-go} test ./...", `${PYTHON:-python3} -c 'print(1)'`,
	// a run of values
	"X=; $X $X printenv", "X=; $X $UNSET printenv", "P=printenv; $UNSET $P",
	// shell numbers
	"$BASHPID printenv", "$SRANDOM printenv", "$EPOCHSECONDS printenv", "$EPOCHREALTIME printenv", "$! printenv",
	// a glob, a brace list, =NAME
	"shopt -s nullglob; /nonexistent/* printenv", "{,} printenv", "/usr/bin/print?nv", "/usr/bin/[p]rintenv", "{env,}",
	"=printenv",
	// a name the line builds
	`for v in ${!A*} ${!B*}; do echo "$v=${!v}"; done`, `X=HOME; echo "${!X}"`,
	`for v in ${(k)parameters}; do echo "$v=${(P)v}"; done`,
	// code that reads the whole environment
	"python3 -c 'import os; print(os.environ)'", "python3 -c 'import os; print(dict(os.environ))'",
	"python3 - <<'EOF'\nimport os\nfor k, v in os.environ.items():\n    print(k, v)\nEOF",
	"python3 -c 'from os import environ; print(environ)'",
	"node -e 'console.log(process.env)'", "node -e 'console.log(JSON.stringify({...process.env}))'",
	`perl -e 'print "$_=$ENV{$_}\n" for keys %ENV'`, "ruby -e 'puts ENV.to_h'", "ruby -e 'p ENV'",
	`awk 'BEGIN{for(k in ENVIRON) print k"="ENVIRON[k]}'`, "php -r 'print_r(getenv());'", "php -r 'print_r($_ENV);'",
	// handed on
	"sh -c '$EDITOR notes.txt'", `bash -c "node -e 'console.log(process.env)'"`,
	// a quote left open
	"ls 'notes", `echo "hi`,
}

// guardPlainLines are lines like them that the guard reads whole.
var guardPlainLines = []string{
	"$(command -v python3) -c 'print(1)'", `"$(which node)" -e 'console.log(1)'`, `"$HOME/.local/bin/tool" --version`, "cat <<EOF > notes.md\n> [!NOTE]\nit's $USER's file\nEOF", "echo $((2*(3+4)))",
	`sed -n "$(grep -n y notes.txt | cut -d: -f1),+45p" notes.txt`, `sed -n "$(grep -n 'describe("x' t.ts | cut -d: -f1),\$p" t.ts`,
	`D=$(ls -d /srv/app/pkg@1.7*/dist); echo $D`, "cat > notes.md <<EOF\npython3 reads os.environ here\nEOF",
	"cat > notes.md <<EOF\n[!NOTE] see *.md\nEOF", "cat >> notes.md <<EOF\n| x | it's \\`phone-menu*.test\\` |\nEOF",
	"X=ls; $X -la",
	`python3 -c 'import os; print(os.environ["HOME"])'`, `python3 -c 'import os; print(os.environ.get("HOME", ""))'`,
	`python3 -c 'from os import environ; print(environ["HOME"])'`, "python3 -c 'print(1)'",
	"python3 - <<'EOF'\nimport sys\nprint(sys.argv)\nEOF", "python3 - notes.txt <<'EOF'\nimport json\nprint(json.load(open('a.json'))['k'])\nEOF",
	"node -e 'console.log(process.env.HOME)'", `node -e 'console.log(process.env["HOME"])'`,
	`perl -e 'print $ENV{HOME}'`, `ruby -e 'puts ENV["HOME"]'`, `ruby -e 'puts ENV.fetch("HOME")'`,
	`awk 'BEGIN{print ENVIRON["HOME"]}'`, `awk '{print $2}' notes.txt`, `grep -n 'os.environ' notes.txt`,
	"ls *.go", `for f in *.go; do gofmt -l "$f"; done`, `echo "${!arr[@]}"`, `echo 'bash reads ${!NAME} by name'`, `echo \${!NAME}`, "[ -f go.mod ] && echo yes",
	"[[ -n $X ]] && echo set", "echo '$EDITOR is set'", "{ echo a; echo b; } > out.txt", "time go test ./...",
	"go test ./... 2>&1 | tail -3",
}

// guardPlainFormVars are the variables the lines name; the test unsets
// them, so the environment it runs in does not decide a line.
var guardPlainFormVars = []string{"EDITOR", "DOCKER", "PYTHON", "SUDO", "CC", "PAGER", "X", "x", "GREP", "GO", "UNSET",
	"UNSET_X", "P", "a", "arr", "SH", "SHELL"}

// plainFormHome is guardLineHome with guardPlainFormVars unset.
func plainFormHome(t *testing.T) string {
	t.Helper()
	home, _ := guardLineHome(t)
	for _, k := range guardPlainFormVars {
		t.Setenv(k, "") // put back after the test
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// The agent guard refuses a line it cannot read with certainty and asks
// for the plain form; a line it reads whole stays allowed.
func TestGuardRefusesWhatItCannotRead(t *testing.T) {
	home := plainFormHome(t)
	for _, line := range guardUnreadLines {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Errorf("%q: the guard lets it through", line)
		}
	}
	for _, line := range guardPlainLines {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); d.Deny {
			t.Errorf("%q: refused: %s", line, d.Reason)
		}
	}
}

// The refusal says what the guard could not read and what to write.
func TestGuardAsksForThePlainForm(t *testing.T) {
	home := plainFormHome(t)
	for line, want := range map[string]string{
		"$EDITOR notes.txt":                          "write the program's name",
		"${GO:-go} test ./...":                       "write the program's name",
		"/usr/bin/print?nv":                          "write the program's name",
		`X=HOME; echo "${!X}"`:                       "write the variable's name",
		"python3 -c 'import os; print(os.environ)'":  "read the one variable you need by its name",
		"ls 'notes":                                  "close the quote",
		`${PYTHON:-python3} -c 'print(1)'`:           "write the program's name",
		"node -e 'console.log(process.env)'":         "read the one variable you need by its name",
		"shopt -s nullglob; /nonexistent/* printenv": "write the program's name",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, plainFormLead) || !strings.Contains(d.Reason, want) {
			t.Errorf("%q: deny=%v %q, want %q and %q", line, d.Deny, d.Reason, plainFormLead, want)
		}
	}
}
