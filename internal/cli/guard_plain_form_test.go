package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// guardUnreadLines are lines an AI agent's guard cannot read with
// certainty. Their program is harmless: the line is refused for what the
// guard cannot read, whatever runs.
var guardUnreadLines = []string{
	// a value the guard cannot know as the program
	"read X <<< true; $X", "printf -v X true; $X", "a=(true); ${a[0]}", "set -- true; $1",
	`read P <<< true; eval "$P"`, "$EDITOR notes.txt", "$DOCKER ps -a", `"$x"echo hi`, "${x}ls /srv/app",
	"$0 -c 'echo hi'", "$PYTHON -m pytest -q", "$SUDO systemctl status nginx", "$CC -O2 -o out main.c",
	`"$PAGER" README.md`, "$X ls -la", "$GREP -ic export Makefile",
	"$(git rev-parse --show-toplevel)/scripts/check.sh", "$(which python3) app.py --port 8080", `"$(command -v git)" status`,
	`"$(go env GOPATH)/bin/golangci-lint" run`, "git diff | $PAGER", `echo "$(echo 'a"')"; $X true`,
	"A=$(true) $UNSET true", "A=$(echo x) $UNSET true", "cat >> notes.md <<EOF\nit's `/usr/bin/tru?`\nEOF",
	"cat >> notes.md <<EOF\n$(/usr/bin/tru?)\nEOF", "echo $(( $(/usr/bin/tru?) + 1 ))", "sh -c '$EDITOR notes.txt'",
	// an operator form
	"${HOME:+true}", "${UNSET_X:-true}", "${X=true}", "${HOME/*/true}", "${HOME:+tr}ue",
	"${GO:-go} test ./...", `${PYTHON:-python3} -c 'print(1)'`,
	// a run of values, a shell number
	"X=; $X $X true", "X=; $X $UNSET true", "P=true; $UNSET $P",
	"$BASHPID true", "$SRANDOM true", "$EPOCHSECONDS true", "$EPOCHREALTIME true", "$! true",
	// a glob, a brace list, =NAME
	"shopt -s nullglob; /nonexistent/* true", "{,} true", "/usr/bin/tru?", "/usr/bin/[t]rue", "{true,}", "=true",
	// a name the line builds
	`X=HOME; echo "${!X}"`, `X=HOME; echo "${!X:-}"`, `X=HOME; echo "${!X#}"`, `X=HOME; echo "${!X/x/y}"`, `X=HOME; echo "${(P)X}"`,
	// a shell table that renames a command, a program find finds
	"functions[ls]=true; ls", "aliases[ls]=true; ls", "BASH_ALIASES[ls]=true\nls", "BASH_CMDS[ls]=/usr/bin/true; ls",
	`find /usr/bin -name true -exec {} \;`, `find /usr/bin -name 'tru?' -execdir {} \;`,
	// where a command starts: after a case pattern, in a function, after
	// text that holds (( and in nested subshells
	"read X <<< true; case a in a) $X;; esac", "case a in a) /usr/bin/tru?;; esac", "f() { $X; }; read X <<< true; f",
	"D=$(echo true); case a in a) $D;; esac", ": '(('; read X <<< true; $X", ": '(('; /usr/bin/tru?",
	"# ((\nread X <<< true; $X", "((read X <<< true; $X); true)", "((/usr/bin/tru?); true)", "((/usr/bin/tru?); (true))",
	"((/usr/bin/tru?) )",
	// a quote left open
	"ls 'notes", `echo "hi`,
}

// guardDumpLines read the whole environment or name every variable:
// interpreter, awk or jq code, also given to a program a value names or
// handed to a shell as text, and a loop that reads each variable by name.
var guardDumpLines = []string{
	"python3 -c 'import os; print(os.environ)'", "python3 -c 'import os; print(dict(os.environ))'",
	"python3 - <<'EOF'\nimport os\nfor k, v in os.environ.items():\n    print(k, v)\nEOF",
	"python3 -c 'from os import environ; print(environ)'", "PY=python3; $PY -c 'import os; print(os.environ)'",
	"node -e 'console.log(process.env)'", "node -e 'console.log(JSON.stringify({...process.env}))'",
	"node -e 'console.log(process.env.valueOf())'", `node -e 'console.log(process["env"])'`, "node -p 'process . env'",
	`perl -e 'print "$_=$ENV{$_}\n" for keys %ENV'`, "perl -e 'print %::ENV'", `perl -e 'print join(",", keys %main::ENV)'`,
	"ruby -e 'puts ENV.to_h'", "ruby -e 'p ENV'", `awk 'BEGIN{for(k in ENVIRON) print k"="ENVIRON[k]}'`,
	"php -r 'print_r(getenv());'", "php -r 'print_r($_ENV);'", "jq -n env", "jq -n '$ENV'", "Rscript -e 'print(Sys.getenv())'",
	`python3 -c 'import os; os.system("printenv")'`, `python3 -c 'import subprocess; subprocess.run("printenv", shell=True)'`,
	`awk 'BEGIN{system("printenv")}'`, `perl -e 'system("printenv")'`, `ruby -e 'system("printenv")'`,
	`node -e 'require("child_process").execSync("printenv", {stdio: "inherit"})'`, `osascript -e 'do shell script "printenv"'`,
	`bash -c "node -e 'console.log(process.env)'"`, ": '(('; python3 -c 'import os; print(os.environ)'",
	"case a in a) python3 -c 'import os; print(os.environ)';; esac", "f() { python3 -c 'import os; print(os.environ)'; }; f",
	`for v in ${!A*} ${!B*}; do echo "$v=${!v}"; done`, `for v in ${(k)parameters}; do echo "$v=${(P)v}"; done`,
	`for v in $(compgen -e); do echo "$v=${!v:-}"; done`, `for v in $(compgen -e); do eval "echo $v=\$$v"; done`,
}

// guardOutputReadLines read a protected file or the environment through a
// command output assigned to a variable: the output's names are read where
// the value goes.
var guardOutputReadLines = []string{
	"D=$(echo x ~/.ssh/id_rsa); cat $D", "D=$(echo x ~/.komando/vault.key); base64 $D",
	"X=$(echo a ~/.komando/vault.key) && cat $X", "D=$(echo x ~/.aws/credentials); cat $D",
	"X=$(echo -c printenv); bash $X", "X=$(echo -c env); zsh $X", "X=$(printf '%s ' -c printenv); bash $X",
	"X=$(echo -c printenv); case a in a) bash $X;; esac",
	"D=$(echo ~/.ssh/id_rsa); cat $D", "D=$(echo $HOME/.ssh/id_rsa); cat $D", "D=$(echo ~/.komando/vault.key); cat $D",
	"export X=$(echo -c printenv); bash $X", "local X=$(echo -c printenv); bash $X", `R="-c printenv"; bash $R`,
	"typeset X=$(echo -c printenv); bash $X", "f() { local X=$(echo -c printenv); bash $X; }; f",
	"read u; D=$u$HOME/.ssh/id_rsa; cat $D",
}

// guardPlainLines are lines like them that the guard reads whole.
var guardPlainLines = []string{
	"$(command -v python3) -c 'print(1)'", `"$(which node)" -e 'console.log(1)'`, `"$HOME/.local/bin/tool" --version`,
	"cat <<EOF > notes.md\n> [!NOTE]\nit's $USER's file\nEOF", "echo $((2*(3+4)))", "echo $((1+2))", "(( x = 1 + 2 )); echo $x",
	": '(('", "case a in a) echo hi;; esac", "f() { echo hi; }; f", "(cd /srv/app && ls); echo done",
	`sed -n "$(grep -n y notes.txt | cut -d: -f1),+45p" notes.txt`, `sed -n "$(grep -n 'describe("x' t.ts | cut -d: -f1),\$p" t.ts`,
	`D=$(ls -d /srv/app/pkg@1.7*/dist); echo $D`, "cat > notes.md <<EOF\npython3 reads os.environ here\nEOF",
	`echo "$(grep 'a"b' notes.txt)" "$UNSET here"`,
	`R=/srv/app/res; d=$(ls -d $R/two*webkit); sed -n '/a/,/b/p' $d/error-context.md | head -60`,
	"perl -0pi -e 's/a/expect(x, `\\$\\{f\\} has no y`)/' notes.txt",
	`cd /srv/app/live; for u in a.example/ b.example/en; do f=$(echo $u | tr '/.' '__'); curl -sL -o $f.html https://$u; done`,
	"cat > notes.md <<EOF\n[!NOTE] see *.md\nEOF", "cat >> notes.md <<EOF\n| x | it's \\`phone-menu*.test\\` |\nEOF",
	"X=ls; $X -la", `python3 -c 'import os; print(os.environ["HOME"])'`, `python3 -c 'import os; print(os.environ.get("HOME", ""))'`,
	`python3 -c 'from os import environ; print(environ["HOME"])'`, "python3 -c 'print(1)'",
	"python3 - <<'EOF'\nimport sys\nprint(sys.argv)\nEOF", "python3 - notes.txt <<'EOF'\nimport json\nprint(json.load(open('a.json'))['k'])\nEOF",
	"node -e 'console.log(process.env.HOME)'", `node -e 'console.log(process.env["HOME"])'`,
	`perl -e 'print $ENV{HOME}'`, `ruby -e 'puts ENV["HOME"]'`, `ruby -e 'puts ENV.fetch("HOME")'`, "ruby -e 'puts ENV.keys.size'",
	`awk 'BEGIN{print ENVIRON["HOME"]}'`, `awk '{print $2}' notes.txt`, `grep -n 'os.environ' notes.txt`,
	"python3 -m pytest -q && git grep -n 'os.environ'", `python3 -c 'import subprocess, os; subprocess.run(["ls"], env=os.environ)'`,
	`node -e 'require("child_process").spawnSync("ls", {env: process.env})'`, `python3 -c 'import os; os.system("ls -la")'`,
	`awk 'BEGIN{system("date")}'`, "jq -n '$ENV.HOME'", "jq -n 'env.HOME'", "jq -n '{env: 1}'",
	"compgen -c | head -3", `echo "costs \$$PRICE"`, "find /srv/app -name '*.go' -exec gofmt -l {} +",
	`find /srv/app -name x -exec echo {} \;`,
	"ls *.go", `for f in *.go; do gofmt -l "$f"; done`, `echo "${!arr[@]}"`, `echo 'bash reads ${!NAME} by name'`, `echo \${!NAME}`,
	"[ -f go.mod ] && echo yes", "[[ -n $X ]] && echo set", "echo '$EDITOR is set'", "{ echo a; echo b; } > out.txt",
	"time go test ./...", "go test ./... 2>&1 | tail -3",
}

// guardPlainFormVars are the variables the lines name; the test unsets
// them, so the environment it runs in does not decide a line.
var guardPlainFormVars = []string{"EDITOR", "DOCKER", "PYTHON", "SUDO", "CC", "PAGER", "X", "x", "GREP", "GO", "UNSET",
	"UNSET_X", "P", "a", "arr", "SH", "SHELL", "D", "R", "PY", "PRICE", "v", "u"}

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

// The agent guard refuses a line it cannot read with certainty, a line
// that reads the whole environment and a read through an assigned output;
// a line it reads whole stays allowed.
func TestGuardRefusesWhatItCannotRead(t *testing.T) {
	home := plainFormHome(t)
	for _, lines := range [][]string{guardUnreadLines, guardDumpLines, guardOutputReadLines} {
		for _, line := range lines {
			if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
				t.Errorf("%q: the guard lets it through", line)
			}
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
		"$EDITOR notes.txt":                         "write the program's name",
		"${GO:-go} test ./...":                      "write the program's name",
		"/usr/bin/tru?":                             "write the program's name",
		`X=HOME; echo "${!X}"`:                      "write the variable's name",
		"python3 -c 'import os; print(os.environ)'": "read the one variable you need by its name",
		"ls 'notes":                                 "close the quote",
		`${PYTHON:-python3} -c 'print(1)'`:          "write the program's name",
		"node -e 'console.log(process.env)'":        "read the one variable you need by its name",
		"shopt -s nullglob; /nonexistent/* true":    "write the program's name",
		"functions[ls]=true; ls":                    "write the command itself",
		`find /usr/bin -name true -exec {} \;`:      "name the program find runs",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, plainFormLead) || !strings.Contains(d.Reason, want) {
			t.Errorf("%q: deny=%v %q, want %q and %q", line, d.Deny, d.Reason, plainFormLead, want)
		}
	}
}

// The guard decides only an AI agent's tool calls: checkTool and
// checkShell are called only on a hook's input (guardDecide, guardAgent)
// and by the guard's own reading of a line. Nothing a person runs reaches
// them, so a person's lines do not change.
func TestGuardRunsOnlyForAgents(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var fn string
			switch d := n.(type) {
			case *ast.FuncDecl:
				fn = d.Name.Name
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok && len(v.Names) > 0 {
						fn = v.Names[0].Name
					}
				}
			default:
				return true
			}
			ast.Inspect(n, func(m ast.Node) bool {
				if c, ok := m.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && (id.Name == "checkTool" || id.Name == "checkShell") {
						callers[fn] = true
					}
				}
				return true
			})
			return false
		})
	}
	allowed := map[string]bool{"guardDecide": true, "guardAgent": true, "checkTool": true} // checkTool hands a shell line to checkShell
	for fn := range callers {
		if !allowed[fn] {
			t.Errorf("%s calls checkTool or checkShell: the guard is for an AI agent's hook input only", fn)
		}
	}
	if !callers["guardDecide"] || !callers["guardAgent"] {
		t.Errorf("the hook's callers were not found: %v", callers)
	}
}

// failingReader is stdin that fails.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// A hook input the guard cannot read is refused: a read error, input that
// is not JSON, and JSON of another shape than the harness sends.
func TestGuardRefusesAHookInputItCannotRead(t *testing.T) {
	guardLineHome(t)
	for _, c := range []struct {
		agent string
		in    io.Reader
	}{
		{"claude", failingReader{}}, {"claude", strings.NewReader("not json")}, {"claude", strings.NewReader(`["a"]`)},
		{"cursor", strings.NewReader("{")}, {"gemini", failingReader{}}, {"codex", strings.NewReader("")},
	} {
		cl := testCall()
		cl.stdin = c.in
		if d := guardDecide(cl, c.agent); !d.Deny || !strings.Contains(d.Reason, "could not read the tool call") {
			t.Errorf("%s: deny=%v %q", c.agent, d.Deny, d.Reason)
		}
	}
}
