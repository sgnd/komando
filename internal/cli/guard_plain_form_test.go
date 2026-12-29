package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	// after an assignment in front of the program, whatever it holds
	`A="$(date)" /usr/bin/tru?`, "A=`true` /usr/bin/tru?", "A=x$(true) /usr/bin/tru?", "A=$(true)x /usr/bin/tru?",
	"A=$(true)$(true) /usr/bin/tru?", `read X <<< true; A="$(true)" $X`, "A=`true` {true,}", "A=`true` =true",
	"X=$(echo /usr/bin/tru?) /usr/bin/tru?", "P=/usr/bin/tru?; X=$(echo /usr/bin/tru?) $P",
	"X=$(echo /usr/bin/tru?) $(echo /usr/bin/tru?)", "read V; X=$(echo $V) $V", "X=$(echo /usr/bin/true) $(echo /usr/bin/true)",
	// the program after an assigned output that prints several words
	"read V; X=$(echo $V /usr/bin/true) $(echo /usr/bin/true $V)", "read V; X=$(echo $V a /usr/bin/tru?) /usr/bin/tru?",
	"read V; X=$(echo $V a) Y=$(echo $V b) $(echo true $V)", "read V; X=$(echo $V a) nice /usr/bin/tru?",
	// an assigned output whose printed words hold a redirect character
	"read V; X=$(echo $V a '<') /usr/bin/tru?", "read V; X=$(echo $V a '>') /usr/bin/tru?", "read V; X=$(echo $V a '2>') /usr/bin/tru?",
	"read V; X=$(echo $V a '<<') /usr/bin/tru?", "read V; X=$(echo $V a '<') {true,}", "read V; X=$(echo $V a '<') =true",
	"read V; read P <<< true; X=$(echo $V a '<') $P",
	// an assigned output is one word: text glued to it, or an operator it prints, takes nothing from the command
	"read V; X=$(echo $V a)b /usr/bin/tru?", "read V; X=$(echo $V a)b {true,}", "read V; X=`echo $V a`b /usr/bin/tru?",
	"read V; X=$(echo $V a)'b' /usr/bin/tru?", "read V; X=a$(echo $V b c) /usr/bin/tru?", `read V; X="a b"$(echo $V c d) /usr/bin/tru?`,
	"read V; X=$(echo $V a '&' b) /usr/bin/tru?", "read V; X=$(echo $V a ';' b) /usr/bin/tru?", "read V; X=$(echo $V a '|' b) /usr/bin/tru?",
	"read V; X=$(echo $V a '&' '<') /usr/bin/tru?", "read V; sudo X=$(echo $V /usr/bin/tru?)",
	"read V; ! X=$(echo $V a)b /usr/bin/tru?", "X=a$(echo b c) /usr/bin/tru?", "read V; X=${V}$(echo $V a)b /usr/bin/tru?",
	// an assignment after a redirection, time's option, coproc or zsh's nocorrect is still one (after noglob zsh splits it: read both ways)
	"read V; >/dev/null X=$(echo $V a)b /usr/bin/tru?", "read V; 2>/dev/null X=$(echo $V a) /usr/bin/tru?",
	"read V; read P <<< true; 2>/dev/null X=$(echo $V a) $P", "read V; > /dev/null X=$(echo $V a)b /usr/bin/tru?",
	"read V; time -p X=$(echo $V a)b /usr/bin/tru?", "read V; coproc X=$(echo $V a)b /usr/bin/tru?",
	"read V; noglob X=$(echo $V a)b /usr/bin/tru?", "read V; nocorrect X=$(echo $V a)b /usr/bin/tru?",
	// read with several names: each its field, the last the rest; a split the guard cannot follow is refused
	"read A X <<< 'a -c /usr/bin/tru?'; bash $X", "read -r A X <<< 'a -c /usr/bin/tru?'; bash $X",
	"IFS=: read A X <<< 'a:-c /usr/bin/tru?'; bash $X", "read -d : A X <<< 'a -c /usr/bin/tru?'; bash $X",
	// read takes the last input the line gives it (each is read) and one line of it; a part of a line the guard cannot follow is refused
	"read X <<< true <<< '-c /usr/bin/tru?'; bash $X", "read X <<< true <<E\n-c /usr/bin/tru?\nE\nbash $X",
	"read -u 3 X <<< true 3<<< '-c /usr/bin/tru?'; bash $X", "read A X <<< 'a\\ b -c /usr/bin/tru?'; bash $X",
	"read X <<'E'\n-c /usr/bin/tr\\\nu?\nE\nbash $X", "read -n 2 X <<< '-c true'; bash $X", "read -k 2 X <<< '-c true'; bash $X",
	"read -d x X <<< '-c true'; bash $X",
	// an array's element is a line of mapfile's input or a field of read -a's; a printer's pipe gives lines the guard cannot place
	"mapfile -t a <<'E'\nx\n-c /usr/bin/tru?\nE\nbash ${a[1]}", "readarray -s 1 -t a <<'E'\nx\n-c /usr/bin/tru?\nE\nbash ${a[0]}",
	`printf '%s\n' x '-c true' | mapfile -t a; bash ${a[1]}`, "IFS=, read -r -a p <<< 'x,-c /usr/bin/tru?'; bash ${p[1]}",
	"IFS=:; read -r -a p <<< 'x:-c /usr/bin/tru?'; bash ${p[1]}", "read <<< '-c /usr/bin/tru?'; bash $REPLY",
	"read -p -r A X <<< 'a\\ b -c /usr/bin/tru?'; bash $X",
	// a slice of an array the line fills, or zsh's subscript range, also unbraced
	"read -r -a A <<< 'x -c /usr/bin/tru?'; bash ${A[@]:1}", "read -r -a A <<< 'x -c /usr/bin/tru?'; bash ${A[*]:1:2}",
	"read -r -A A <<< 'x -c /usr/bin/tru?'; bash ${A[2,3]}", "read -r -A A <<< 'x -c /usr/bin/tru?'; bash $A[2,3]",
	"mapfile -t A <<'E'\nx\n-c\n/usr/bin/tru?\nE\nbash ${A[@]:1}",
	// a printer piped into a subshell whose first command is read
	"echo '-c /usr/bin/tru?' | ( read X; bash $X )", "echo '-c /usr/bin/tru?' | ( ( read X; bash $X ) )",
	"echo '-c /usr/bin/tru?' | (while read X; do bash $X; done)",
	"mapfile -t <<'E'\nx\n-c /usr/bin/tru?\nE\nbash ${MAPFILE[1]}",
	"mapfile -t a <<'E'\n" + numberedLines(70) + "-c /usr/bin/tru?\nE\nbash ${a[70]}",
	// a redirection to a descriptor a variable names ({fd}>) stands in front of the program like any other
	"{fd}>/dev/null /usr/bin/tru?", "read V; {fd}>/dev/null X=$(echo $V a)b /usr/bin/tru?",
	// a # glued to an output's ), a backquote, a brace or a quote: the guard allows a glued # only
	// after a letter, a digit or one of $_./:=@%+,~
	"echo $(true)# `/usr/bin/tru?`", "echo ``# `/usr/bin/tru?`", "echo ${X}# `/usr/bin/tru?`", `echo "a"# ` + "`/usr/bin/tru?`",
	"echo $(date)#tag", "echo `date`#tag", "echo $(true)#$(echo a)/usr/bin/tru?", "echo `true`#`echo a`/usr/bin/tru?", "echo ``#``/usr/bin/tru?",
	// a shell's -c held in a variable that read, mapfile or readarray set from text on the line
	"read X <<< '-c /usr/bin/tru?'; bash $X", "read -r X <<< '-c /usr/bin/tru?'; bash $X", "IFS= read -r X <<< '-c /usr/bin/tru?'; bash $X",
	"read X <<'E'\n-c /usr/bin/tru?\nE\nbash $X", "echo '-c /usr/bin/tru?' | read X; bash $X",
	"mapfile -t a <<< '-c /usr/bin/tru?'; bash ${a[0]}", "readarray -t a <<< '-c /usr/bin/tru?'; bash ${a[0]}",
	// a command in backquotes escaped inside backquotes runs too
	"echo `echo \\`/usr/bin/tru?\\``", "x=`echo \\`/usr/bin/tru?\\``", "echo \"`echo \\`/usr/bin/tru?\\``\"",
	"echo `echo \\`echo \\\\\\`/usr/bin/tru?\\\\\\`\\``", "echo $(echo `echo \\`/usr/bin/tru?\\``)",
	"cat <<E\n`echo \\`/usr/bin/tru?\\``\nE", "echo ${X:-`echo \\`/usr/bin/tru?\\``}", "echo $(( `echo \\`/usr/bin/tru?\\`` ))",
	"f() { echo `echo \\`/usr/bin/tru?\\``; }; f", "case `echo \\`/usr/bin/tru?\\`` in a) ;; esac",
	// a variable read by a positional parameter's value, or through a nameref to a name the line builds
	`set -- HOME; echo "${!1}" | wc -c`, `set -- HOME; echo "${!#}" | wc -c`, `set -- HOME; echo "${!@}" | wc -c`,
	`set -- HOME; echo "${!*}" | wc -c`, "read V; declare -n r=$V; echo ${#r}", "read V; typeset -n r=\"$V\"; echo ${#r}",
	"echo $(case a in a) /usr/bin/tru?;; esac)",
	// after an escaped $( or a comment that holds $( or a backquote
	`echo "\$("; case a in a) /usr/bin/tru?;; esac`, `echo "\$("; read X <<< true; case a in a) $X;; esac`,
	"# $(\nread X <<< true; case a in a) $X;; esac", "# `\necho `/usr/bin/tru?`",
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
	// arithmetic reads a value whose array index runs a command
	"x='a[$(true)]'; (( x ))", "x='a[$(true)]'; echo $((x))", "let 'a[$(true)]'", "declare -i x='a[$(true)]'",
	"[[ 'a[$(true)]' -eq 1 ]]", "[[ -v 'a[$(true)]' ]]", "read X <<< 'a[`true`]'; (( X ))",
	// a quote left open
	"ls 'notes", `echo "hi`,
}

// guardDumpLines read the whole environment or name every variable:
// interpreter, awk or jq code, also given to a program a value names or
// handed to a shell as text, a loop over names a line builds, and the
// shell's lists of variable names. Each prints a count or names, not
// values: it is refused for reading them, whatever it prints.
var guardDumpLines = []string{
	"python3 -c 'import os; print(len(os.environ))'", "python3 -c 'import os; print(len(dict(os.environ)))'",
	"python3 - <<'EOF'\nimport os\nprint(sum(1 for _ in os.environ.items()))\nEOF",
	"python3 -c 'from os import environ; print(len(environ))'", "PY=python3; $PY -c 'import os; print(len(os.environ))'",
	"node -e 'console.log(Object.keys(process.env).length)'", "node -e 'console.log(JSON.stringify({...process.env}).length)'",
	"node -e 'console.log(Object.keys(process.env.valueOf()).length)'", `node -e 'console.log(Object.keys(process["env"]).length)'`,
	"node -p 'Object.keys(process . env).length'", "perl -e 'print scalar(keys %ENV)'", "perl -e 'print scalar(keys %::ENV)'",
	"perl -e 'print scalar(keys %main::ENV)'", "ruby -e 'puts ENV.to_h.size'", "ruby -e 'p ENV.to_a.length'",
	"awk 'BEGIN{for(k in ENVIRON) n++; print n}'", "php -r 'print(count(getenv()));'", "php -r 'print(count($_ENV));'",
	"jq -n 'env | length'", "jq -n '$ENV | length'", "Rscript -e 'print(length(Sys.getenv()))'",
	`python3 -c 'import os; os.system("printenv | wc -l")'`, `python3 -c 'import subprocess; subprocess.run("printenv | wc -l", shell=True)'`,
	`awk 'BEGIN{system("printenv | wc -l")}'`, `perl -e 'system("printenv | wc -l")'`, `ruby -e 'system("printenv | wc -l")'`,
	`node -e 'require("child_process").execSync("printenv | wc -l", {stdio: "inherit"})'`, `osascript -e 'do shell script "printenv | wc -l"'`,
	`bash -c "node -e 'console.log(Object.keys(process.env).length)'"`, ": '(('; python3 -c 'import os; print(len(os.environ))'",
	"case a in a) python3 -c 'import os; print(len(os.environ))';; esac", "f() { python3 -c 'import os; print(len(os.environ))'; }; f",
	`echo "\$("; case a in a) python3 -c 'import os; print(len(os.environ))';; esac`,
	`echo "\$("; f() { python3 -c 'import os; print(len(os.environ))'; }; f`,
	`for v in ${!A*}; do echo "$v"; done`, `for v in ${(k)parameters}; do echo "$v=${(P)v}"; done`,
	"compgen -e | wc -l", "compgen -v | wc -l", "compgen -A variable | wc -l", "compgen -A export | wc -l",
	"compgen -o default -e | wc -l", "compgen -o bashdefault -v | wc -l", "compgen -o nospace -A variable | wc -l",
	"compgen -o default -A export | wc -l", "compgen -o default -o nospace -e | wc -l", "for v in $(compgen -o default -e); do echo ${#v}; done",
	"set + | wc -l",
}

// guardOutputReadLines read a protected file, or run a shell's -c of a
// listing, through a variable a command output or printf -v gave: the
// words it prints are read where the value goes. A read reads no byte
// (head -c 0); it is refused for what it names.
var guardOutputReadLines = []string{
	"D=$(echo x ~/.ssh/id_rsa); cat $D", "D=$(echo x ~/.komando/vault.key); base64 $D",
	"X=$(echo a ~/.komando/vault.key) && cat $X", "D=$(echo x ~/.aws/credentials); cat $D",
	"X=$(echo -c printenv); bash $X", "X=$(echo -c env); zsh $X", "X=$(printf '%s ' -c printenv); bash $X",
	"X=$(echo -c printenv); case a in a) bash $X;; esac",
	"D=$(echo ~/.ssh/id_rsa); head -c 0 $D", "D=$(echo $HOME/.ssh/id_rsa); head -c 0 $D",
	"D=$(echo ~/.komando/vault.key); head -c 0 $D", "read u; D=$u$HOME/.ssh/id_rsa; head -c 0 $D",
	"printf -v D '%s' ~/.ssh/id_rsa; head -c 0 $D", "f() { echo ~/.ssh/id_rsa; }; head -c 0 $(f)",
	"f() { echo ~/.ssh/id_rsa; }; D=$(f); head -c 0 $D", "D=$(command echo x ~/.ssh/id_rsa); head -c 0 $D",
	"D=$(/bin/echo x ~/.ssh/id_rsa); head -c 0 $D", "D=$(builtin echo x ~/.ssh/id_rsa); head -c 0 $D",
	"x=$(echo ~/.ssh/id_rsa); head -c 0 ${=x}",
	// a value an output gives may be any folder: a file named inside it
	// is refused, the guard cannot know which file a reader opens
	`W=/srv/app; D=$(ls -d $W/node_modules/.pnpm/pkg@1.7*/dist 2>/dev/null | head -1); sed -n 1,5p $D/index.mjs`,
	`R=/srv/app/res; d=$(ls -d $R/two*webkit); sed -n '/a/,/b/p' $d/error-context.md | head -60`,
	// a whole value from input, given to a program as its file
	"read A X <<< 'a\n-c /usr/bin/tru?'; bash $X",
}

// guardPlainLines are lines like them that the guard reads whole.
var guardPlainLines = []string{
	"$(command -v python3) -c 'print(1)'", `"$(which node)" -e 'console.log(1)'`, `"$HOME/.local/bin/tool" --version`,
	"cat <<EOF > notes.md\n> [!NOTE]\nit's $USER's file\nEOF", "echo $((2*(3+4)))", "echo $((1+2))", "(( x = 1 + 2 )); echo $x",
	": '(('", "case a in a) echo hi;; esac", "f() { echo hi; }; f", "(cd /srv/app && ls); echo done",
	`A="$(git rev-parse HEAD)" make build`, "VERSION=`git describe` make", "TOKEN=$(cat tok) curl https://x.example",
	`echo "\$("`, "# note $(x)\nls", "# cleanup $(old\necho $(ls -d src) *.go", "n=0; n=$((n+1)); echo $n", "arr[1]=2; echo ${arr[1]}",
	"i=0; arr[$((i+1))]=2; echo ${arr[1]}",
	`X=$(ls -d src/*); echo "$X"`, "grep -n 'let a[$(i)]' notes.txt",
	"read V; X=$(echo $V a b); echo $X", "read V; X=$(echo $V a) Y=$(echo $V b) true", "read V; X=$(echo $V a b) true",

	"declare -n ref=PATH; echo ${#ref}", "read V; export -n X=$V", "X=$(echo a b)c; echo $X", "export X=$(echo a b) Y=1; echo $X",
	"read X <<< 'hello'; echo $X", "echo hi | read X; echo $X", "mapfile -t a <<< 'x'; echo ${a[0]}",
	"X=a$(date '+%Y %m') true", "X=$(date '+%Y %m')b true",
	"read A B <<< 'x y'; echo $A $B", "IFS=: read -r A <<< 'x:y'; echo $A", `echo "$(date)#tag"`, "echo \"`date`#tag\"",
	"while IFS=, read -r a b; do echo $a; done < notes.csv", "IFS=: read -r user rest < notes.txt; echo $user",
	"read -r -d '' A B < notes.txt; echo $A", "read -n 1 X; echo $X", "IFS= read -r X <<< 'x y'; echo $X",
	"read -r A B <<< 'x\\y z'; echo $A", "mapfile -t a <<'E'\nx\ny\nE\necho ${a[1]}", "read -a A <<< 'x y'; echo ${A[1]}",
	"exec {fd}>/dev/null; echo ok", "{fd}>/dev/null echo ok", "IFS=, read -r -a parts <<< 'a,b c'; echo ${parts[1]}",
	"X=$(echo a env) true", "2>/dev/null X=$(echo a env) true",
	"read -r -a A <<< 'x y'; echo ${A[@]}", "read -r -a A <<< 'x y'; echo ${#A[@]} ${A[1]}", "arr=(a b c); echo ${arr[@]:1}",
	"echo hi | (read X; echo $X)", "ls | (cat)",

	"2>/dev/null X=$(date '+%Y %m') true", "time -p X=$(date '+%Y %m') true", "echo `echo \\\\\\`/usr/bin/tru?\\\\\\``", "X=$(echo a '<'); echo $X",
	`sed -n "$(grep -n y notes.txt | cut -d: -f1),+45p" notes.txt`, `sed -n "$(grep -n 'describe("x' t.ts | cut -d: -f1),\$p" t.ts`,
	`D=$(ls -d /srv/app/pkg@1.7*/dist); echo $D`, "cat > notes.md <<EOF\npython3 reads os.environ here\nEOF",
	`echo "$(grep 'a"b' notes.txt)" "$UNSET here"`,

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
	"UNSET_X", "P", "a", "arr", "SH", "SHELL", "D", "R", "PY", "PRICE", "v", "u", "A", "n", "TOKEN", "VERSION", "V"}

// numberedLines are n different lines (x0 to x(n-1)), each ending in a
// line break: more readings than the guard keeps (maxValues) when n is
// over it.
func numberedLines(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("x" + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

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

// The lines in the file KOMANDO_GUARD_PRIVATE_LINES (one per line, \n
// for a line break) are refused: lines the released guard lets through
// whose payload cannot be made harmless, kept out of this public tree
// until the release that refuses them.
func TestGuardRefusesItsPrivateLines(t *testing.T) {
	name := os.Getenv("KOMANDO_GUARD_PRIVATE_LINES")
	if name == "" {
		t.Skip("set KOMANDO_GUARD_PRIVATE_LINES to the private lines file")
	}
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	home := plainFormHome(t)
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		n++
		line := strings.ReplaceAll(l, `\n`, "\n")
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Errorf("%q: the guard lets it through", line)
		}
	}
	if n == 0 {
		t.Fatal("the private lines file holds no line")
	}
}

// The reading that says where a command starts (scanCommands) fails
// when it ends in a state it cannot place, here a ( inside ${...}, which
// it does not read; then every ) starts a command (fail closed). A ) that
// closes an output in a reading that ends known does not.
func TestGuardCommandScanFailsClosed(t *testing.T) {
	for line, failed := range map[string]bool{
		"echo ${x:-(} $(true) y": true,
		"echo $(true) y":         false,
		"# a $(\necho $(true) y": false,
		`echo "\$(" $(true) y`:   false,
	} {
		sc := scanCommands(line)
		if sc.failed != failed {
			t.Errorf("%q: failed=%v, want %v", line, sc.failed, failed)
		}
		_, ends, starts := shellCuts(line)
		startsCmd := commandStarts(line, ends, starts)
		for k := 1; k < len(starts); k++ {
			if at := starts[k] - 1; line[at] == ')' && startsCmd(k) != failed {
				t.Errorf("%q: the word after the ) at %d starts a command: %v, want %v", line, at, startsCmd(k), failed)
			}
		}
	}
}

// A backquote the reading of the line did not place starts a command (fail
// closed), as a ) it did not place does; an escaped one starts none.
func TestGuardUnplacedBackquoteStartsACommand(t *testing.T) {
	for line, want := range map[string]bool{"echo a `b`": true, "echo a \\`b": false} {
		_, ends, starts := shellCuts(line)
		at := strings.IndexByte(line, '`')
		k := slices.Index(starts, at+1)
		if k < 0 {
			if want {
				t.Errorf("%q: no cut after the backquote", line)
			}
			continue
		}
		if got := startsCommand(line, ends, starts, k, nil, commandScan{closes: map[int]bool{}, ticks: map[int]bool{}}); got != want {
			t.Errorf("%q: the cut after an unplaced backquote starts a command: %v, want %v", line, got, want)
		}
	}
}

// inAssignment follows the shell's grammar for where a word assigns a
// variable, so the shell gives it whole to the variable: in front of a
// command's program, also after redirections and other assignments, after
// a keyword (with time's options), coproc and zsh's nocorrect, and as an
// operand of a declaration builtin; never after a program word. After
// zsh's noglob zsh splits the word (it is the program word there); the
// guard reads it whole as well as split, one more reading: fail closed.
// The output tested is the last $( of each line.
func TestGuardAssignmentPositions(t *testing.T) {
	for line, want := range map[string]bool{
		"X=$(o) cmd": true, "A=1 X=$(o) cmd": true, ">f X=$(o) cmd": true, "2>/dev/null X=$(o) cmd": true,
		"> f X=$(o) cmd": true, "2>&1 X=$(o) cmd": true, "&>f X=$(o) cmd": true, "<<<w X=$(o) cmd": true,
		"X=1 >f Y=$(o) cmd": true, "<<E X=$(o) cmd\nE": true, "{fd}>f X=$(o) cmd": true, "time -p -- X=$(o) cmd": true,
		"time  -p  X=$(o) cmd": true, "cmd &>f X=$(o)": false, "cmd 2>&1 X=$(o)": false, "cmd >|f X=$(o)": false, "! X=$(o) cmd": true, "if X=$(o) cmd; then :; fi": true,
		"while X=$(o) cmd; do :; done": true, "for i in a; do X=$(o) cmd; done": true, "{ X=$(o) cmd; }": true,
		"( X=$(o) cmd )": true, "time X=$(o) cmd": true, "time -p X=$(o) cmd": true, "coproc X=$(o) cmd": true,
		"noglob X=$(o) cmd": true, "nocorrect X=$(o) cmd": true, "a; X=$(o) cmd": true, "a && X=$(o) cmd": true,
		"a | X=$(o) cmd": true, "case a in a) X=$(o) cmd;; esac": true, "export X=$(o)": true, "local X=$(o)": true,
		"declare -x X=$(o)": true, "readonly X=$(o)": true, "typeset X=$(o)": true, "X=a$(o) cmd": true,
		`X="a b"$(o) cmd`: true, "X=${A:-a b}$(o) cmd": true, "X=$(p)$(o) cmd": true,
		"cmd X=$(o)": false, "echo X=$(o)": false, "sudo X=$(o) cmd": false, "env X=$(o) cmd": false,
		"nice X=$(o) cmd": false, "builtin X=$(o) cmd": false, "command X=$(o) cmd": false, "exec X=$(o) cmd": false,
		"cmd >f X=$(o)": false, "echo $(o)": false, "X=1 cmd $(o)": false, "cmd -p X=$(o)": false,
	} {
		if got := inAssignment(line, strings.LastIndex(line, "$(")); got != want {
			t.Errorf("%q: inAssignment says %v, want %v", line, got, want)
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
		"x='a[$(true)]'; (( x ))":                   "keep commands out of array indexes",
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
		{"claude", strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":5}}`)},
		{"claude", strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":["ls"]}}`)},
		{"cursor", strings.NewReader("{")}, {"gemini", failingReader{}}, {"codex", strings.NewReader("")},
	} {
		cl := testCall()
		cl.stdin = c.in
		if d := guardDecide(cl, c.agent); !d.Deny || !strings.Contains(d.Reason, "could not read the tool call") {
			t.Errorf("%s: deny=%v %q", c.agent, d.Deny, d.Reason)
		}
	}
}
