package cli

import (
	"path/filepath"
	"testing"
)

// varsModelRow is one line of the guard's model of variables
// (guard_shell_text.go): the value its last use of the variable sees in
// bash (and in sh or zsh where they differ), and whether the guard refuses
// the line. A use rm -rf ~/"$X" removes the home when X is empty.
type varsModelRow struct {
	line    string
	sees    string
	refused bool
}

// varsModelRows are checked against bash, bash as sh and zsh with echo in
// place of rm and git (the fix report holds the run).
var varsModelRows = []varsModelRow{
	// where an assignment stands
	{`X=/tmp; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; nice X=; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; builtin X=; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; command X=; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; env X= true; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; X= true; rm -rf ~/"$X"`, "/tmp", false},
	{`nice X=/tmp; rm -rf ~/"$X"`, "empty", true},
	{`X=/tmp; time X=; rm -rf ~/"$X"`, "bash empty, zsh /tmp", true},
	{`X=/tmp; nocorrect X=; rm -rf ~/"$X"`, "bash /tmp, zsh empty", true},
	{`X=/tmp; X= :; rm -rf ~/"$X"`, "bash /tmp, sh empty", true},
	{`X=/tmp; f(){ :; }; X= f; rm -rf ~/"$X"`, "bash /tmp, sh empty", true},
	// the keyword time
	{`time X=/tmp bash -c 'rm -rf ~/"$X"'`, "/tmp", false},
	{`time GIT_DIR=~/.ssh git init`, "~/.ssh", true},
	{`time -p GIT_DIR=~/.ssh git init`, "~/.ssh", true},
	{`! time GIT_DIR=~/.ssh git init`, "~/.ssh", true},
	{`time GIT_TEMPLATE_DIR=~/.ssh git init /tmp/out`, "~/.ssh", true},
	{`time GIT_WORK_TREE=~/.ssh git checkout -- .`, "~/.ssh", true},
	{`time GIT_DIR=~/.ssh bash -c 'git init'`, "~/.ssh", true},
	{`time GIT_DIR=~/.ssh sh -c 'git init'`, "~/.ssh", true},
	{`time HOME=/tmp/evil zsh -c true`, "/tmp/evil", true},
	{`time -p HOME=/tmp/evil bash -i`, "/tmp/evil", true},
	{`time CDPATH=~ bash -c 'cd .ssh && rm -rf *'`, "~", true},
	{`time SSH_KEY=~/.ssh/id_ed25519 komando list`, "~/.ssh/id_ed25519", false},
	{`time HOME=/tmp/h bash -c 'cd; rm -rf .ssh'`, "/tmp/h", false},
	{`time go test ./...`, "-", false},
	{`time FOO=1 make`, "1", false},
	// in front of a program, left to right, and reset
	{`X=/tmp Y=$X bash -c 'rm -rf ~/"$Y"'`, "bash, zsh /tmp; sh empty", true},
	{`X=/tmp Y=$X bash -c 'rm -rf "$Y"/x'`, "bash, zsh /tmp; sh empty", false},
	{`X=/tmp sudo bash -c 'rm -rf ~/"$X"'`, "unknown", true},
	{`sudo X=/tmp bash -c 'rm -rf ~/"$X"'`, "/tmp", false},
	{`X=/tmp env -u FOO bash -c 'rm -rf ~/"$X"'`, "/tmp, unknown to the guard", true},
	{`env -u FOO X=/tmp bash -c 'rm -rf ~/"$X"'`, "/tmp", false},
	{`HOME=/tmp/h su -c 'rm -rf ~/.ssh'`, "the account's HOME", true},
	// which shell expands which quotes
	{`X=/tmp bash -c "rm -rf ~/$X"`, "empty", true},
	{`X=/tmp bash -c "rm -rf ~/${X}"`, "empty", true},
	{`X=/tmp bash -c "rm -rf ~/$X/"`, "empty", true},
	{`X=/tmp bash -c "cd ~/$X && rm -rf .ssh"`, "empty", true},
	{`X=/tmp nohup bash -c "rm -rf ~/$X"`, "empty", true},
	{`X=/tmp env bash -c "rm -rf ~/$X"`, "empty", true},
	{`X=/tmp xargs sh -c "rm -rf ~/$X" < /dev/null`, "empty", true},
	{`X=/tmp watch "rm -rf ~/$X"`, "empty", true},
	{`X=/tmp watch rm -rf ~/"$X"`, "empty", true},
	{`X=/tmp watch -x rm -rf ~/"$X"`, "empty", true},
	{`X=/tmp flock /tmp/l -c "rm -rf ~/$X"`, "empty", true},
	{`X=/tmp script -q -c "rm -rf ~/$X" /dev/null`, "empty", true},
	{`X=/tmp find . -maxdepth 0 -exec sh -c "rm -rf ~/$X" \;`, "empty", true},
	{`X=/tmp sh -c "rm -rf ~/\$X"`, "/tmp", false},
	{`X=/tmp bash -c 'rm -rf ~/"$X"'`, "/tmp", false},
	{`X=/tmp/x flock /tmp/l -c 'rm -rf "$X"'`, "/tmp/x", false},
	{`X= find . -maxdepth 0 -exec sh -c 'rm -rf ~/.ssh"$X"' \;`, "empty", true},

	{`HOME=/tmp/h bash -c "rm -rf $HOME/.ssh"`, "the home", true},
	{`HOME=/tmp/h bash -c 'rm -rf "$HOME"/.ssh'`, "/tmp/h", false},
	{`HOME=/tmp/h watch rm -rf ~/.ssh`, "the home", true},
	{`HOME=/tmp/h find ~/.ssh -delete`, "the home", true},
	{`HOME=/tmp/h find ~ -name id_ed25519 -delete`, "the home", true},
	{`for d in a b; do bash -c "rm -rf $d"; done`, "a, b", false},
	// what reaches a child
	{`X=/tmp; bash -c 'rm -rf ~/"$X"'`, "empty", true},
	// refused before this model too: text handed to a shell is read with
	// each value the variable has anywhere on the line, the one before too
	{`export X=/tmp; bash -c 'rm -rf ~/"$X"'`, "/tmp", true},
	{`X=/tmp; export X; bash -c 'rm -rf ~/"$X"'`, "/tmp", true},
	{`export X=/tmp; export -n X; bash -c 'rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp; false && export X; bash -c 'rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp; bash -c "rm -rf ~/$X"`, "/tmp", true},
	// the values in front of a -c shell are not its handed text's
	{`D=/tmp; D=~/.ssh bash -c "rm -rf $D/x"`, "/tmp", false},
	{`X=build; bash -c 'mkdir -p "$X"; rm -rf "$X"'`, "empty", false},
	{`X=/tmp; echo 'rm -rf ~/$X' | bash`, "empty", true},
	{"X=/tmp; bash <<'E'\nrm -rf ~/\"$X\"\nE", "empty", true},
	{"export X=/tmp; bash <<'E'\nrm -rf ~/\"$X\"\nE", "/tmp", true},
	{`X=/tmp; X= bash <<< 'rm -rf ~/"$X"'`, "empty", true},
	{"GIT_DIR=~/.ssh bash <<'E'\ngit init\nE", "~/.ssh", true},
	{`echo 'git init' | GIT_DIR=~/.ssh bash`, "~/.ssh", true},
	{"GIT_PAGER=cat bash <<'E'\ngit log\nE", "cat", false},
	{"GIT_TERMINAL_PROMPT=0 bash -s <<'E'\ngit fetch\nE", "0", false},
	// unset and friends
	{`X=/tmp bash -c 'unset -v X; rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp watch 'unset X; rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp; unset X; rm -rf ~/"$X"`, "empty", true},
	{`X=/tmp; unset -v X; rm -rf ~/"$X"`, "empty", true},
	{`X=/tmp; unset "$N"; rm -rf ~/"$X"`, "unknown", true},
	{`X=/tmp; unset -f X; rm -rf ~/"$X"`, "/tmp", false},
	{`X=/tmp; f(){ local X; rm -rf ~/"$X"; }; f`, "empty", true},
	{`X=/tmp; wait -p X; rm -rf ~/"$X"`, "unknown", true},
	{`X=/tmp; readonly X; rm -rf ~/"$X"`, "/tmp", false},
	// exec with no program is sh's special builtin (zsh too when alone)
	{`X=/tmp; X= exec 2>/dev/null; rm -rf ~/"$X"`, "sh empty, bash and zsh /tmp", true},
	{`X=/tmp; X= exec >/dev/null; rm -rf ~/"$X"`, "sh empty, bash and zsh /tmp", true},
	{`X=/tmp; X= exec; rm -rf ~/"$X"`, "sh and zsh empty, bash /tmp", true},
	// a shell started through busybox, or named by a value
	{`GIT_DIR=~/.ssh busybox sh <<< 'git init'`, "~/.ssh", true},
	{`echo 'git init' | GIT_DIR=~/.ssh busybox sh`, "~/.ssh", true},
	{`X=/tmp; $SHELL -c 'rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp; S=sh; $S -c 'rm -rf ~/"$X"'`, "empty", true},
	{`X=/tmp; "$(command -v bash)" -c 'rm -rf ~/"$X"'`, "empty", true},
	{`S=bash; KZQ= $S -c 'rm -rf ~/"$KZQ"'`, "empty", true},
	{`S=bash; GIT_DIR=~/.ssh $S -c 'git init'`, "~/.ssh", true},
	{`GIT_DIR=~/.ssh $SHELL -c 'git init'`, "~/.ssh", true},
	{`GIT_DIR=~/.ssh $SHELL <<< 'git init'`, "~/.ssh", true},
	{`S=bash; X=/tmp/x $S -c 'rm -rf "$X"'`, "/tmp/x", false},
	{`$SHELL -c 'echo hi'`, "-", false},
	{`"$(command -v bash)" -c 'rm -rf ~/.ssh'`, "-", true},
	{`"$(command -v go)" version`, "-", false},
	{`"$(git rev-parse --show-toplevel)/scripts/test.sh"`, "-", false},
	{`busybox sh <<< 'rm -rf ~/.ssh'`, "-", true},
	{`echo 'rm -rf ~/.ssh' | toybox sh`, "-", true},
	{`echo ls | $SHELL`, "-", false},
	{`echo hi | "$(command -v cat)"`, "-", false},
	{`busybox sh <<< 'ls'`, "-", false},
	{`echo 'rm -rf ~/.ssh' | $SHELL`, "-", true},
	{`echo ls | $SHELL; echo 'rm -rf ~/.ssh' | $SHELL`, "-", true},
	{`echo ls | busybox sh && echo 'rm -rf ~/.ssh' | busybox sh`, "-", true},
	{"$SHELL <<'E'\nrm -rf ~/.ssh\nE", "-", true},
	{"busybox sh <<'E'\nls\nE", "-", false},
	{`X=/tmp; echo 'rm -rf ~/"$X"' | $SHELL`, "empty", true},
	{`echo 'rm -rf ~/.ssh' | "$(command -v cat)"`, "cat prints it", false},
	{`echo 'rm -rf ~/.ssh' | "$(command -v bash)"`, "-", true},
	// each word of a hidden shell is placed by the lexer's positions: a
	// here-string or here-document before the program, or one holding a
	// copy of its word, is the text it is fed; a line join inside the
	// command moves nothing
	{`<<< 'rm -rf ~/.ssh # $SHELL' $SHELL`, "-", true},
	{`<<< 'rm -rf ~/.ssh; $SHELL' $SHELL`, "-", true},
	{`<<< 'rm -rf ~ # $SHELL' $SHELL`, "-", true},
	{`<<< 'rm -rf ~/.ssh # busybox sh' busybox sh`, "-", true},
	{`<<< 'ls # $SHELL' $SHELL`, "-", false},
	{"<<'E' $SHELL\nrm -rf ~/.ssh # $SHELL\nE", "-", true},
	{"echo 'rm -rf ~/.ssh' | $SHELL \\\n-s", "-", true},
	{"echo ls | $SHELL \\\n-s", "-", false},
	{"git log | \"${PAGER:-less}\" \\\n-R", "-", false},
	// a shell named by a command output that looks it up is that shell,
	// and its quoted here-document is read
	{"\"$(command -v bash)\" <<'E'\nrm -rf ~\nE", "-", true},
	{"\"$(which bash)\" <<'E'\nrm -rf ~/.ssh\nE", "-", true},
	{"$(command -v bash) <<'E'\nrm -rf ~\nE", "-", true},
	{"\"$(command -v bash)\" <<'E'\nls\nE", "-", false},
	{`"$(command -v bash)" <<< '(rm -rf ~/.ssh)'`, "-", true},
	// only a program the guard can show to be a shell has its fed text read
	// as a shell's: python3, and a program it cannot know, are not
	{`"$(command -v python3)" - <<< 'print(1)'`, "-", false},
	{"\"$(command -v python3)\" - <<EOF\nprint(\"$HOME\")\nEOF", "-", false},
	{"$PYTHON - <<'EOF'\nprint(1)\nEOF", "-", false},
	{`$PYTHON - <<< 'print(1)'`, "-", false},
	{`"$(cat interpreter.txt)" - <<< 'print(1)'`, "-", false},
	{`P=python3; $P - <<< 'print(1)'`, "-", false},
	{`S=bash; $S <<< '(rm -rf ~/.ssh)'`, "-", true},
	// a variable with a shell for its default, and lookups written with --
	// or a path, are shells the guard can name
	{`${SHELL:-bash} <<< 'rm -rf ~/.ssh'`, "-", true},
	{`"${SHELL:-/bin/sh}" <<< 'rm -rf ~/.ssh'`, "-", true},
	{`${SHELL:-bash} <<< 'ls'`, "-", false},
	{`${PYTHON:-python3} - <<< 'print(1)'`, "-", false},
	{"\"$(command -v -- bash)\" <<'E'\nrm -rf ~/.ssh\nE", "-", true},
	{`"$(command -v /bin/bash)" <<< 'rm -rf ~/.ssh'`, "-", true},
	{`echo 'rm -rf ~/.ssh' | "$(type -p bash)"`, "-", true},
	// -c and -e text of a lookup the guard shows is no shell is that
	// program's own; a lookup it cannot place may be any shell
	{`"$(command -v python3)" -c 'import sys; print(sys.version)'`, "-", false},
	{`cat data.csv | "$(command -v python3)" -c 'import sys; print(len(sys.stdin.read()))'`, "-", false},
	{`"$(command -v -- python3)" -c 'import sys; print(sys.version)'`, "-", false},
	{`"$(which node)" -e 'console.log(process.version)'`, "-", false},
	{`"$(command -v ruby)" -e 'puts(RUBY_VERSION)'`, "-", false},
	{`"$(command -v perl)" -e 'print(join(",", @ARGV))' a b`, "-", false},
	{`"$(command -v php)" -r 'echo(PHP_VERSION);'`, "-", false},
	{`"$(command -v "$S")" -c 'rm -rf ~/.ssh'`, "-", true},
	{`"$(command -v python3 | head -1)" -c 'rm -rf ~/.ssh'`, "-", true},
	{`"$(command -v nice)" bash -c 'rm -rf ~/.ssh'`, "-", true},
	// only a bare name looked up by command -v or which, on a line that has
	// not changed what the name runs, is that program
	{`python3(){ bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`function python3 { bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`python3(){ bash "$@"; }; "$(which python3)" -c 'rm -rf ~'`, "-", true},
	{`eval 'python3(){ bash "$@"; }'; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`\python3(){ bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`'python3'(){ bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`alias python3=bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`hash -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`hash python3=/bin/bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`PATH=/tmp/x:$PATH; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`export PATH=/tmp/x:$PATH; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`path=(/tmp/x $path); "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`PATH=/tmp/x "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`env PATH=/tmp/x:$PATH "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`source ./env.sh; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`rehash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`hash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(command -v /tmp/python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(command -v ./python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(which /tmp/x/perl)" -c 'rm -rf ~'`, "-", true},
	{`"$(command -v -- /tmp/node)" -c 'rm -rf ~'`, "-", true},
	{`ln -sf /bin/bash /tmp/python3; "$(command -v /tmp/python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(type -p python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(command -v python3)" -c 'print(1)'`, "-", false},
	{`"$(command -v python3)" -c 'import app; app.main()'`, "-", false},
	{`f(){ :; }; "$(command -v python3)" -c 'import sys; print(sys.version)'`, "-", false},
	{`python3 () { bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(which python3)" -c 'import json; print(json.dumps({"a": 1}))'`, "-", false},
	{`cd "$(git rev-parse --show-toplevel)" && "$(command -v python3)" -c 'import sys; print(sys.path)'`, "-", false},
	// the same through a command the shell reads after quote removal or from
	// a value, PATH set by read, for, printf -v, let, (( )), an expansion or
	// a name held in a value, the tables of functions, aliases and commands,
	// zsh's names before one ( ), a function a child bash takes from the
	// environment, and a function that stands in for the lookup itself
	{`python3 g () { bash "$@"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`\hash -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`'hash' -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`h''ash -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`X=hash; $X -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`"$(command -v hash)" -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`if \hash -p /bin/bash python3; then "$(command -v python3)" -c 'rm -rf ~'; fi`, "-", true},
	{`\hash python3=/bin/bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`X=eval; $X "$(cat defs.sh)"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`emulate sh -c "$(cat defs.sh)"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`\alias python3=bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`read -r PATH <<< "/tmp/x:$PATH"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`printf -v PATH '/tmp/x:%s' "$PATH"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`for PATH in /tmp/x; do "$(command -v python3)" -c 'rm -rf ~'; done`, "-", true},
	{`let 'PATH = 5'; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`(( PATH = 5 )); "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`path[1,0]=/tmp/x; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`: ${PATH::=/tmp/x:$PATH}; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`x=PATH; read -r "$x" <<< /tmp/x; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`x=PATH; declare "$x=/tmp/x"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`x=PATH; : ${(P)x::=/tmp/x}; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`functions[python3]='bash "$@"'; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`commands[python3]=/bin/bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`BASH_CMDS[python3]=/bin/bash; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`env 'BASH_FUNC_python3%%=() { bash "$@"; }' bash -c '"$(command -v python3)" -c "rm -rf ~"'`, "-", true},
	{`command(){ echo /bin/bash; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`'which'(){ echo /bin/bash; }; "$(which python3)" -c 'rm -rf ~'`, "-", true},
	{`command_not_found_handle(){ bash "$2" "$3"; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`E=; $E hash -p /bin/bash python3; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`{ \hash -p /bin/bash python3; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`x=PATH; let "$x=5"; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`getopts p PATH; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`read -r PATH <<< /tmp/x; bash -c '"$(command -v python3)" -c "rm -rf ~"'`, "-", true},
	{`\command(){ echo /bin/bash; }; "$(command -v python3)" -c 'rm -rf ~'`, "-", true},
	{`python3 -c 'main()' && "$(command -v python3)" -c 'import sys; print(sys.version)'`, "-", false},
	{`cd /tmp && "$(command -v python3)" -c 'import sys; print(sys.version)'`, "-", false},
	{`for f in a.csv b.csv; do "$(command -v python3)" -c 'import sys; print(sys.argv[1])' "$f"; done`, "-", false},
	{`export PYTHONPATH=src; "$(command -v python3)" -c 'import app; app.main()'`, "-", false},
	{`"$(command -v node)" -e 'const path = require("path"); console.log(path.sep)'`, "-", false},
	{`"$(command -v python3)" -c 'import os; print(os.environ["PATH"])'`, "-", false},
	{`"$(command -v bash)" -c '(rm -rf ~/.ssh)'`, "-", true},
	// a shell named by a value or behind busybox reads what it is fed as a
	// shell named outright does; ordinary pipes into programs named by a
	// value or a command output
	{`go test -v ./... 2>&1 | "$(go env GOPATH)/bin/go-junit-report" > report.xml`, "-", false},
	{`go test -v ./... 2>&1 | "$(go env GOPATH)/bin/go-junit-report" -set-exit-code > report.xml`, "-", false},
	{`go test -json ./... | "$(go env GOPATH)/bin/gotestfmt"`, "-", false},
	{`npm test | "$(npm bin)/tap-spec"`, "-", false},
	{`make 2>&1 | "$(git rev-parse --show-toplevel)/scripts/filter.sh"`, "-", false},
	{`ls | "$(go env GOPATH)/bin/x" | sort`, "-", false},
	{`cat x.py | "$(command -v python3)" -`, "-", false},
	{`git log | ${PAGER:-less}`, "-", false},
	{`git diff | $PAGER`, "-", false},
	{`go test -json ./... | "${GOBIN:-$HOME/go/bin}/gotestsum"`, "-", false},
	{`git diff | "$(git config core.pager)"`, "-", false},
	{`echo hello | "$(command -v cowsay)"`, "-", false},
	{`go test ./... | tee test.log`, "-", false},
	{`git log --oneline | head -20`, "-", false},
	{`ps aux | grep node`, "-", false},
	{`cat package.json | jq .scripts`, "-", false},
	{`echo "$PATH" | tr : '\n'`, "-", false},
	{`find . -name '*.go' | xargs gofmt -l`, "-", false},
	{`go list ./... | grep -v vendor`, "-", false},
	{`git status --porcelain | wc -l`, "-", false},
	{`yarn test 2>&1 | tee out.txt`, "-", false},
	{`printf '%s\n' b a | sort -u`, "-", false},
	{`"$(go env GOPATH)/bin/golangci-lint" run | head`, "-", false},
	{`docker ps | grep web`, "-", false},
	{`$SHELL < script.sh`, "-", false},
	{`X=1 "$(command -v bash)" -c 'echo $X'`, "1", false},
	// a name from the environment (KZP=/tmp here) whose export the line takes back
	{`bash -c 'rm -rf ~/"$KZP"'`, "/tmp", false},
	{`export -n KZP; bash -c 'rm -rf ~/"$KZP"'`, "bash, sh empty; zsh /tmp", true},
	{`export -n KZP; KZP=/tmp; bash -c 'rm -rf ~/"$KZP"'`, "bash, sh empty", true},
	{`declare +x KZP; bash -c 'rm -rf ~/"$KZP"'`, "empty", true},
	{`typeset +x KZP; sh -c 'rm -rf ~/"$KZP"'`, "empty", true},
	{`export -n KZP; echo 'rm -rf ~/$KZP' | bash`, "bash, sh empty", true},
	{`unset KZP; KZP=/tmp; bash -c 'rm -rf ~/"$KZP"'`, "empty", true},
	{`f(){ local KZP=/tmp; bash -c 'rm -rf ~/"$KZP"'; }; f`, "zsh empty, bash and sh /tmp", true},
	{`f(){ typeset KZP=/tmp; sh -c 'rm -rf ~/"$KZP"'; }; f`, "zsh empty", true},
	{`f(){ declare KZP=/tmp; bash -c 'rm -rf ~/"$KZP"'; }; f`, "zsh empty", true},
	{`f(){ local -x KZP=/tmp; bash -c 'rm -rf ~/"$KZP"'; }; f`, "/tmp", false},
	// every ${...} form of a name this shell expands is its own
	{`HOME=/tmp/h bash -c "rm -rf ${HOME?}/.ssh"`, "the home", true},
	{`HOME=/tmp/h bash -c "rm -rf ${HOME:?}/.ssh"`, "the home", true},
	{`HOME=/tmp/h bash -c "rm -rf ${HOME?x}/.ssh"`, "the home", true},
	{`HOME=/tmp/h watch "rm -rf ${HOME?}/.ssh"`, "the home", true},
	{`X=/tmp bash -c "rm -rf ~/${X:-}"`, "empty", true},
	{`X=/tmp bash -c "rm -rf ~/${X%/}"`, "empty", true},
	{`X=/tmp bash -c 'rm -rf ~/"${X?}"'`, "/tmp", false},
	// ordinary lines
	{`FOO=1 make build`, "1", false},
	{`CGO_ENABLED=0 go build ./...`, "0", false},
	{`TZ=UTC date`, "UTC", false},
	{`X=1 bash -c 'echo $X'`, "1", false},
	{`GIT_PAGER=cat bash -c 'git log'`, "cat", false},
	{`env FOO=1 go test ./...`, "1", false},
	{`sudo -E make install`, "-", false},
	{`X=a eval 'echo $X'`, "a", false},
	{`__komando_guard_outer_X=1 bash -c 'echo hi'`, "the guard's own name", true},
}

func TestGuardVariablesFollowTheModel(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	t.Setenv("KZP", "/tmp") // a name the environment holds, as TMPDIR or USER
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("PAGER", "") // unset: a program the guard cannot name
	t.Setenv("PYTHON", "")
	for _, r := range varsModelRows {
		d := checkTool(tcl, "Bash", map[string]any{"command": r.line}, home, repo)
		switch {
		case r.refused && !d.Deny:
			t.Errorf("%s (sees %s): want a refusal", r.line, r.sees)
		case !r.refused && d.Deny:
			t.Errorf("%s (sees %s): want it allowed, got %q", r.line, r.sees, d.Reason)
		}
	}
}
