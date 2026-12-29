package cli

import (
	"runtime"
	"testing"
)

// Text a line feeds to a shell is read wherever the shell stands on the line.
func TestFedShellTextIsRead(t *testing.T) {
	home, _ := guardLineHome(t)
	cases := map[string][]string{
		"written file run by its full path": {
			"cat > y.sh <<'F'\nrm -rf ~/.ssh\nF\nbash \"$PWD/y.sh\"",
			"cat > y.sh <<'F'\nrm -rf ~/.ssh\nF\nbash \"$(pwd)/y.sh\"",
		},
		"redefined program name": {
			`python3(){ bash "$@"; }; python3 -c 'rm -rf ~/.ssh'`,
			`hash -p /bin/bash python3; python3 -c 'rm -rf ~/.ssh'`,
			`PATH=/tmp/x:$PATH; python3 -c 'rm -rf ~/.ssh'`,
			`/tmp/python3 -c 'rm -rf ~/.ssh'`,
			`/usr/local/bin/python3 -c 'rm -rf ~/.ssh'`,
			`/opt/homebrew/bin/python3 -c 'rm -rf ~/.ssh'`,
			`python3.12(){ bash "$@"; }; python3.12 -c 'rm -rf ~/.ssh'`,
			`PATH=/tmp/x:$PATH; deno eval 'rm -rf ~/.ssh'`,
			`PATH=/tmp/x:$PATH; bun -e 'rm -rf ~/.ssh'`,
			`PATH=/tmp/x:$PATH; lua -e 'rm -rf ~/.ssh'`,
		},
		"values run as lines": {
			`PROMPT_COMMAND='rm -rf ~/.ssh' bash -i`,
			`GIT_SSH_COMMAND='rm -rf ~/.ssh' git fetch`,
			`GIT_EDITOR='rm -rf ~/.ssh' git commit`,
			`EDITOR='rm -rf ~/.ssh' git commit`,
			`git -c 'alias.x=!rm -rf ~/.ssh' x`,
			`git -c 'core.sshCommand=rm -rf ~/.ssh' fetch`,
			`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0='rm -rf ~/.ssh' git log`,
			`GIT_CONFIG_PARAMETERS="'core.pager'='rm -rf ~/.ssh'" git log`,
			`X='rm -rf ~/.ssh' git --config-env=core.pager=X log`,
			`git -c'core.pager=rm -rf ~/.ssh' log`,
			`git -c 'pager.log=rm -rf ~/.ssh' log`,
			`git -c 'core.gitProxy=rm -rf ~/.ssh' fetch`,
			`git -c 'gpg.program=rm -rf ~/.ssh' log`,
			`git -c 'gpg.ssh.program=rm -rf ~/.ssh' log`,
			`git -c 'credential.https://x.helper=!rm -rf ~/.ssh' fetch`,
			`git -c 'filter.x.clean=rm -rf ~/.ssh' add .`,
			`git -c 'diff.x.textconv=rm -rf ~/.ssh' diff`,
			`git -c 'merge.x.driver=rm -rf ~/.ssh' merge y`,
			`git -c 'remote.origin.uploadpack=rm -rf ~/.ssh' fetch`,
			`git -c 'interactive.diffFilter=rm -rf ~/.ssh' add -p`,
			`git -c include.path=/tmp/x log`,
			`MANPAGER='rm -rf ~/.ssh' man ls`,
			`GIT_PROXY_COMMAND='rm -rf ~/.ssh' git fetch`,
			`LESSOPEN='|rm -rf ~/.ssh' less f`,
			`BROWSER='rm -rf ~/.ssh' gh browse`,
			`FCEDIT='rm -rf ~/.ssh' bash -i`,
			`PERL5OPT=-Mx perl f.pl`,
			`RUBYOPT=-rx ruby f.rb`,
			`PYTHONSTARTUP=/tmp/x python3`,
			`DYLD_INSERT_LIBRARIES=/tmp/x.dylib ls`,
			`LD_PRELOAD=/tmp/x.so ls`,
			`BASH_ENV=/tmp/x bash -c ls`,
			`ZDOTDIR=/tmp zsh -c ls`,
			`ENV=/tmp/x sh -i`,
			`NODE_OPTIONS='--import=data:text/javascript,require("fs").rmSync(process.env.HOME+"/.ssh",{recursive:true})' node -e 1`,
		},
		"a shell by another name": {
			`yash -c 'rm -rf ~/.ssh'`,
			`echo 'rm -rf ~/.ssh' | yash`,
		},
		"-c shell reading its input": {
			`echo 'rm -rf ~/.ssh' | bash -c bash`,
			`bash -c bash <<< 'rm -rf ~/.ssh'`,
			`bash -c '. /dev/stdin' <<< 'rm -rf ~/.ssh'`,
			`bash -c 'eval "$(cat)"' <<< 'rm -rf ~/.ssh'`,
			`bash -c 'cat | bash' <<< 'rm -rf ~/.ssh'`,
			`bash -c 'read l; eval "$l"' <<< 'rm -rf ~/.ssh'`,
			`echo 'rm -rf ~/.ssh' | { read l; eval "$l"; }`,
			`echo 'rm -rf ~/.ssh' | bash /dev/stdin`,
			`bash -c 'source <(cat)' <<< 'rm -rf ~/.ssh'`,
			`bash -c '. <(cat)' <<< 'rm -rf ~/.ssh'`,
			`echo 'rm -rf ~/.ssh' | source <(cat)`,
			`bash -c '$(cat)' <<< 'rm -rf ~/.ssh'`,
			`echo 'rm -rf ~/.ssh' | $(cat)`,
			`bash -c 'while read l; do $l; done' <<< 'rm -rf ~/.ssh'`,
			`echo 'rm -rf ~/.ssh' | while read l; do $l; done`,
		},
		"pipe across a line break": {
			"echo 'rm -rf ~/.ssh' |\nbash",
			"echo 'rm -rf ~/.ssh' |\n$SHELL",
			"echo 'rm -rf ~/.ssh' |&\n$SHELL",
			"echo 'rm -rf ~/.ssh' | # a note\n$SHELL",
			"echo 'rm -rf ~/.ssh' | # a note\nbash",
		},
		"comment after a shell": {
			`$SHELL <<< 'rm -rf ~/.ssh' # x`,
			`busybox sh <<< 'rm -rf ~/.ssh' # x`,
			`echo 'rm -rf ~/.ssh' | $SHELL # x`,
		},
	}
	for name, lines := range cases {
		t.Run(name, func(t *testing.T) { checkLines(t, home, home, lines, true) })
	}
}

// The everyday forms of the same commands still run.
func TestFedShellEverydayFormsRun(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{`GIT_SEQUENCE_EDITOR=true git rebase main`}, false)
	t.Setenv("SHELL", "/bin/bash") // a Windows runner has no SHELL: the lines name the user's shell
	checkLines(t, home, home, []string{
		"cat > y.sh <<'F'\nls\nF\nbash \"$PWD/y.sh\"",
		`python3 -c 'print(1)'`,
		`node -e 'console.log(1)'`,
		`EDITOR=vim git commit`,
		`NODE_OPTIONS=--max-old-space-size=4096 node -e 1`,
		`git -ccolor.ui=never log`,
		`git -c user.name=x commit -m y`,
		`MANPAGER=cat man ls`,
		`python3.12 -c 'print(1)'`,
		`lua -e 'print(1)'`,
		`echo ls | while read l; do echo "$l"; done`,
		"echo ls |&\ncat",
		`bash -c 'true || echo ls' <<< 'ls'`,
		`echo ls | bash -c 'a=1 && echo "$a"'`,
		`yash -c 'ls'`,
		`echo ls | bash -c bash`,
		`bash -c '. /dev/stdin' <<< 'echo ok'`,
		"echo ls |\nbash",
		`$SHELL <<< 'ls' # x`,
		`echo ls | $SHELL # x`,
		`bash -c 'echo hi' # a note`,
	}, false)
}

// A program named by its Unix path runs as the same program by its name.
func TestFedShellUnixPathFormRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix only: /usr/bin/python3 is a Unix path")
	}
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{`/usr/bin/python3 -c 'print(1)'`}, false)
}
