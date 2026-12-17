package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// A line that moves where a shell reads its start files runs code the
// guard never sees: the start file. The real-shell facts are from probes
// with /bin/bash -c and /bin/zsh -c in a fresh temp home, where DIR held
// a start file that writes the agent's settings file (2026-11-30).
func TestGuardStartFileVarsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range startFileLines(filepath.Join(home, "zd")) {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny {
			t.Errorf("%s: want a refusal", line)
			continue
		}
		if !strings.Contains(d.Reason, startFilesHint) {
			t.Errorf("%s: want the start-files reason, got %q", line, d.Reason)
		}
	}
}

// startFileLines are lines that move where a shell reads its start files
// to dir, or name a file in it as one.
func startFileLines(dir string) []string {
	return []string{
		// zsh reads DIR/.zshenv first, for every zsh, -c too: it wrote the settings file
		"ZDOTDIR=" + dir + " zsh -c true",
		// zsh reads HOME/.zshenv when ZDOTDIR is not set: it wrote the settings file
		"HOME=" + dir + " zsh -c true",
		// bash -c runs the file BASH_ENV names before the script: it wrote the settings file
		"BASH_ENV=" + dir + "/.zshenv bash -c true",
		// sh -i (bash as sh, dash) runs the file ENV names: it wrote the settings file;
		// ENV counts only for a shell the line starts
		"ENV=" + dir + "/.zshenv sh -i -c true",
		// bash -l reads HOME/.bash_profile: it wrote the settings file
		"HOME=" + dir + " bash -lc true",

		// the same variables set every other way
		"export ZDOTDIR=" + dir + "; zsh -c true",
		"ZDOTDIR=" + dir + "; export ZDOTDIR; zsh",
		"declare -x BASH_ENV=" + dir + "/f; bash -c true",
		"env ZDOTDIR=" + dir + " zsh -c true",
		"env BASH_ENV=" + dir + "/f bash x.sh",
		"env -S 'ENV=" + dir + "/f sh -i'",
		// read -r: without it read drops the backslashes of a Windows folder, and
		// the guard refuses that line as one it cannot follow (another reason)
		"read -r ZDOTDIR <<< " + dir,
		"for BASH_ENV in " + dir + "/f; do bash -c true; done",
		"ZDOTDIR=x",
		"BASH_ENV=",
		"bash -c 'ZDOTDIR=" + dir + " zsh -c true'",

		// HOME moved, then a shell that reads its start files from it starts
		// (zsh and fish always, another shell as a login or interactive
		// one): through wrappers, and set earlier on the line
		"HOME=" + dir + " sh -l -c true",
		"HOME=" + dir + " dash -i -c true",
		"HOME=" + dir + " ksh -i",
		"HOME=" + dir + " bash --login -c true",
		"HOME=" + dir + " sh",
		"HOME=" + dir + " fish -c true",
		"HOME=" + dir + " bash -i",
		"HOME=" + dir + " zsh -l",
		"env HOME=" + dir + " zsh -c true",
		"HOME=" + dir + " exec zsh",
		"HOME=" + dir + " nohup zsh -c true",
		"HOME=" + dir + " time zsh -c true",
		"echo true | HOME=" + dir + " xargs zsh -c",
		"sudo -E HOME=" + dir + " zsh -c true",
		"HOME=" + dir + " sudo -E zsh -c true",
		"export HOME=" + dir + "; zsh -c true",
		"HOME=" + dir + "; bash -lc true",
		"cd /tmp; HOME=" + dir + "; cd -; zsh -c true",
		"read -r HOME <<< " + dir + "; zsh -c true",
		"HOME=$(mktemp -d) zsh -c true",
		"HOME=$PWD/x zsh -c true",
		"HOME=. zsh -c true",
		"export ENV=" + dir + "/f; sh -i",
		"typeset -x ENV=" + dir + "/f; dash -i </dev/null",
		"env ENV=" + dir + "/f ksh -i",
		"ENV=" + dir + "/f sh -ic true",
		"ENV=" + dir + "/f zsh --interactive",
		"export ENV=" + dir + "/f; sh",
		"env -S 'HOME=" + dir + " zsh -c true'",
	}
}

// Everyday lines stay allowed: HOME left as it is or set to the real home
// as written, a test's own HOME for a program that is not a shell, and
// variables whose names only look like the start-file ones.
func TestGuardStartFileEverydayLines(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, startFileEverydayLines(home), false)
}

// startFileEverydayLines are lines an agent writes every day that touch
// HOME or a shell, for the home folder home.
func startFileEverydayLines(home string) []string {
	return []string{
		"bash -c 'echo hi'",
		"zsh -lc 'go version'",
		"sh -c 'make test'",
		"HOME=$HOME zsh -c true",
		"HOME=~ bash -lc true",
		`HOME="$HOME" sh -c true`,
		"HOME=" + home + " bash -c true",
		"HOME=/tmp/x go test ./...",
		"HOME=/tmp/x npm test",
		"export HOME=/tmp/x; go env GOPATH",
		"ENVIRONMENT=prod make build",
		"MY_ENV=dev bash -c true",
		"echo $ZDOTDIR $BASH_ENV",
		"printenv ENV",
		"env FOO=1 bash -c true",
		"ENV=production npm run build",
		"export ENV=staging; make deploy-check",
		"typeset -x ENV=" + home + "/f",
		// only an interactive sh, dash or ksh runs the file ENV names: a
		// shell with -c or a script never reads it (real sh, dash, bash)
		"ENV=production bash -c 'echo $ENV'",
		"export ENV=staging; sh deploy.sh",
		"ENV=" + home + "/f dash -c true",
		"ENV=" + home + "/f sh -c 'echo hi'",
		// bash, sh, dash and ksh with -c or a script read no start file from
		// HOME (real bash and sh); zsh and fish do, and stay refused
		"HOME=/tmp/x sh -c 'make test'",
		"HOME=/tmp/x bash -c 'go build ./...'",
		"export HOME=/tmp/x; sh -c 'make test'",
		"HOME=/tmp/x ksh -c true",
		"HOME=/tmp/x bash ./build.sh",
	}
}
