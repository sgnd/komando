package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// env -S TEXT and env --split-string=TEXT run the words of TEXT: the guard
// reads them split (envSplitWords). Some of these lines are also refused by
// another reading of the text, so the words are checked on their own.
func TestGuardEnvSplitWordsSplitsOnlyEnvsOwnOptions(t *testing.T) {
	cases := []struct {
		name     string
		in, want []string
	}{
		{"-S text", []string{"env", "-S", "zsh -c id", "x"}, []string{"env", "zsh", "-c", "id", "x"}},
		{"--split-string text", []string{"env", "--split-string", "zsh -c id", "x"}, []string{"env", "zsh", "-c", "id", "x"}},
		{"--split-string=text", []string{"env", "--split-string=zsh -c id", "x"}, []string{"env", "zsh", "-c", "id", "x"}},
		// the options of env end at the first word that is not one: a -S after
		// NAME=value or after the program belongs to that program
		{"-S of the program", []string{"env", "FOO=1", "zsh", "-S", "x"}, []string{"env", "FOO=1", "zsh", "-S", "x"}},
		{"NAME=value then program", []string{"env", "FOO=1", "zsh"}, []string{"env", "FOO=1", "zsh"}},
		{"program only", []string{"env", "zsh", "-c", "id"}, []string{"env", "zsh", "-c", "id"}},
	}
	for _, c := range cases {
		if got := envSplitWords(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s: envSplitWords(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// -S still splits after another env option, and the shell it names is read.
func TestGuardEnvSplitWordsAfterAnotherOption(t *testing.T) {
	got := envSplitWords([]string{"env", "-i", "-S", "zsh -c id"})
	if !slices.Contains(got, "zsh") || slices.Contains(got, "zsh -c id") {
		t.Errorf("env -i -S 'zsh -c id' is read as %q, want the shell zsh among the words", got)
	}
}

// A -S after the program is the program's own: zsh -S is no env -S, so the
// shell stays on the line and HOME moved in front of it is refused.
func TestGuardHomeMovedBeforeShellAfterEnvAssignment(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{"HOME=/tmp/x env FOO=1 zsh -S x", "HOME=/tmp/x env zsh -S x"}, startFilesHint)
}

// An env's -S inside a cluster of short flags (-vS, -S'text') reads its
// text as env's own words: a change to the agent variables there is refused.
func TestGuardAgentVarsInEnvSplitCluster(t *testing.T) {
	for _, line := range []string{
		"env -S '-u CLAUDECODE komando list'",
		"env -vS '-u CLAUDECODE komando list'",
		"env -S'-i komando list'",
	} {
		if d := checkAgentVars(shellWords(line), 0); !d.Deny {
			t.Errorf("%s: want a refusal of the changed agent variables", line)
		}
	}
}

// A shell that runs komando after HOME moved on the same line is refused
// with the reason about komando's data folder, for komando named by a path
// (./komando, a full path) too, which the word-by-word reading of
// komandoRunWord does not find.
func TestGuardHomeMovedBeforeKomandoByPath(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{
		"HOME=/tmp/x; ./komando list",
		"export HOME=/tmp/x; ./komando list",
		"export HOME=/tmp/x; /usr/local/bin/komando list",
		"export HOME=/tmp/x; " + filepath.ToSlash(filepath.Join(home, "bin", "komando")) + " list",
	}, "would move its data folder")
}

// realHome reads a relative HOME against the folder the guard's call is in,
// never against the folder the guard process happens to be in: HOME=. is the
// home folder only by the process's folder, and that proves nothing.
func TestGuardHomeRelativeIsNotTheRealHome(t *testing.T) {
	home, _ := guardLineHome(t)
	t.Chdir(home)
	for _, line := range []string{"HOME=. zsh -c id", "HOME=./ zsh", "HOME=../ zsh -c id"} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, startFilesHint) {
			t.Errorf("%s: want the start-files refusal, got deny=%v %q", line, d.Deny, d.Reason)
		}
	}
	checkLines(t, home, home, []string{"HOME=" + filepath.ToSlash(home) + " zsh -c id", "HOME=~ zsh -c id"}, false)
}

// A shell started with no -c and no script reads its commands from its
// input: it is interactive, whatever other flags it has (-x, +x); -c and a
// script file make it not.
func TestGuardInteractiveShellFlags(t *testing.T) {
	for args, want := range map[string]bool{
		"-x":        true,
		"+x":        true,
		"-c id":     false,
		"-xc id":    false,
		"script.sh": false,
		"-i":        true,
	} {
		if got := interactiveShell(strings.Fields(args)); got != want {
			t.Errorf("interactiveShell(%q) = %v, want %v", args, got, want)
		}
	}
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"HOME=/tmp/x sh -x",
		"HOME=/tmp/x bash -x",
		"ENV=/tmp/e.sh sh -x",
		"ENV=/tmp/e.sh sh +x",
	}, true)
	checkLines(t, home, home, []string{
		"ENV=/tmp/e.sh sh -c id",
		"ENV=/tmp/e.sh sh script.sh",
	}, false)
}

// A login shell reads HOME's start files even with -c, wherever the flag
// stands among the options before the script: -x, +x and the like in front
// of it do not end the search. A flag after a script file is the script's.
func TestGuardLoginFlagAfterOtherShellOptions(t *testing.T) {
	for args, want := range map[string]bool{
		"-x -l -c id":  true,
		"+x -l":        true,
		"-c":           false,
		"script.sh -l": false,
	} {
		if got := readsHomeStartFiles("bash", strings.Fields(args)); got != want {
			t.Errorf("readsHomeStartFiles(bash, %q) = %v, want %v", args, got, want)
		}
	}
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"HOME=/tmp/x bash -x -l -c id",
		"HOME=/tmp/x bash +x -l -c id",
	}, true)
	checkLines(t, home, home, []string{"HOME=/tmp/x bash script.sh -l"}, false)
}

// env's other options that take a value (-C DIR, -a NAME, -P PATH) are not
// split strings: the text after them is not run as words, and the agent
// variables changed later on the same env line are still found.
func TestGuardAgentVarsAfterEnvValueOption(t *testing.T) {
	for _, line := range []string{
		"env -C /tmp -u CLAUDECODE komando list",
		"env -a name -u CLAUDECODE komando list",
		"env -P /usr/bin -u CLAUDECODE komando list",
		"env -C /tmp -i komando list",
	} {
		if d := checkAgentVars(shellWords(line), 0); !d.Deny {
			t.Errorf("%s: want a refusal of the changed agent variables", line)
		}
	}
	for _, line := range []string{"env -C /tmp komando list", "env -a name komando list"} {
		if d := checkAgentVars(shellWords(line), 0); d.Deny {
			t.Errorf("%s: want it allowed, got %q", line, d.Reason)
		}
	}
}
