package policy

import "testing"

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in shell_text.go and
// shell_text_programs.go. Each test says what the mutated reader would have
// let through, refused by mistake, or crashed on.

// A redirect with no file after it is read without a crash.
func TestRedirectWithoutAFileIsRead(t *testing.T) {
	for _, cmd := range []string{"uptime >", "bash <<<", "cat <", "uptime 2>&1 >"} {
		if ids := hitIDs(cmd); len(ids) != 0 {
			t.Errorf("%q hits %v, want none", cmd, ids)
		}
	}
}

// What a $( ) prints is what the last command of each pipeline prints: a
// command piped on prints into the pipe, an empty command after a ; prints
// nothing, and a group prints as one.
func TestSubstitutionPrintsWhatTheLastCommandPrints(t *testing.T) {
	checkPairs(t, []casePair{
		{`bash <<< "$(echo 'rm /srv/app/x' | echo ok)"`, `bash <<< "$(echo ok | echo 'rm /srv/app/x')"`, "rm-files"},
		{"", `bash <<< "$(echo 'rm /srv/app/x';)"`, "rm-files"},
		{"", `bash <<< "$(echo ok; (echo 'rm /srv/app/x'))"`, "rm-files"},
		{"", `bash <<< "$(echo ok; { echo 'rm /srv/app/x'; })"`, "rm-files"},
	})
}

// printf: a conversion with no argument left prints nothing, and only %b
// reads \n in its argument.
func TestPrintfConversionsReadTheirArguments(t *testing.T) {
	for _, cmd := range []string{"printf '%s' | sh", "printf 'uptime %s\\n' | sh", "printf 'uptime %' a | sh"} {
		if ids := hitIDs(cmd); len(ids) != 0 {
			t.Errorf("%q hits %v, want none", cmd, ids)
		}
	}
	checkPairs(t, []casePair{
		{`printf '%s' 'uptime\nrm /srv/app/x' | sh`, `printf '%b' 'uptime\nrm /srv/app/x' | sh`, "rm-files"},
	})
}

// A -c text that is not a $( ) is the script, whatever arguments follow it.
func TestShellScriptIsTheTextAfterDashC(t *testing.T) {
	checkPairs(t, []casePair{
		{"sh -c uptime _ $(echo a)", "sh -c 'rm /srv/app/x' _ $(echo a)", "rm-files"},
	})
}

// A shell run with -- takes the file after it, here the output of a <( ).
func TestShellFileAfterTheEndOfOptions(t *testing.T) {
	checkPairs(t, []casePair{
		{"bash -- <(echo uptime)", "bash -- <(echo 'rm /srv/app/x')", "rm-files"},
	})
}

// What xargs reads is handed to a shell only when the command it runs is a
// shell.
func TestXargsInputIsRunOnlyByAShell(t *testing.T) {
	checkPairs(t, []casePair{
		{"echo 'rm /srv/app/x' | xargs echo", "echo 'rm /srv/app/x' | xargs sh -c", "rm-files"},
	})
}

// trap TEXT SIGNALS runs TEXT; trap with one word, an option or nothing runs none.
func TestTrapRunsItsTextForSignals(t *testing.T) {
	checkPairs(t, []casePair{
		{"trap 'rm /srv/app/x'", "trap 'rm /srv/app/x' EXIT", "rm-files"},
		{"trap -- 'rm /srv/app/x'", "trap -- 'rm /srv/app/x' EXIT", "rm-files"},
	})
	for _, cmd := range []string{"trap", "trap -p", "trap -l"} {
		if ids := hitIDs(cmd); len(ids) != 0 {
			t.Errorf("%q hits %v, want none", cmd, ids)
		}
	}
}

// A program that runs text, given options and no command, runs nothing,
// and the reader does not fail on it.
func TestProgramsWithoutACommandRunNothing(t *testing.T) {
	for _, cmd := range []string{"env", "env A=1", "env -i", "flock", "flock -n", "watch", "watch -n 5", "script", "script -q"} {
		if ids := hitIDs(cmd); len(ids) != 0 {
			t.Errorf("%q hits %v, want none", cmd, ids)
		}
	}
}

// ssh runs the words after the host, also when -- comes before the host;
// with no host it runs nothing, whatever it is given as input.
func TestSshHostIsFoundBeforeTheWords(t *testing.T) {
	checkPairs(t, []casePair{
		{"ssh -- h uptime", "ssh -- h 'rm /srv/app/x'", "rm-files"},
	})
	for _, cmd := range []string{"echo 'rm /srv/app/x' | ssh", "echo 'rm /srv/app/x' | ssh -v"} {
		if ids := hitIDs(cmd); len(ids) != 0 {
			t.Errorf("%q hits %v, want none", cmd, ids)
		}
	}
}

// sudo -s or -i with no command runs a shell on its input: the long
// options that take a value, the ones that do not, and a letter group read
// letter by letter.
func TestSudoShellOptionReading(t *testing.T) {
	checkPairs(t, []casePair{
		{"sudo --user app -s <<< uptime", "sudo --user app -s <<< 'rm /srv/app/x'", "rm-files"},
		{"sudo --preserve-env -s <<< uptime", "sudo --preserve-env -s <<< 'rm /srv/app/x'", "rm-files"},
		{"sudo -Es <<< uptime", "sudo -Es <<< 'rm /srv/app/x'", "rm-files"},
		{"sudo -uapp -s <<< uptime", "sudo -uapp -s <<< 'rm /srv/app/x'", "rm-files"},
	})
}
