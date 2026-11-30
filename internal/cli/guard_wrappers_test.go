package cli

import (
	"slices"
	"strings"
	"testing"
)

// A shell's -c script is found however its options come: in a cluster
// (-ec, -lc), after an option that takes a value (-o pipefail, --rcfile
// FILE), and after --. Without -c the first operand is a script file, which
// runs no text of the line.
func TestGuardWrapperShellScript(t *testing.T) {
	for _, c := range []struct {
		rule string
		args []string
		want string
	}{
		{"-c gives the next operand", []string{"-c", "T"}, "T"},
		{"-c in a cluster", []string{"-ec", "T"}, "T"},
		{"-c last in a cluster", []string{"-lc", "T"}, "T"},
		{"+c is no -c", []string{"+c", "T"}, ""},
		{"-o takes the next word", []string{"-o", "pipefail", "-c", "T"}, "T"},
		{"+O takes the next word", []string{"+O", "extglob", "-c", "T"}, "T"},
		{"--rcfile takes the next word", []string{"--rcfile", "-c", "s.sh"}, ""},
		{"a long option takes none", []string{"--norc", "-c", "T"}, "T"},
		{"-- ends the options after -c", []string{"-c", "--", "T"}, "T"},
		{"-- without -c gives no text", []string{"--", "T"}, ""},
		{"-- last after -c gives no text", []string{"-c", "--"}, ""},
		{"a script file runs no text", []string{"s.sh", "-c", "T"}, ""},
		{"-c alone gives no text", []string{"-c"}, ""},
	} {
		if got := shellScript(c.args); got != c.want {
			t.Errorf("%s: shellScript(%q) = %q, want %q", c.rule, c.args, got, c.want)
		}
	}
}

// The shell line a program runs: watch's words after its options, the -c
// or --command text of script, su, runuser and flock, and BSD script's
// FILE COMMAND.
func TestGuardWrapperCommandScript(t *testing.T) {
	for _, c := range []struct {
		rule, base string
		args       []string
		want       string
	}{
		{"script FILE COMMAND", "script", []string{"/tmp/log", "cat", "x"}, `"cat" "x"`},
		{"script's options before FILE", "script", []string{"-q", "/tmp/log", "cat", "x"}, `"cat" "x"`},
		{"script FILE alone", "script", []string{"/tmp/log"}, ""},
		{"script with options only", "script", []string{"-q"}, ""},
		{"script -c TEXT FILE", "script", []string{"-c", "T", "/tmp/log"}, "T"},
		{"script --command=TEXT", "script", []string{"--command=T", "/tmp/log"}, "T"},
		{"watch -n N COMMAND", "watch", []string{"-n", "1", "cat", "x"}, "cat x"},
		{"watch -- COMMAND", "watch", []string{"--", "-x", "y"}, "-x y"},
		{"watch's flags", "watch", []string{"-d", "cat", "x"}, "cat x"},
		{"watch alone", "watch", []string{"-d"}, ""},
		{"su USER -c TEXT", "su", []string{"root", "-c", "T"}, "T"},
		{"su --command TEXT", "su", []string{"--command", "T"}, "T"},
		{"su USER", "su", []string{"root"}, ""},
	} {
		if got := commandScript(c.base, c.args); got != c.want {
			t.Errorf("%s: commandScript(%s, %q) = %q, want %q", c.rule, c.base, c.args, got, c.want)
		}
	}
}

// A wrapper's option word: the option in it that takes a value, the value
// it holds, whether the next word is the value, and whether the guard
// knows every option in it.
func TestGuardWrapperOption(t *testing.T) {
	type res struct {
		name, value string
		next, known bool
	}
	for _, c := range []struct {
		rule, wrapper, w string
		want             res
	}{
		{"- ends the options", "sudo", "-", res{"", "", false, true}},
		{"-- ends the options", "env", "--", res{"", "", false, true}},
		{"nice -5 is a flag", "nice", "-5", res{"", "", false, true}},
		{"-5 is unknown to sudo", "sudo", "-5", res{"", "", false, false}},
		{"a short value option", "nice", "-n", res{"-n", "", true, true}},
		{"a short value glued", "sudo", "-uapp", res{"-u", "app", false, true}},
		{"a flag then a value option", "sudo", "-Eu", res{"-u", "", true, true}},
		{"an unknown short option", "sudo", "-Z", res{"", "", false, false}},
		{"a long value option with =", "env", "--chdir=/x", res{"--chdir", "/x", false, true}},
		{"a long value option", "env", "--chdir", res{"--chdir", "", true, true}},
		{"an unknown long option with =", "env", "--foo=1", res{"", "", false, true}},
		{"an unknown long option", "env", "--foo", res{"", "", false, false}},
	} {
		n, v, next, known := wrapperOption(c.wrapper, c.w)
		if got := (res{n, v, next, known}); got != c.want {
			t.Errorf("%s: wrapperOption(%s, %s) = %+v, want %+v", c.rule, c.wrapper, c.w, got, c.want)
		}
	}
}

// An option the guard does not know may still move the program to another
// folder: the start of --chdir, or a cluster holding its letter.
func TestGuardWrapperMayChdir(t *testing.T) {
	for _, c := range []struct {
		rule, wrapper, w string
		known, want      bool
	}{
		{"the start of --chdir", "env", "--ch", true, true},
		{"--chdir itself is read as one", "env", "--chdir", true, false},
		{"an unknown cluster with C", "env", "-iC", false, true},
		{"a known cluster", "env", "-iC", true, false},
		{"an unknown long option holding C", "env", "--xC", false, false},
		{"an unknown cluster with sudo's D", "sudo", "-xD", false, true},
		{"an unknown cluster without the letter", "env", "-x", false, false},
	} {
		if got := mayChdir(c.wrapper, c.w, c.known); got != c.want {
			t.Errorf("%s: mayChdir(%s, %s, %v) = %v, want %v", c.rule, c.wrapper, c.w, c.known, got, c.want)
		}
	}
}

// The program a simple command runs, after keywords, wrappers and their
// options; the options the guard does not know are listed.
func TestGuardWrapperProgram(t *testing.T) {
	for _, c := range []struct {
		rule    string
		words   []string
		want    string
		unknown []int
	}{
		{"function NAME defines, runs nothing", []string{"function", "f"}, "", nil},
		{"sudo -u USER", []string{"sudo", "-u", "app", "rm", "x"}, "rm", nil},
		{"timeout DURATION", []string{"timeout", "5", "rm"}, "rm", nil},
		{"nice -5", []string{"nice", "-5", "rm"}, "rm", nil},
		{"env --", []string{"env", "--", "rm"}, "rm", nil},
		{"sudo's unknown option", []string{"sudo", "-Z", "rm"}, "rm", []int{1}},
	} {
		r := readWrappers(c.words, nil)
		got := ""
		if r.at >= 0 {
			got = c.words[r.at]
		}
		if got != c.want || !slices.Equal(r.unknown, c.unknown) {
			t.Errorf("%s: readWrappers(%q) = %q %v, want %q %v", c.rule, c.words, got, r.unknown, c.want, c.unknown)
		}
	}
}

// Each other way a wrapper's unknown option may read joins its value to
// it with =; a command with none reads one way.
func TestGuardWrapperReadings(t *testing.T) {
	for _, c := range []struct {
		rule, seg string
		want      []string
	}{
		{"no unknown option", "echo a > /tmp/x", []string{"echo a > /tmp/x"}},
		{"an unknown option may take the next word", "sudo -Z rm x", []string{"sudo -Z rm x", "sudo -Z=rm x"}},
	} {
		got, ok := wrapperReadings(c.seg)
		if !ok || !slices.Equal(got, c.want) {
			t.Errorf("%s: wrapperReadings(%q) = %q %v, want %q", c.rule, c.seg, got, ok, c.want)
		}
	}
}

// Programs a value may run share one run when they are given the same
// words, each base once; a value that runs nothing gives no run.
func TestGuardWrapperValueRuns(t *testing.T) {
	words, globs, bare := []string{"$p", "x"}, []bool{false, false}, []bool{true, false}
	for _, c := range []struct {
		rule  string
		progs []string
		want  string
	}{
		{"the same words share a run", []string{"echo", "cat"}, "[echo cat]:[x]"},
		{"each base once", []string{"echo", "echo"}, "[echo]:[x]"},
		{"other words, another run", []string{"echo", "cat -n"}, "[echo]:[x] [cat]:[-n x]"},
		{"an empty value is gone: the next word is the program", []string{""}, "[x]:[]"},
	} {
		var got []string
		for _, r := range valueRuns(c.progs, words, globs, bare, true, " \t\n") {
			got = append(got, "["+strings.Join(r.bases, " ")+"]:["+strings.Join(r.words, " ")+"]")
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: valueRuns(%q) = %q, want %q", c.rule, c.progs, got, c.want)
		}
	}
	if got := valueRuns([]string{""}, []string{"$p"}, []bool{false}, []bool{true}, true, " \t\n"); len(got) != 0 {
		t.Errorf("an empty value and no word after it runs nothing: %v", got)
	}
}

// A program the guard cannot name gets each word with a blank read as a
// shell line, every one of them and one level deeper; at the guard's depth
// it is refused. A word without a blank is no line.
func TestGuardWrapperUnnamedProgram(t *testing.T) {
	home, _ := guardLineHome(t)
	run := func(words ...string) programRun { return programRun{words: words, globs: make([]bool, len(words))} }
	for _, c := range []struct {
		rule  string
		r     programRun
		depth int
		deny  string
	}{
		{"a later text is read too", run("echo hi", "cat ~/.ssh/id_ed25519"), 0, "private key"},
		{"texts that read nothing", run("echo hi", "echo there"), 0, ""},
		{"a text at the guard's depth", run("echo hi"), guardDepth, "deeper than komando's guard reads"},
		{"a word without a blank", run("hi"), guardDepth, ""},
	} {
		_, d := checkValueProgram(tcl, anyProgram, c.r, nil, home, home, c.depth)
		if c.deny == "" && d.Deny || c.deny != "" && !strings.Contains(d.Reason, c.deny) {
			t.Errorf("%s: got deny=%v %q, want %q", c.rule, d.Deny, d.Reason, c.deny)
		}
	}
}

// Lines whose program is a value, a shell's -c script, or the command of
// script and watch: each is read, and refused when it reads a key.
func TestGuardWrapperLines(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`"$P" 'echo hi' 'cat ~/.ssh/id_ed25519'`,            // the second text of an unnamed program
		`$(printf sh) -c 'cat ~/.ssh/id_ed25519'`,           // a program from a command output
		"`printf sh` -c 'cat ~/.ssh/id_ed25519'",            // the same in backticks
		"for p in echo cat; do $p ~/.ssh/id_ed25519; done",  // the second program of a value
		"sh -c -- 'cat ~/.ssh/id_ed25519'",                  // -- after -c
		"sh -ec 'cat ~/.ssh/id_ed25519'",                    // -c in a cluster
		"bash -o pipefail -c 'cat ~/.ssh/id_ed25519'",       // an option with a value before -c
		"bash --rcfile /tmp/r -c 'cat ~/.ssh/id_ed25519'",   // a long option with a value
		"script /tmp/log cat ~/.ssh/id_ed25519",             // BSD script FILE COMMAND
		"script -q /tmp/log cat ~/.ssh/id_ed25519",          // its options first
		"script -c 'cat ~/.ssh/id_ed25519' /tmp/log",        // script -c
		"watch -n 1 cat ~/.ssh/id_ed25519",                  // watch's command
		"watch -- cat ~/.ssh/id_ed25519",                    // after --
		"watch -x sh -c 'cat ~/.ssh/id_ed25519'",            // -x runs the words, the text stays one word
		"watch -n 1 --exec bash -c 'cat ~/.ssh/id_ed25519'", // --exec after an option with a value
	}, true)
	checkLines(t, home, home, []string{
		`"$P" 'echo hi' 'echo there'`,
		`$(printf echo) hi`,
		"for p in echo printf; do $p hi; done",
		`echo "$X" 'cat ~/.ssh/id_ed25519'`, // echo's words are no lines
		"bash -c 'echo hi'",
		"watch -n 1 date",
	}, false)
}

// A program word with several values runs each: one that reads a key is
// refused though an earlier one (echo) reads nothing.
func TestGuardWrapperEveryValueProgram(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, c := range []struct {
		progs []string
		deny  bool
	}{
		{[]string{"echo", "cat"}, true},
		{[]string{"cat", "echo"}, true},
		{[]string{"echo", "printf"}, false},
	} {
		_, d := checkValuePrograms(tcl, "$p ~/.ssh/id_ed25519", lineVars{"p": c.progs}, home, home, 0)
		if d.Deny != c.deny {
			t.Errorf("$p as %q: deny=%v %q, want %v", c.progs, d.Deny, d.Reason, c.deny)
		}
	}
}
