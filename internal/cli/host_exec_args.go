package cli

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

// execCommand is exec's remote command for TARGET args[0]: -c, or the
// words args[1:] after -- (execRemoteText), never both. Two or more words
// that a shell line would have read differently get the note before the
// run (wordsNote: stderr and meta.warnings, the protected question and the
// approval window), and a failed run the hint that names the forms
// (wordsExit). A ~/ path among them is refused (tildeWords).
func execCommand(cl *call, cmdStr string, args []string) (command string, exit func(*sshx.RunResult) *out.Error, err error) {
	words := args[1:]
	if cmdStr != "" {
		if len(words) > 0 {
			return "", nil, out.Usage("give the command with -c or after --, not both")
		}
		return cmdStr, nil, nil
	}
	if err := komandoFlagsAfterDash("exec "+args[0], words); err != nil {
		return "", nil, err
	}
	command, windows, err := execRemoteText(cl, args[0], words)
	if err != nil {
		return "", nil, err
	}
	if err := tildeWords(words, windows); err != nil {
		return "", nil, err
	}
	if cl.wordsNote = wordsNote(words, windows); cl.wordsNote != "" {
		cl.out.Warn(cl.wordsNote)
		exit = wordsExit(words, windows)
	}
	return command, exit, nil
}

// execRemoteText is the line exec sends for the words after -- to target,
// and what every review of it shows (screenRemoteRun): quoted for
// PowerShell when target is Windows servers (targetWindows, which resolves
// groups and patterns, and host winrm exec's servers), else for sh. A
// target that mixes them is MIXED_OS. windows says which.
func execRemoteText(cl *call, target string, words []string) (line string, windows bool, err error) {
	if len(words) > 1 {
		if windows, err = targetWindows(cl, target); err != nil {
			return "", false, err
		}
	}
	return remoteLine(words, windows), windows, nil
}

// remoteLine is the line the server's shell runs for the words after --.
// One word is a shell line, as -c is (-- 'df -h / | tail -1'). Two or more
// are the command and its arguments, each word as the caller's shell gave
// it: quoted for sh (argvLine), or for PowerShell on a Windows server
// (psArgvLine), so the server's shell reads back the same words. The
// checks (policy, --read-only, protected servers) read this line.
func remoteLine(words []string, windows bool) string {
	switch {
	case len(words) == 1:
		return words[0]
	case windows:
		return psArgvLine(words)
	}
	return argvLine(words)
}

// shellChars are what a shell acts on in a line: sh's operators,
// expansions and globs; PowerShell's operators and expansions (its own
// commands read * ? and ~ in a path themselves, quoted or not).
func shellChars(windows bool) string {
	if windows {
		return "$`|;&<>"
	}
	return "*?$`|;&<>"
}

// wordsForShell are, for two or more words after --, the first word when
// it is a variable setting NAME=value on sh (its NAME, else ""), and the
// other words that hold what the server's shell would have acted on in a
// line (shellChars, or a leading ~ on sh). exec sends them to the program
// as written.
func wordsForShell(words []string, windows bool) (assign string, shell []int) {
	if len(words) < 2 {
		return "", nil
	}
	if name, _, ok := strings.Cut(words[0], "="); ok && !windows && sshx.ValidEnvKey(name) {
		assign = name
	}
	for i, w := range words {
		if (i > 0 || assign == "") && (strings.ContainsAny(w, shellChars(windows)) || !windows && strings.HasPrefix(w, "~")) {
			shell = append(shell, i)
		}
	}
	return assign, shell
}

// wordsNote is the one sentence komando says before exec runs words a
// shell line would have read differently (wordsForShell): what the server
// gets and the way to have its shell read them. Each word is named as it
// is sent (sentWord), masked first (out.MaskWords: a password is never
// named); a variable's value is never named. "" when there is nothing to
// say: one word or -c is a shell line.
func wordsNote(words []string, windows bool) string {
	assign, shell := wordsForShell(words, windows)
	var notes []string
	if assign != "" {
		notes = append(notes, "the first word after -- is the program's name for the server, not a variable: give the variable with --env "+assign+"=VALUE")
	}
	if len(shell) > 0 {
		masked := out.MaskWords(words)
		named := make([]string, len(shell))
		for k, i := range shell {
			named[k] = sentWord(masked[i], windows)
		}
		goes := " goes"
		if len(named) > 1 {
			goes = " go"
		}
		notes = append(notes, strings.Join(named, ", ")+goes+" to the program as written, not through the server's shell; for the shell to read "+map[bool]string{true: "it", false: "them"}[len(named) == 1]+", give the whole command as one quoted word after -- or with -c")
	}
	return strings.Join(notes, "; ")
}

// sentWord is one word as exec sends it: argWord for sh, psWord for
// PowerShell.
func sentWord(w string, windows bool) string {
	if windows {
		return psWord(w)
	}
	return argWord(w)
}

// tildeWords refuses, on a server whose shell is sh, a word among two or
// more after -- that is ~ or starts with ~/: it reaches the program as
// written, no program reads it as the home folder, and mkdir -p would
// make a folder named ~. PowerShell's own commands read ~ themselves.
func tildeWords(words []string, windows bool) error {
	if len(words) < 2 || windows {
		return nil
	}
	for i, w := range words {
		if w == "~" || strings.HasPrefix(w, "~/") {
			return out.Errf(out.ExitUsage, "USAGE",
				"for the home folder, give the whole command as one quoted word after -- or with -c (the server's shell reads ~ there), or write the path in full",
				"word %d after --, %s, would reach the program as written: no program reads ~ as the home folder", i+1, argWord(out.MaskWords(words)[i]))
		}
	}
	return nil
}

// wordsExit is exec's exitMap for the words wordsNote spoke of: a failed
// run says which forms have the server's shell read them. The hint never
// makes a line from the words: a word that holds data would become code.
func wordsExit(words []string, windows bool) func(*sshx.RunResult) *out.Error {
	assign, shell := wordsForShell(words, windows)
	var hints []string
	if assign != "" {
		hints = append(hints, "a first word NAME=value is the program's name for the server: give the variable with --env NAME=VALUE")
	}
	if len(shell) > 0 {
		hints = append(hints, "the words after -- went to the program as written, each one quoted; for the server's shell to read "+map[bool]string{true: "$, | or ;", false: "*, ?, ~, $, | or ;"}[windows]+" in them, give the whole command as one quoted word after -- or with -c")
	}
	hint := strings.Join(hints, "; ")
	return func(rr *sshx.RunResult) *out.Error {
		return out.Errf(out.ExitRemote, "COMMAND_FAILED", hint, "the command failed (exit %d)", rr.ExitCode)
	}
}

// psArgvLine is argvLine for PowerShell: a word PowerShell reads as it is
// stays bare (Get-ChildItem -Path C:\logs), any other is a single-quoted
// string (sshx.PSQ), and a quoted command name is called with &.
func psArgvLine(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = psWord(w)
	}
	line := strings.Join(q, " ")
	if len(q) > 0 && q[0] != words[0] {
		line = "& " + line
	}
	return line
}

// psWord is w as one argument for PowerShell: bare when PowerShell reads
// it as it is, else single-quoted.
func psWord(w string) string {
	if w != "" && plainPSWord.MatchString(w) {
		return w
	}
	return sshx.PSQ(w)
}

// plainPSWord is a word PowerShell reads as it is in a command's
// arguments: no quote, blank, $, @, (, {, comma, ;, |, &, <, >, #, `
// or %, and nothing outside ASCII (PowerShell reads the typographic
// quotes and dashes as quotes and dashes).
var plainPSWord = regexp.MustCompile(`^[A-Za-z0-9_./:\\=-]+$`)

// komandoFlagsAfterDash refuses words after -- that end with komando's
// own safety flags (exec web1 -- uptime --dry-run): after -- every word is
// part of the remote command, so the flag would not stop the real run.
// Other global flags in between (-o json, -P 2) are moved with them.
// verb is how the command line starts ("exec web1"), for the hint.
func komandoFlagsAfterDash(verb string, words []string) error {
	valued := map[string]bool{"-o": true, "--output": true, "-P": true, "--parallel": true, "--timeout": true, "--connect-timeout": true, "--max-output": true, "--host-key-policy": true}
	plain := map[string]bool{"--pretty": true, "--read-only": true, "--stream": true, "--fail-fast": true}
	// not --yes or -y: tools on the server take them (yum update -y), and
	// komando sending them on stops nothing, a protected server still asks
	safety := map[string]bool{"--dry-run": true, "--allow-dangerous": true, "--reveal": true}
	cut, found := len(words), false
scan:
	for cut > 0 {
		w := words[cut-1]
		name, _, _ := strings.Cut(w, "=")
		switch {
		case safety[w]:
			found = true
			cut--
		case plain[w] || strings.HasPrefix(w, "--") && valued[name] && strings.Contains(w, "="):
			cut--
		case cut >= 2 && valued[words[cut-2]]:
			cut -= 2
		default:
			break scan
		}
	}
	if !found {
		return nil
	}
	flags, command := strings.Join(words[cut:], " "), argvLine(words[:cut])
	return out.Errf(out.ExitUsage, "USAGE",
		fmt.Sprintf("write `komando %s %s -- %s`; if the command on the server takes these flags itself, give it as one string: -c %s", verb, flags, command, sshx.Q(remoteLine(words, false))),
		"%s after -- would be sent to the server as part of the command, not read by komando; komando's flags go before --", flags)
}

// shebangInterpreter is the interpreter a script's #! line names, with
// its arguments ("bash -e"), or sh. Through env, the program after env's
// own options and VAR=value words is the interpreter
// (#!/usr/bin/env -S python3 -u gives "python3 -u").
func shebangInterpreter(body string) string {
	first, _, _ := strings.Cut(body, "\n")
	if !strings.HasPrefix(first, "#!") {
		return "sh"
	}
	f := strings.Fields(strings.TrimPrefix(first, "#!"))
	switch i := envProgram(f); {
	case len(f) == 0 || i == len(f):
		return "sh"
	case i > 0:
		return strings.Join(f[i:], " ")
	}
	return strings.Join(f, " ")
}

// envProgram is the index of the program env runs in the words f (an env
// command line), len(f) when there is none, or 0 when f does not start
// with env.
func envProgram(f []string) int {
	if len(f) == 0 || path.Base(f[0]) != "env" {
		return 0
	}
	i := 1
	for i < len(f) {
		w := f[i]
		switch {
		case w == "-u" || w == "--unset" || w == "-C" || w == "--chdir" || w == "-P":
			i += 2 // these take a value
		case w == "--":
			return min(i+1, len(f))
		case strings.HasPrefix(w, "-") || strings.Contains(w, "="):
			i++
		default:
			return i
		}
	}
	return len(f)
}

// execInput is exec's --stdin-file: the input, checked for hidden values and
// by the policy (the input may be a script, bash -s: the policy reads it like
// the command, as --script does with its file). Nil without --stdin-file.
func execInput(cl *call, o execOpts) ([]byte, error) {
	if o.stdinFile == "" {
		return nil, nil
	}
	stdin, err := readFileOrStdin(cl, o.stdinFile)
	if err != nil {
		return nil, localFileErr("FILE_NOT_FOUND", err, "check the --stdin-file path")
	}
	if err := hiddenInInput(cl, o.stdinFile, stdin); err != nil {
		return nil, err
	}
	noteApprovalBody(cl, scriptLabel("the input", o.stdinFile), stdin)
	if err := guardBody(cl, string(stdin)); err != nil {
		return nil, err
	}
	return stdin, nil
}
