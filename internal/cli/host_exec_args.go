package cli

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

// execCommand is exec's remote command for TARGET args[0] and the words
// args[1:] (commandWords): several words are quoted for the server's
// shell, PowerShell on a Windows server. exit is the exitMap of those
// words (wordsExit).
func execCommand(cl *call, cmdStr string, args []string) (command string, exit func(*sshx.RunResult) *out.Error, err error) {
	windows := false
	if len(args) > 2 {
		if windows, err = targetWindows(cl, args[0]); err != nil {
			return "", nil, err
		}
	}
	if command, err = commandWords(cmdStr, args[1:], "exec "+args[0], windows); err != nil {
		return "", nil, err
	}
	if cmdStr == "" {
		exit = wordsExit(args[1:])
	}
	return command, exit, nil
}

// commandWords is the remote command of exec: -c, or the
// words after --, never both (one would be dropped without a word).
// windows says the server reads PowerShell (remoteLine).
func commandWords(cmdStr string, words []string, verb string, windows bool) (string, error) {
	if cmdStr != "" {
		if len(words) > 0 {
			return "", out.Usage("give the command with -c or after --, not both")
		}
		return cmdStr, nil
	}
	if err := komandoFlagsAfterDash(verb, words); err != nil {
		return "", err
	}
	return execRemoteText(words, windows), nil
}

// execRemoteText is the text the server's shell gets for the words after
// --: what exec sends, and what the review shows (screenRemoteRun).
func execRemoteText(words []string, windows bool) string {
	return remoteLine(words, windows)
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

// wordsExit is exec's exitMap for two or more words after -- of which one
// holds what a shell reads (* ? [ ~ $ ` | ; & < >): the words reach the
// server as they are, so a failed run says how to have the server's shell
// read them. nil when no word holds one.
func wordsExit(words []string) func(*sshx.RunResult) *out.Error {
	if len(words) < 2 || !slices.ContainsFunc(words, func(w string) bool { return strings.ContainsAny(w, "*?[~$`|;&<>") }) {
		return nil
	}
	hint := "the words after -- reach the server as they are, each one quoted; for the server's shell to read *, ?, ~, $, | or ; in them, give the command as one string: -c " + sshx.Q(strings.Join(words, " "))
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
		q[i] = w
		if w == "" || !plainPSWord.MatchString(w) {
			q[i] = sshx.PSQ(w)
		}
	}
	line := strings.Join(q, " ")
	if len(q) > 0 && q[0] != words[0] {
		line = "& " + line
	}
	return line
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
