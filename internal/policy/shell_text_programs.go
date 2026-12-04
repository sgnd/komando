package policy

import (
	"path"
	"slices"
	"strings"
)

// runText is the text the program of c, wrappers taken off one by one,
// runs: a shell's file or input, the file of source or ., and the text of
// env -S, ssh, flock -c, watch, script, at, trap, sudo -s, cmd /c,
// powershell -Command and Invoke-Expression. Only the program gets the
// command's input: a shell's name as an argument (grep sh) does not. A
// shell that xargs runs gets it as words, so it is read as its script.
func (c lineCommand) runText() []string {
	texts := c.runTextAs(true)
	for _, t := range c.runTextAs(false) { // main's reading too: it adds, never takes away
		if !slices.Contains(texts, t) {
			texts = append(texts, t)
		}
	}
	return texts
}

// runTextAs is runText, wrappers taken off with expansions (or as main
// takes them: unwrapOneAs).
func (c lineCommand) runTextAs(expansions bool) []string {
	args := wordTexts(c.words)
	for range wrapperLimit + 1 {
		for len(args) > 0 && isAssignment(args[0]) {
			args = args[1:]
		}
		if len(args) == 0 {
			return nil
		}
		name := strings.ToLower(path.Base(args[0]))
		if s, ok := c.programText(name, args[1:]); ok {
			return []string{s}
		}
		if at := len(c.words) - len(args); at >= 0 && c.words[at].Text == args[0] { // args is still a tail of the words
			switch {
			case shells[path.Base(args[0])]:
				return c.shellFeed(path.Base(args[0]), c.words[at+1:])
			case (args[0] == "source" || args[0] == ".") && len(args) > 1:
				return c.fileText(c.words[at+1])
			}
		}
		inner, _, wrapped := unwrapOneAs(args, expansions)
		if !wrapped {
			return nil
		}
		if len(inner) > 0 && inner[len(inner)-1] == xargsInput {
			if c.known && slices.ContainsFunc(inner, func(w string) bool { return shells[path.Base(w)] }) {
				return []string{c.input} // xargs hands it to the shell as words: sh -c runs the first
			}
			return nil // xargs reads the input itself
		}
		args = inner
	}
	return nil
}

// programText is the text the program name runs with the words args, as
// a command line; ok is false for any other program.
func (c lineCommand) programText(name string, args []string) (string, bool) {
	switch name {
	case "env":
		return envSplit(args)
	case "ssh":
		return sshText(args, c.input, c.known)
	case "flock":
		return flockText(args)
	case "watch":
		return watchText(args)
	case "script":
		return scriptText(args)
	case "at", "batch": // they run their input in sh later, unless -f names a file
		if !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "f") }) {
			return c.input, c.known
		}
	case "trap": // trap [--] TEXT SIGNALS runs TEXT when a signal comes
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) > 1 && !strings.HasPrefix(args[0], "-") {
			return args[0], true
		}
	case "sudo": // sudo -s or -i with no command runs a shell on its input
		if sudoShell(args) {
			return c.input, c.known
		}
	case "cmd", "cmd.exe":
		rest := cmdScript(args)
		return strings.Join(rest, " "), len(rest) > 0
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		for i, a := range args {
			if psParam(a, "file") {
				break // the words after -File are the script's
			}
			if psParam(a, "command") {
				return c.psText(args[i+1:])
			}
		}
	case "iex", "invoke-expression":
		if len(args) > 0 && psParam(args[0], "command") {
			args = args[1:]
		}
		return c.psText(args)
	}
	return "", false
}

// psText is the text PowerShell runs from the words args of -Command or
// Invoke-Expression: their words, or its input for - or none.
func (c lineCommand) psText(args []string) (string, bool) {
	if len(args) == 0 || len(args) == 1 && args[0] == "-" {
		return c.input, c.known
	}
	return strings.Join(args, " "), true
}

// psParam: a is the PowerShell parameter name, or a start of it (-c,
// -com), in any case.
func psParam(a, name string) bool {
	return len(a) > 1 && a[0] == '-' && strings.HasPrefix(name, strings.ToLower(a[1:]))
}

// optionGroup reads a group of short options (-iS, -p22, -uNAME): the
// first letter in valued takes a value, glued to it or the next word. has
// says that letter is want; next that its value is the next word.
func optionGroup(group, valued string, want byte) (value string, has, next bool) {
	for j := 1; j < len(group); j++ {
		if strings.IndexByte(valued, group[j]) < 0 {
			continue
		}
		rest := group[j+1:]
		return rest, group[j] == want, rest == ""
	}
	return "", false, false
}

// envSplit: env -S TEXT (-STEXT, --split-string=TEXT) splits TEXT into
// words and runs them, with env's words after it. The text is env with
// those words, so its settings and options come off as usual.
func envSplit(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		s, found := "", false
		switch {
		case a == "--":
			return "", false
		case a == "--split-string" && i+1 < len(args):
			s, found, i = args[i+1], true, i+1
		case strings.HasPrefix(a, "--split-string="):
			s, found = strings.TrimPrefix(a, "--split-string="), true
		case slices.Contains(wrappers["env"].long, a):
			i++
		case strings.HasPrefix(a, "--") || isAssignment(a):
		case len(a) > 1 && a[0] == '-':
			v, has, next := optionGroup(a, wrappers["env"].valued, 'S')
			if next && i+1 < len(args) {
				i++
				v = args[i]
			}
			s, found = v, has
		default:
			return "", false
		}
		if found {
			return "env " + s + " " + quoteWords(args[i+1:]), true
		}
	}
	return "", false
}

// quoteWords puts each word in single quotes, for a command line.
func quoteWords(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// sshValued are ssh's options that take a value.
const sshValued = "BbcDEeFIiJLlmOoPpQRSWw"

// sshText: ssh [OPTIONS] HOST [OPTIONS] WORDS runs WORDS, joined, in the
// server's shell, with ssh's input as its input; with no words, the
// server's shell runs ssh's input.
func sshText(args []string, input string, known bool) (string, bool) {
	words, host := sshOptions(args, true)
	if !host {
		return "", false
	}
	words, _ = sshOptions(words, false)
	switch {
	case len(words) == 0:
		return input, known
	case known:
		return strings.Join(words, " ") + " <<< " + quoteWords([]string{input}), true
	}
	return strings.Join(words, " "), true
}

// sshOptions skips ssh's options and their values (OpenSSH reads them
// before and after the host) and, with host, the host: the words after.
func sshOptions(args []string, host bool) ([]string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if host {
				return args[min(i+2, len(args)):], i+1 < len(args)
			}
			return args[i+1:], true
		case len(a) > 1 && a[0] == '-':
			if _, _, next := optionGroup(a, sshValued, 0); next {
				i++
			}
		case host:
			return args[i+1:], true
		default:
			return args[i:], true
		}
	}
	return nil, !host
}

// flockText: flock [OPTIONS] FILE -c TEXT runs TEXT in sh.
func flockText(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--timeout" || a == "--wait" || a == "--conflict-exit-code":
			i++
		case a == "--":
			return flockCommand(args[i+1:])
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if _, _, next := optionGroup(a, "wE", 0); next && a[1] != '-' {
				i++
			}
		default:
			return flockCommand(args[i:])
		}
	}
	return "", false
}

// flockCommand reads FILE -c TEXT.
func flockCommand(args []string) (string, bool) {
	if len(args) > 2 && (args[1] == "-c" || args[1] == "--command") {
		return args[2], true
	}
	return "", false
}

// watchText: watch [OPTIONS] WORDS runs WORDS, joined, in sh.
func watchText(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return strings.Join(args[i+1:], " "), i+1 < len(args)
		case a == "--interval" || a == "--equexit":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && a[0] == '-':
			if _, _, next := optionGroup(a, "nq", 0); next {
				i++
			}
		default:
			return strings.Join(args[i:], " "), true
		}
	}
	return "", false
}

// scriptText: script -c TEXT (-qc TEXT, --command) runs TEXT in a shell,
// and BSD's script [OPTIONS] FILE WORDS runs WORDS.
func scriptText(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--command" && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "--command="):
			return strings.TrimPrefix(a, "--command="), true
		case a == "--":
			return strings.Join(args[min(i+2, len(args)):], " "), i+2 < len(args)
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && a[0] == '-':
			v, has, next := optionGroup(a, "cEIOBTmF", 'c')
			if next && i+1 < len(args) {
				i++
				v = args[i]
			}
			if has {
				return v, true
			}
		default:
			return strings.Join(args[i+1:], " "), i+1 < len(args)
		}
	}
	return "", false
}

// sudoShell: sudo's options hold -s or -i (--shell, --login) and no
// command follows them.
func sudoShell(args []string) bool {
	w, shell := wrappers["sudo"], false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return shell && i+1 == len(args)
		case a == "--shell" || a == "--login":
			shell = true
		case strings.HasPrefix(a, "--"):
			if slices.Contains(w.long, a) {
				i++
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				shell = shell || a[j] == 's' || a[j] == 'i'
				if strings.IndexByte(w.valued, a[j]) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		default:
			return false
		}
	}
	return shell
}
