package policy

import (
	"path"
	"slices"
	"strings"
)

// The text a line hands to a shell, or to a program that runs it, to run
// as commands. scripts finds it; commandsIn and plainLines read it as a
// command line of its own, one level deeper.

// lineCommand is one command of a token line: its words, without the
// redirects and their files, and what it reads as its input when komando
// can know it.
type lineCommand struct {
	words []Token
	input string
	known bool // input is what the command reads
}

// scripts returns the text a line hands to a shell to run: sh -c '...',
// bash -lc "...", su -c '...', the words after eval, the input of a shell
// that runs its input (a here-string, a here-document, what echo, printf
// or cat print into a pipe), the output of a <( ) that a shell or source
// runs, the text of programs that run it in a shell (env -S, ssh, flock
// -c, watch, script, at, trap, cmd /c, PowerShell's -Command and
// Invoke-Expression) and PowerShell script blocks. A script that gets
// arguments (sh -c 'rm "$0"' /) is also returned with them filled in.
// Text komando cannot know (a file, another program's output) is not
// returned, as for sh FILE.
func scripts(toks []Token) []string {
	var found []string
	eachCommand(toks, func(c lineCommand, _ bool) { found = append(found, c.scripts()...) })
	return found
}

// eachCommand calls fn for each command of toks, in order; piped says its
// output goes into the next command, whose input is then what it prints.
func eachCommand(toks []Token, fn func(c lineCommand, piped bool)) {
	var c lineCommand
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case !t.Op:
			c.words = append(c.words, t)
		case isRedirect(t.Text):
			if i+1 < len(toks) && !toks[i+1].Op {
				c.redirect(t.Text, toks[i+1])
			}
			i++ // a redirect does not end the command; its file is not an argument
		default:
			fn(c, t.Text == "|")
			next := lineCommand{}
			if t.Text == "|" {
				next.input, next.known = printed(c)
			}
			c = next
		}
	}
	fn(c, false)
}

// redirect notes what a redirect of the command gives it as its input.
func (c *lineCommand) redirect(op string, file Token) {
	switch op {
	case "<<<":
		c.input, c.known = file.Text, true
	case "<<":
		c.input, c.known = strings.TrimSuffix(file.Body, "\n"), true
	case "<":
		c.input, c.known = procOutput(file)
	case "<&", "<>":
		c.input, c.known = "", false
	}
}

// procOutput is what the <( ) that is the word t prints, when komando can
// know it.
func procOutput(t Token) (string, bool) {
	if t.Text != Sub || t.Proc == nil {
		return "", false
	}
	return output(t.Proc)
}

// output is what a line prints, when komando can know it: every command
// that ends a pipeline prints known text.
func output(toks []Token) (string, bool) {
	var outs []string
	known := true
	eachCommand(toks, func(c lineCommand, piped bool) {
		if piped || len(c.words) == 0 {
			return
		}
		s, ok := printed(c)
		known = known && ok
		outs = append(outs, s)
	})
	return strings.Join(outs, "\n"), known && len(outs) > 0
}

// printed is what the command c prints, when komando can know it: the
// words of echo or printf, the input cat (with no file) and tee pass on,
// and a string that stands alone, which PowerShell prints.
func printed(c lineCommand) (string, bool) {
	if len(c.words) == 0 {
		return "", false
	}
	words := wordTexts(c.words[1:])
	switch strings.ToLower(path.Base(c.words[0].Text)) {
	case "echo":
		for len(words) > 0 && (words[0] == "-n" || words[0] == "-e" || words[0] == "-E" || words[0] == "-ne" || words[0] == "-en") {
			words = words[1:]
		}
		return strings.ReplaceAll(strings.Join(words, " "), `\n`, "\n"), true
	case "printf":
		return printfOutput(words), true
	case "cat":
		if len(operands(words)) == 0 || len(operands(words)) == 1 && operands(words)[0] == "-" {
			return c.input, c.known
		}
	case "tee":
		return c.input, c.known
	}
	if len(c.words) == 1 && c.words[0].Quoted {
		return strings.TrimSuffix(strings.TrimPrefix(c.words[0].Text, "@\n"), "\n@"), true // 'text', or @' here-string '@
	}
	return "", false
}

// printfOutput is what printf FORMAT ARGS prints, closely enough to read
// it: \n and \t in the format, each % conversion an argument as written
// (%b with its \n too), and the format again while arguments are left.
func printfOutput(words []string) string {
	if len(words) == 0 {
		return ""
	}
	format, args := words[0], words[1:]
	var b strings.Builder
	for {
		used := false
		for i := 0; i < len(format); i++ {
			switch c := format[i]; {
			case c == '\\' && i+1 < len(format):
				i++
				if e, ok := map[byte]string{'n': "\n", 't': "\t", '\\': "\\"}[format[i]]; ok {
					b.WriteString(e)
				} else {
					b.WriteString(format[i-1 : i+1])
				}
			case c == '%' && i+1 < len(format) && format[i+1] == '%':
				i++
				b.WriteByte('%')
			case c == '%':
				for i+1 < len(format) && strings.IndexByte("-+ #0123456789.", format[i+1]) >= 0 {
					i++
				}
				i++
				if len(args) > 0 {
					arg := args[0]
					if i < len(format) && format[i] == 'b' {
						arg = strings.ReplaceAll(arg, `\n`, "\n")
					}
					b.WriteString(arg)
					args, used = args[1:], true
				}
			default:
				b.WriteByte(c)
			}
		}
		if len(args) == 0 || !used {
			return b.String()
		}
	}
}

// scripts is the text c hands to a shell or a program that runs it.
func (c lineCommand) scripts() []string {
	var found []string
	shell, eval := -1, -1
	for i, t := range c.words {
		if b := path.Base(t.Text); shells[b] {
			shell = i
			break
		} else if b == "eval" && eval < 0 {
			eval = i
		}
	}
	if eval >= 0 && len(c.words) > eval+1 {
		found = append(found, strings.Join(wordTexts(c.words[eval+1:]), " "))
	}
	if shell >= 0 {
		found = append(found, c.shellText(path.Base(c.words[shell].Text), c.words[shell+1:])...)
	}
	for i := 0; i+1 < len(c.words); i++ { // source FILE, . FILE
		if w := c.words[i]; !w.Quoted && (w.Text == "source" || w.Text == ".") {
			found = append(found, c.fileText(c.words[i+1])...)
		}
	}
	if s, ok := c.runText(); ok {
		found = append(found, s)
	}
	return append(found, scriptBlocks(c.words)...)
}

// shellText is the text the shell name runs with the words args: the text
// after -c (and with its arguments filled in), else its input or the file
// it runs, when komando can know them.
func (c lineCommand) shellText(name string, args []Token) []string {
	words := wordTexts(args)
	if s, params, ok := ShellScript(name, words); ok {
		if len(params) > 0 {
			return []string{s, FillParams(s, params)}
		}
		return []string{s}
	}
	if f := shellFile(name, words); f >= 0 {
		return c.fileText(args[f])
	}
	if c.known {
		return []string{c.input}
	}
	return nil
}

// fileText is the text of the file f a shell or source runs: the output
// of a <( ), or the command's input when f is /dev/stdin.
func (c lineCommand) fileText(f Token) []string {
	if s, ok := procOutput(f); ok {
		return []string{s}
	}
	if f.Text == "/dev/stdin" && c.known {
		return []string{c.input}
	}
	return nil
}

// shellFile is the index in args of the file a shell without -c runs, or
// -1 when it runs its input: no file, or -s, after which the words are
// the script's arguments. su and runuser without -c run their input.
func shellFile(name string, args []string) int {
	if name == "su" || name == "runuser" {
		return -1
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" || a == "-":
			if i+1 < len(args) {
				return i + 1
			}
			return -1
		case a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file":
			i++
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 's'):
			return -1
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
		default:
			return i
		}
	}
	return -1
}

// scriptBlocks are the PowerShell script blocks among the words of a
// command after its program ({ Remove-Item $_ }, {Get-Item x}): code that
// ForEach-Object, Invoke-Command and others run. A { after a keyword or
// another { is a shell's group, read as words already.
func scriptBlocks(words []Token) []string {
	var found []string
	for i := 1; i < len(words); i++ {
		if w := words[i]; w.Quoted || w.Brace || !strings.HasPrefix(w.Text, "{") || cmdKeywords[words[i-1].Text] {
			continue
		}
		var block []string
		for j := i; j < len(words); j++ {
			t := words[j].Text
			if j == i {
				t = t[1:]
			}
			block = append(block, strings.TrimSuffix(t, "}"))
			if strings.HasSuffix(t, "}") { // a block that is not closed is not code
				found = append(found, strings.Join(block, " "))
				i = j
				break
			}
		}
	}
	return found
}

func wordTexts(toks []Token) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.Text
	}
	return out
}

// runText is the text the program of c, wrappers taken off, runs in a
// shell, cmd or PowerShell: env -S, ssh, flock -c, watch, script, at,
// trap, cmd /c, powershell -Command and Invoke-Expression.
func (c lineCommand) runText() (string, bool) {
	args := wordTexts(c.words)
	for range wrapperLimit + 1 {
		for len(args) > 0 && isAssignment(args[0]) {
			args = args[1:]
		}
		if len(args) == 0 {
			return "", false
		}
		if s, ok := c.programText(strings.ToLower(path.Base(args[0])), args[1:]); ok {
			return s, true
		}
		inner, _, wrapped := unwrapOne(args)
		if !wrapped {
			return "", false
		}
		args = inner
	}
	return "", false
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
	case "trap": // trap TEXT SIGNALS runs TEXT when a signal comes
		if len(args) > 1 && !strings.HasPrefix(args[0], "-") {
			return args[0], true
		}
	case "cmd", "cmd.exe":
		rest := cmdScript(args)
		return strings.Join(rest, " "), len(rest) > 0
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		for i, a := range args {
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
		case a == "--unset" || a == "--chdir":
			i++
		case strings.HasPrefix(a, "--") || isAssignment(a):
		case len(a) > 1 && a[0] == '-':
			v, has, next := optionGroup(a, "uCS", 'S')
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

// sshText: ssh [OPTIONS] HOST WORDS runs WORDS, joined, in the server's
// shell; with no words, the server's shell runs ssh's input.
func sshText(args []string, input string, known bool) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" && i+1 < len(args):
			return sshCommand(args[i+2:], input, known)
		case len(a) > 1 && a[0] == '-':
			if _, _, next := optionGroup(a, sshValued, 0); next {
				i++
			}
		default:
			return sshCommand(args[i+1:], input, known)
		}
	}
	return "", false
}

func sshCommand(words []string, input string, known bool) (string, bool) {
	if len(words) == 0 {
		return input, known
	}
	return strings.Join(words, " "), true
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

// scriptText: script -c TEXT (--command) runs TEXT in a shell, and BSD's
// script [OPTIONS] FILE WORDS runs WORDS.
func scriptText(args []string) (string, bool) {
	for i, a := range args {
		switch {
		case (a == "-c" || a == "--command") && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "--command="):
			return strings.TrimPrefix(a, "--command="), true
		}
	}
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return strings.Join(args[i+1:], " "), i+1 < len(args)
		}
	}
	return "", false
}
