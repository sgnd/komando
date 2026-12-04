package policy

import (
	"path"
	"regexp"
	"strings"
)

// The text a line hands to a shell, or to a program that runs it, to run
// as commands. scripts finds it; commandsIn and plainLines read it as a
// command line of its own, one level deeper.

// unreadableMark stands in read text for a part komando cannot read with
// confidence: a here-document whose end the shell may see elsewhere, or
// text that grew past what the readers read. commandsIn refuses a line
// whose text holds it.
const unreadableMark = "\x00\xff unreadable \xff\x00"

// readBudget is how many bytes of handed-on text the readers read for a
// line of n bytes, over all levels: enough for every level to read the
// whole line again, and a printf or a substitution's output on top.
func readBudget(n int) int { return 16*n + 64<<10 }

// spend takes the text s from the budget; false when the budget is gone.
func spend(budget *int, s string) bool {
	*budget -= len(s)
	return *budget >= 0
}

// lineCommand is one command of a token line: its words, without the
// redirects and their files, what it reads as its input, and what it
// prints. input is the text a shell would run if it ran the input: the
// text itself, or for output komando cannot know, the line that prints
// it piped into sh (so the rules for a pipe into a shell see it).
type lineCommand struct {
	words  []Token
	input  string
	known  bool   // input is what the command reads
	out    string // what it prints, when prints
	prints bool
	top    bool // not inside a { } or ( ) group
	group  bool // it ends a group: out is what the group prints
	gone   bool // its output is closed (>&-): nothing goes into a pipe
}

// scripts returns the text a line hands to a shell to run: sh -c '...',
// bash -lc "...", su -c '...', the words after eval, the input of a shell
// that runs its input (a here-string, a here-document, what echo, printf,
// cat or a group print into a pipe), the output of a <( ) that a shell or
// source runs, a $( ) in command position, the text of programs that run
// it in a shell (env -S, ssh, flock -c, watch, script, at, trap, sudo -s,
// cmd /c, PowerShell's -Command and Invoke-Expression) and PowerShell
// script blocks. A script that gets arguments (sh -c 'rm "$0"' /) is also
// returned with them filled in. A file komando cannot see is not read, as
// for sh FILE.
func scripts(toks []Token) []string {
	var found []string
	eachCommand(toks, func(c lineCommand, _ bool) {
		for _, s := range c.scripts() {
			if strings.TrimSpace(s) != "" { // an empty script runs nothing
				found = append(found, s)
			}
		}
	})
	return found
}

// HandedText is the text the command line cmd hands to a shell, or to a
// program that runs it in one, one level down: what scripts finds in each
// of its lines. ok is false when komando cannot read that text with
// confidence, as for Check: the reader crashed, a lone \r or a
// here-document whose end the shell may see elsewhere, a text with a part
// it cannot read, or texts past the reading budget of cmd.
func HandedText(cmd string) (texts []string, ok bool) {
	lines, bad := Lex(cmd)
	if bad == lexFailed || loneCR(cmd) {
		return nil, false
	}
	budget := readBudget(len(cmd))
	for _, toks := range lines {
		for i, t := range toks {
			if t.Op && t.Text == "<<" && i+1 < len(toks) && toks[i+1].Body == unreadableMark {
				return nil, false
			}
		}
		for _, s := range scripts(toks) {
			if strings.Contains(s, unreadableMark) || !spend(&budget, s) {
				return nil, false
			}
			texts = append(texts, s)
		}
	}
	return texts, true
}

// group collects what the commands of a { } or ( ) group print.
type group struct {
	outs  []string
	known bool
}

// eachCommand calls fn for each command of toks, in order; piped says its
// output goes into the next command, whose input is then what it prints.
func eachCommand(toks []Token, fn func(c lineCommand, piped bool)) {
	var c lineCommand
	var open []*group
	var closed *group // the ( ) group that ended just before this command
	end := func(op string) {
		w := c.words
		if len(w) > 0 && w[0].Text == "{" && !w[0].Quoted {
			open = append(open, &group{known: true})
		}
		switch {
		case len(w) == 1 && w[0].Text == "}" && !w[0].Quoted && len(open) > 0:
			g := open[len(open)-1]
			open = open[:len(open)-1]
			c.out, c.prints, c.group = strings.Join(g.outs, "\n"), g.known, true
		case len(w) == 0 && closed != nil:
			c.out, c.prints, c.group = strings.Join(closed.outs, "\n"), closed.known, true
		case len(w) > 0:
			c.out, c.prints = printed(c)
		}
		if c.gone {
			c.out, c.prints = "", true
		}
		c.top = len(open) == 0
		fn(c, op == "|")
		if n := len(open); n > 0 && op != "|" && (len(w) > 0 || c.group) {
			open[n-1].outs = append(open[n-1].outs, c.out)
			open[n-1].known = open[n-1].known && c.prints
		}
		closed = nil
		switch {
		case op == "(":
			open = append(open, &group{known: true})
		case op == ")" && len(open) > 0:
			closed = open[len(open)-1]
			open = open[:len(open)-1]
		}
		next := lineCommand{}
		if op == "|" {
			next.input, next.known = c.out, c.prints
		}
		c = next
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch {
		case !t.Op:
			c.words = append(c.words, t)
		case isRedirect(t.Text):
			if i+1 < len(toks) && !toks[i+1].Op {
				c.redirect(t, toks[i+1])
			}
			i++ // a redirect does not end the command; its file is not an argument
		default:
			end(t.Text)
		}
	}
	end("")
}

// redirect notes what a redirect r of the command gives it as its input,
// and whether its output goes to a file.
func (c *lineCommand) redirect(r, file Token) {
	c.output(r, file)
	switch op := r.Text; op {
	case "<<<":
		c.input, c.known = wordValue(file), true
	case "<<":
		c.input, c.known = strings.TrimSuffix(file.Body, "\n"), true
	case "<":
		c.input, c.known = "", false
		if isSub(file, true) {
			c.input, c.known = subScript(file.Proc), true
		}
	case "<&", "<>":
		c.input, c.known = "", false
	}
}

// output follows whether the redirect r closes the command's output, the
// one case in which it reaches no pipe (>&-). Output sent to a file still
// reaches it: zsh copies it into the pipe as well (MULTIOS, on by
// default), and a name (//dev/stdout) or a copy of a descriptor (>&2
// after an outer 2>&1) may be the pipe in every shell. The last redirect
// of the output decides.
func (c *lineCommand) output(r, file Token) {
	if r.Fd == "" && r.Text[0] == '>' || r.Fd == "1" || r.Text == "&>" || r.Text == "&>>" {
		c.gone = r.Text == ">&" && file.Text == "-" && !file.Quoted
	}
}

// isSub: the word t is one substitution, a <( ) when file, else a $( ).
func isSub(t Token, file bool) bool {
	return t.Text == Sub && t.Proc != nil && t.Proc.File == file
}

// wordValue is the text of the word t as a shell would run it: for a $( ),
// its script (subScript), else the word.
func wordValue(t Token) string {
	if isSub(t, false) {
		return subScript(t.Proc)
	}
	return t.Text
}

// subScript is what a shell runs when it runs what the substitution p
// prints: the text it prints when komando can know it, else its line
// piped into sh. Worked out once.
func subScript(p *SubLine) string {
	if !p.done {
		if s, ok := output(p.Toks); ok {
			p.text = s
		} else {
			p.text = renderLine(p.Toks) + " | sh"
		}
		p.done = true
	}
	return p.text
}

// output is what a line prints, when komando can know it: every command
// that ends a pipeline prints known text.
func output(toks []Token) (string, bool) {
	var outs []string
	known := true
	eachCommand(toks, func(c lineCommand, piped bool) {
		if piped || !c.top || len(c.words) == 0 && !c.group {
			return
		}
		known = known && c.prints
		outs = append(outs, c.out)
	})
	return strings.Join(outs, "\n"), known && len(outs) > 0
}

// plainWordRe is a word that needs no quotes on a command line.
var plainWordRe = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,^-]+$`)

// renderLine writes a token line back as a command line.
func renderLine(toks []Token) string {
	parts := make([]string, len(toks))
	for i, t := range toks {
		switch {
		case t.Op || plainWordRe.MatchString(t.Text):
			parts[i] = t.Text
		default:
			parts[i] = quoteWords([]string{t.Text})
		}
	}
	return strings.Join(parts, " ")
}

// crEscape is an escape that printf, echo -e or dash's echo prints as a
// \r: \r, \x0d, \015, \0015, \u000d.
var crEscape = regexp.MustCompile(`\\(r|x0?[dD]|[uU]0*[dD]|0{0,2}15)`)

// printed is what the command c prints, when komando can know it: the
// words of echo or printf, the input cat (with no file) and tee pass on,
// and a string that stands alone, which PowerShell prints. Text with a \r
// escape is unreadableMark.
func printed(c lineCommand) (string, bool) {
	if len(c.words) == 1 && c.words[0].Quoted {
		return strings.TrimSuffix(strings.TrimPrefix(c.words[0].Text, "@\n"), "\n@"), true // 'text', or @' here-string '@
	}
	for _, r := range readings(wordTexts(c.words), readTexts(c.words)) {
		if s, ok := c.printedBy(r.args); ok {
			return s, true // at most one reading names a printing program: main's reads the expansion as the program
		}
	}
	return "", false
}

// printedBy is printed for the program and words args.
func (c lineCommand) printedBy(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	words := args[1:]
	name := strings.ToLower(path.Base(args[0]))
	if (name == "echo" || name == "printf") && crEscape.MatchString(strings.Join(words, " ")) {
		return unreadableMark, true // a \r for the shell, a blank for komando's reader (see loneCR)
	}
	switch name {
	case "echo":
		for len(words) > 0 && (words[0] == "-n" || words[0] == "-e" || words[0] == "-E" || words[0] == "-ne" || words[0] == "-en") {
			words = words[1:]
		}
		return strings.ReplaceAll(strings.Join(words, " "), `\n`, "\n"), true
	case "printf":
		return printfOutput(words), true
	case "cat":
		if ops := operands(words); len(ops) == 0 || len(ops) == 1 && ops[0] == "-" {
			return c.input, c.known
		}
	case "tee":
		return c.input, c.known
	}
	return "", false
}

// printfOutput is what printf FORMAT ARGS prints, closely enough to read
// it: \n and \t in the format, each % conversion an argument as written
// (%b with its \n too), and the format again while arguments are left.
// Output that grows past twice its words and 64 KiB is unreadableMark.
func printfOutput(words []string) string {
	if len(words) == 0 {
		return ""
	}
	format, args := words[0], words[1:]
	limit := 64<<10 + 2*len(strings.Join(words, " "))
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
		if b.Len() > limit {
			return unreadableMark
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
	switch rest := c.words[min(eval+1, len(c.words)):]; {
	case eval < 0 || len(rest) == 0:
	case len(rest) == 1:
		found = append(found, wordValue(rest[0]))
	default:
		found = append(found, strings.Join(wordTexts(rest), " "))
	}
	if shell >= 0 { // sh -c, also after xargs or find -exec
		found = append(found, c.shellScript(path.Base(c.words[shell].Text), c.words[shell+1:])...)
	}
	found = append(found, c.runText()...)
	if len(c.words) > 0 && isSub(c.words[0], false) { // $( ) in command position runs what it prints
		found = append(found, subScript(c.words[0].Proc))
	}
	return append(found, scriptBlocks(c.words)...)
}

// shellScript is the text after -c of the shell name with the words args,
// and with its arguments filled in. A -c text that is one $( ) is its
// script (subScript).
func (c lineCommand) shellScript(name string, args []Token) []string {
	s, params, ok := ShellScript(name, wordTexts(args))
	if !ok {
		return nil
	}
	if s == Sub {
		for _, a := range args {
			if isSub(a, false) {
				return []string{subScript(a.Proc)}
			}
		}
	}
	if len(params) > 0 {
		return []string{s, FillParams(s, params)}
	}
	return []string{s}
}

// shellFeed is what the shell name, as the program of a command, runs
// from the words args without -c: the file it runs, or its input.
func (c lineCommand) shellFeed(name string, args []Token) []string {
	words := wordTexts(args)
	if _, _, ok := ShellScript(name, words); ok {
		return nil // the -c text is read by scripts
	}
	if f := shellFile(name, words); f >= 0 {
		return c.fileText(args[f])
	}
	if c.known {
		return []string{c.input}
	}
	return nil
}

// stdinNames are the names of a command's own input as a file.
var stdinNames = map[string]bool{"/dev/stdin": true, "/dev/fd/0": true, "/proc/self/fd/0": true}

// fileText is the text of the file f a shell or source runs: the output
// of a <( ), or the command's input when f names it.
func (c lineCommand) fileText(f Token) []string {
	if isSub(f, true) {
		return []string{subScript(f.Proc)}
	}
	if stdinNames[f.Text] && c.known {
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

// psBlockPrograms are PowerShell's short names that take a script block.
var psBlockPrograms = map[string]bool{"%": true, "?": true, "foreach": true, "where": true, "icm": true}

// cmdletName: a PowerShell command, Verb-Noun, or a short name above.
var cmdletName = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z]+$`)

// scriptBlocks are the script blocks among the words of a PowerShell
// command ({ Remove-Item $_ }, {Get-Item x}): code that ForEach-Object,
// Invoke-Command and others run. One pass: a block runs from a word that
// starts with { to the next that ends with }; one never closed is text.
func scriptBlocks(words []Token) []string {
	if len(words) < 2 || !psBlockPrograms[strings.ToLower(words[0].Text)] && !cmdletName.MatchString(words[0].Text) {
		return nil
	}
	var found []string
	start := -1
	for i := 1; i < len(words); i++ {
		w := words[i]
		if start < 0 && (w.Quoted || w.Brace || !strings.HasPrefix(w.Text, "{")) {
			continue
		}
		if start < 0 {
			start = i
		}
		if t := w.Text; strings.HasSuffix(t, "}") && (i > start || len(t) > 1) {
			block := wordTexts(words[start : i+1])
			block[0] = block[0][1:]
			block[len(block)-1] = strings.TrimSuffix(block[len(block)-1], "}")
			found = append(found, strings.Join(block, " "))
			start = -1
		}
	}
	return found
}

// readTexts are the words as the expansion readers take them (Token.Read).
func readTexts(toks []Token) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.read()
	}
	return out
}

func wordTexts(toks []Token) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.Text
	}
	return out
}
