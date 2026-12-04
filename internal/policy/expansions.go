package policy

import (
	"regexp"
	"strings"
	"unicode"
)

// A command that starts with an expansion. Bash drops an unquoted word
// that expands to nothing, so the word after it is the program; a program
// word glued to an expansion is the word without it when the expansion is
// empty; and a program that comes whole from an expansion (a variable, a
// substitution) with arguments after it cannot be known. The readers take
// an expansion-only first word off like a wrapper (unwrapOne), judge a
// glued program word with its expansions taken out as well as as written
// (commandsIn), give the text rules each such command as it would run
// (expandedLines), and stop a program they cannot know when its arguments
// are those of a destructive call (unknownProgram).

// expansionPart is one expansion in a word as the reader writes it: a
// substitution (Sub), ${...} with one ${...} inside it at most
// (${x:-${y}}), $NAME, or a special parameter.
const expansionPart = `\$\(\.\.\.\)|\$\{(?:[^{}]|\$\{[^{}]*\})*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[@*#?$!0-9-]`

var (
	expansionWord  = regexp.MustCompile(`^(?:` + expansionPart + `)+$`)
	expansionParts = regexp.MustCompile(expansionPart)
	// expansionRest is what is left of a word that starts with an
	// expansion when the reader could not find where it ends: only the
	// punctuation of a ${...} and a } (${x//\}/} reads as ${x//}/}).
	expansionRest = regexp.MustCompile(`^[}/:#%?=+-]*\}[}/:#%?=+-]*$`)
)

// expansionOnly says that w is made only of expansions: bash drops it
// when they are empty. In doubt it is dropped, and the word after it is
// read: a word that starts with an expansion and leaves only the
// punctuation of a ${...}, and a word that starts with ${ and leaves a $
// or a } (two ${ } inside each other, a lone { inside one), when nothing
// after its last } is a name character or a slash: a word that ends in a
// path (${a:-${b:-/bin}}/rm) is a program main reads by its last part.
func expansionOnly(w string) bool {
	rest := expansionParts.ReplaceAllString(w, "")
	if expansionWord.MatchString(w) || strings.HasPrefix(w, "$") && expansionRest.MatchString(rest) {
		return true
	}
	tail := w[strings.LastIndex(w, "}")+1:]
	return strings.HasPrefix(w, "${") && strings.ContainsAny(rest, "$}") && !strings.ContainsFunc(tail, func(r rune) bool { return r == '/' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// withoutExpansions is w with its expansions taken out ($(true)rm is rm),
// or "" when w holds none or holds nothing else.
func withoutExpansions(w string) string {
	if !strings.Contains(w, "$") {
		return ""
	}
	if s := expansionParts.ReplaceAllString(w, ""); s != w {
		return s
	}
	return ""
}

// subcommandPrograms are programs that take a subcommand (git rm, docker
// kill): a variable named for one ($GIT, ${DOCKER_BIN}) is read as that
// program (programVariable), so its subcommand is not taken for the
// program when the variable is taken off.
var subcommandPrograms = map[string]bool{"git": true, "npm": true, "npx": true, "yarn": true, "pnpm": true, "bun": true,
	"docker": true, "podman": true, "nerdctl": true, "kubectl": true, "oc": true, "helm": true, "go": true, "cargo": true,
	"pip": true, "pip3": true, "gem": true, "bundle": true, "composer": true, "terraform": true, "tofu": true,
	"systemctl": true, "apt": true, "apt-get": true, "dnf": true, "yum": true, "brew": true, "gh": true, "make": true}

// programVariableName is $NAME or ${NAME}, with a _BIN, _CMD or _EXE ending.
var programVariableName = regexp.MustCompile(`^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$`)

// programVariable is the program a variable in the program's place is
// named for ($GIT is git), or "".
func programVariable(w string) string {
	m := programVariableName.FindStringSubmatch(w)
	if m == nil {
		return ""
	}
	name := strings.ToLower(m[1] + m[2])
	for _, end := range []string{"_bin", "_cmd", "_exe"} {
		name = strings.TrimSuffix(name, end)
	}
	if subcommandPrograms[name] {
		return name
	}
	return ""
}

// unknownProgram is the finding for a program the readers cannot know,
// one that comes whole from an expansion ($CMD, $(which x)), when the
// words after it are those of a destructive call (destructiveArgs).
var unknownProgram = Rule{ID: "unknown-program", Reason: "runs a program komando cannot know (it comes from a variable or a substitution) with the arguments of a destructive call",
	argv: func(c simpleCommand) bool { return c.afterExpansion && destructiveArgs(c.args) }}

// destructiveArgs says that args, the words after a program komando cannot
// know, are those of a destructive call: recursive and forced (-rf, -r
// with -f, --recursive with --force), --no-preserve-root, a block device
// as an operand, or of= to one. A short group counts only when it is made
// of rm's own letters (rmGroup), so a toolchain's long single-dash option
// (-race, -reconfigure, -Dspring.profiles=x, -fPIC) does not. Kept narrow,
// so an ordinary line that starts with $EDITOR or $(which python3) does
// not stop.
func destructiveArgs(args []string) bool {
	recursive, force := false, false
	for _, a := range args {
		switch {
		case a == "--no-preserve-root" || blockDevice.MatchString(a) || strings.HasPrefix(a, "of=") && blockDevice.MatchString(a[3:]):
			return true
		case a == "--recursive":
			recursive = true
		case a == "--force":
			force = true
		case rmGroup.MatchString(a):
			recursive = recursive || strings.ContainsAny(a, "rR")
			force = force || strings.Contains(a, "f")
		}
	}
	return recursive && force
}

// rmGroup is a group of rm's short options: -r, -R, -f, -v, -d, -i, -I.
var rmGroup = regexp.MustCompile(`^-[rRfvdiI]+$`)

// blockDevice is a disk or a partition of one.
var blockDevice = regexp.MustCompile(`^/dev/(sd|nvme|vd|xvd|hd|mmcblk|disk)[a-z0-9]*$`)

// startKeeps are the words after which a command's first word still
// comes: the shell's keywords and the wrappers in cmdStart.
var startKeeps = map[string]bool{"!": true, "{": true, "if": true, "then": true, "else": true, "elif": true, "while": true,
	"until": true, "do": true, "time": true, "sudo": true, "doas": true, "nohup": true, "exec": true, "env": true, "nice": true,
	"setsid": true, "xargs": true, "command": true}

// redirectOps are the operators whose next word is a file or a delimiter;
// the reading writes them with blanks around them.
var redirectOps = map[string]bool{">": true, ">>": true, "<": true, "<<": true, "<<-": true, "<<<": true, ">&": true, "<&": true,
	"&>": true, "&>>": true, ">|": true, "<>": true}

// emptyReading is cmd as the shell runs it when every expansion in it is
// empty, read back from its words: each word made only of expansions is
// gone, and a command's first word loses the expansions glued to it
// ($(true)rm is rm). Words are written as Plain writes them (quoted when
// they hold a blank or an operator, so text in an argument stays text) and
// joined by a blank; an operator stands against its neighbours (:(){
// :|:& };:, cd /&&rm). The text rules read it
// as they read cmd, so a rule over several commands (a pipe into a shell,
// cd / && rm, a decoded file run later) sees them too. "" when cmd has
// nothing to take out or cannot be read.
func emptyReading(cmd string) string {
	if !strings.ContainsAny(cmd, "$`") {
		return ""
	}
	lines, bad := Lex(cmd)
	if bad != "" {
		return ""
	}
	var b strings.Builder
	changed, glue := false, true
	add := func(w string, op bool) {
		if !glue && !op {
			b.WriteByte(' ')
		}
		b.WriteString(w)
		glue = op
	}
	for _, line := range lines {
		add(";", true)
		start := true
		for _, t := range line {
			switch {
			case t.Op && redirectOps[t.Text]:
				b.WriteString(" " + t.Fd + t.Text + " ")
				glue = true
				continue
			case t.Op:
				add(t.Text, true)
				start = t.Text != ")"
				continue
			case expansionOnly(t.read()):
				changed = true
				continue
			case start && withoutExpansions(t.read()) != "":
				changed = true
				add(plainWord(withoutExpansions(t.read())), false)
			default:
				add(plainWord(t.Text), false)
			}
			start = startKeeps[t.Text]
		}
	}
	if !changed {
		return ""
	}
	return strings.TrimPrefix(b.String(), ";")
}

// expandedLines are the commands of cmds that the readers found after an
// expansion (taken off, or taken out of the program word), each as the
// line that would run: the text rules judge them too.
func expandedLines(cmds []simpleCommand) []string {
	var lines []string
	for _, c := range cmds {
		if c.expanded {
			words := make([]string, len(c.args))
			for i, w := range c.args {
				words[i] = plainWord(w) // quoted text stays text: echo 'x; reboot'
			}
			lines = append(lines, strings.Join(words, " "))
		}
	}
	return lines
}
