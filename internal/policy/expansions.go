package policy

import (
	"regexp"
	"strings"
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
// substitution (Sub), ${...}, $NAME, or a special parameter.
const expansionPart = `\$\(\.\.\.\)|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[@*#?$!0-9-]`

var (
	expansionWord  = regexp.MustCompile(`^(?:` + expansionPart + `)+$`)
	expansionParts = regexp.MustCompile(expansionPart)
)

// expansionOnly says that w is made only of expansions: bash drops it
// when they are empty.
func expansionOnly(w string) bool { return expansionWord.MatchString(w) }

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

// unknownProgram is the finding for a program the readers cannot know,
// one that comes whole from an expansion ($CMD, $(which x)), when the
// words after it are those of a destructive call (destructiveArgs).
var unknownProgram = Rule{ID: "unknown-program", Reason: "runs a program komando cannot know (it comes from a variable or a substitution) with the arguments of a destructive call",
	argv: func(c simpleCommand) bool { return c.afterExpansion && destructiveArgs(c.args) }}

// destructiveArgs says that args, the words after a program komando cannot
// know, are those of a destructive call: recursive and forced (-rf, -r
// with -f, --recursive with --force), --no-preserve-root, a block device
// as an operand, or of= to one. Kept narrow, so an ordinary line that
// starts with $EDITOR or $(which python3) does not stop.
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
		case len(a) > 1 && a[0] == '-' && a[1] != '-':
			recursive = recursive || strings.ContainsAny(a[1:], "rR")
			force = force || strings.Contains(a[1:], "f")
		}
	}
	return recursive && force
}

// blockDevice is a disk or a partition of one.
var blockDevice = regexp.MustCompile(`^/dev/(sd|nvme|vd|xvd|hd|mmcblk|disk)[a-z0-9]*$`)

// expandedLines are the commands of cmds that the readers found after an
// expansion (taken off, or taken out of the program word), each as the
// line that would run: the text rules judge them too.
func expandedLines(cmds []simpleCommand) []string {
	var lines []string
	for _, c := range cmds {
		if c.expanded {
			lines = append(lines, strings.Join(c.args, " "))
		}
	}
	return lines
}
