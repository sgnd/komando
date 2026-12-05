package cli

import (
	"slices"
	"strings"
)

// setReadings are the texts a valueSetter (prog) gives name: printfReadings
// for printf and print, inputReadings for the others; read with several
// names gives each its field and the last the rest (readField).
func (v lineVars) setReadings(cl *call, prog string, args []string, name, line, seg string, end int, bodies func() []string, home, cwd string) []string {
	if prog == "printf" || prog == "print" {
		return v.printfReadings(cl, prog, args, home, cwd)
	}
	texts := v.inputReadings(cl, prog, line, seg, end, bodies, home, cwd)
	names := setNames(prog, args)
	if prog != "read" || len(names) < 2 {
		return texts
	}
	out := make([]string, 0, len(texts))
	for _, t := range texts {
		out = append(out, readField(t, slices.Index(names, name), len(names)))
	}
	return out
}

// readField is what read's i-th of n names gets from text when the shell
// splits it at blanks (checkReadSplit refuses any other split): its field,
// the last name the rest, an empty value past the fields.
func readField(text string, i, n int) string {
	f := strings.Fields(text)
	switch {
	case i < 0 || i >= len(f):
		return ""
	case i == n-1:
		return strings.Join(f[i:], " ")
	}
	return f[i]
}

// inputReadings are the texts read, mapfile or readarray (prog) in the cut
// seg of line may give their names when the line writes their input: a
// here-string's word, the body of a here-document of the line (bodies;
// read takes its first line), or what a name printer before a | prints.
// Input from anywhere else (a file, another command) gives none.
func (v lineVars) inputReadings(cl *call, prog, line, seg string, end int, bodies func() []string, home, cwd string) []string {
	if i := strings.Index(seg, "<<<"); i >= 0 {
		if w, _ := shellWordsGlob(seg[i+3:]); len(w) > 0 {
			return v.wordReadings(cl, strings.Fields(w[0]), home, cwd)
		}
		return nil
	}
	if strings.Contains(seg, "<<") {
		var out []string
		for _, b := range bodies() {
			if prog == "read" {
				b, _, _ = strings.Cut(b, "\n")
			}
			out = append(out, v.wordReadings(cl, strings.Fields(b), home, cwd)...)
		}
		return out
	}
	before := strings.TrimRight(line[:end-len(seg)], " \t")
	if strings.HasSuffix(before, "|") && !strings.HasSuffix(before, "||") {
		if cmds := splitShell(strings.TrimSuffix(before, "|")); len(cmds) > 0 {
			return v.printedReadings(cl, cmds[len(cmds)-1], home, cwd)
		}
	}
	return nil
}

// checkReadSplit refuses read with several names when the guard cannot
// split its input as the shell does: an IFS the line sets, also in front of
// read, or an option that changes what read takes (-d, -n, -N). Each name
// would hold a part of the input the guard cannot name.
func checkReadSplit(mwords []string, vars lineVars) guardDecision {
	prog, args := program(mwords)
	if prog != "read" || len(setNames(prog, args)) < 2 {
		return allow()
	}
	_, ifs := vars["IFS"]
	ifs = ifs || slices.ContainsFunc(mwords, func(w string) bool { return strings.HasPrefix(w, "IFS=") })
	opt := slices.ContainsFunc(args, func(a string) bool { return len(a) > 1 && a[0] == '-' && strings.ContainsAny(a[1:], "dnN") })
	if ifs || opt {
		return plainFormDeny("read splits its input into several names by a separator or an option the guard cannot follow", "read one name, or split the text plainly")
	}
	return allow()
}
