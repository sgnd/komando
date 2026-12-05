package cli

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// setReadings are the texts a valueSetter (prog) gives name: printfReadings
// for printf and print; for read, mapfile and readarray the input the line
// writes them (inputReadings). read with several names gives each its
// field and the last the rest (readField); with one name and a separator
// the line sets (lineIFS), also the text without a trailing separator,
// which bash drops. An array (mapfile, readarray, read -a, zsh's -A) holds
// each line or field (ifsFields) of the input as an element, read with the
// array's name, as well as the whole input. mwords are the command's
// words. checkReadInput refuses what these miss.
func (v lineVars) setReadings(cl *call, prog string, args, mwords []string, name, line, seg string, end int, bodies func() []string, home, cwd string) []string {
	if prog == "printf" || prog == "print" {
		return v.printfReadings(cl, prog, args, home, cwd)
	}
	names, flags := readNames(prog, args), readFlags(prog, args)
	sep, ifs, _ := v.lineIFS(mwords)
	var out []string
	for _, t := range v.inputReadings(cl, prog, line, seg, end, bodies, home, cwd) {
		switch {
		case prog != "read":
			out = append(out, t) // inputReadings gives each line too
		case strings.ContainsAny(flags, "aA"):
			out = append(append(out, t), ifsFields(t, sep, ifs)...)
		case len(names) > 1:
			out = append(out, readField(t, slices.Index(names, name), len(names)))
		case ifs && t != "":
			_, n := utf8.DecodeLastRuneInString(t)
			out = append(out, t, strings.TrimSpace(t[:len(t)-n]))
		default:
			out = append(out, t)
		}
	}
	return out
}

// readField is what read's i-th of n names gets from text when the shell
// splits it at blanks (checkReadInput refuses any other split): its field,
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

// readNames are the names read, mapfile or readarray (prog) set
// (setNames): REPLY when read names none, MAPFILE when mapfile or
// readarray does.
func readNames(prog string, args []string) []string {
	names := setNames(prog, args)
	switch {
	case len(names) > 0:
		return names
	case prog == "read":
		return []string{"REPLY"}
	case prog == "mapfile" || prog == "readarray":
		return []string{"MAPFILE"}
	}
	return nil
}

// readFlags are the option letters of read, mapfile or readarray (prog) in
// args, without the values the options take.
func readFlags(prog string, args []string) string {
	values := "dnOsuCc" // flags whose value follows them
	if prog == "read" {
		values = "dinNptu"
	}
	var b strings.Builder
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			b.WriteByte(a[j])
			if strings.IndexByte(values, a[j]) >= 0 || a[j] == 'a' || a[j] == 'A' {
				if j == len(a)-1 {
					i++ // the value is the next word
				}
				break
			}
		}
	}
	return b.String()
}

// inputReadings are the texts read, mapfile or readarray (prog) in the cut
// seg of line, ending at end, may get from input the line writes: each
// here-string's word, each here-document of the line (bodies), and what a
// name printer before a | prints. The shell reads the last of them, or the
// one -u names; the guard reads each. read takes the first line; mapfile
// and readarray each line as an element, as well as the whole. Input from
// anywhere else (a file, another command) gives none.
func (v lineVars) inputReadings(cl *call, prog, line, seg string, end int, bodies func() []string, home, cwd string) []string {
	var out []string
	add := func(text string) {
		if prog == "read" {
			text, _, _ = strings.Cut(text, "\n")
		}
		out = append(out, v.wordReadings(cl, strings.Fields(text), home, cwd)...)
		if prog != "read" && strings.Contains(text, "\n") {
			for _, l := range strings.Split(text, "\n") { // an element of the array
				out = append(out, v.wordReadings(cl, strings.Fields(l), home, cwd)...)
			}
		}
	}
	for _, w := range hereStrings(seg) {
		add(w)
	}
	if strings.Contains(seg, "<<") {
		for _, b := range bodies() {
			add(b)
		}
	}
	if p := pipedFrom(line, seg, end); p != "" {
		out = append(out, v.printedReadings(cl, p, home, cwd)...)
	}
	return out
}

// hereStrings are the words of seg's here-strings (<<< word).
func hereStrings(seg string) []string {
	var out []string
	for rest := seg; ; {
		i := strings.Index(rest, "<<<")
		if i < 0 {
			return out
		}
		rest = rest[i+3:]
		if w, _ := shellWordsGlob(rest); len(w) > 0 {
			out = append(out, w[0])
		}
	}
}

// pipedFrom is the command whose output a | before the cut seg of line
// (ending at end) gives it, or "".
func pipedFrom(line, seg string, end int) string {
	before := strings.TrimRight(line[:end-len(seg)], " \t")
	if !strings.HasSuffix(before, "|") || strings.HasSuffix(before, "||") {
		return ""
	}
	if cmds := splitShell(strings.TrimSuffix(before, "|")); len(cmds) > 0 {
		return cmds[len(cmds)-1]
	}
	return ""
}

// lineIFS is what the line sets IFS to for the command of mwords: set says
// whether it sets it, before the command or in front of it; known whether
// the value stands in front of it (IFS=, read), and sep is that value.
func (v lineVars) lineIFS(mwords []string) (sep string, set, known bool) {
	for _, w := range mwords {
		if !assignStart.MatchString(w) {
			break
		}
		if s, ok := strings.CutPrefix(w, "IFS="); ok {
			return s, true, true
		}
	}
	_, set = v["IFS"]
	return "", set, false
}

// ifsFields are the fields read splits text into: at blanks, or at sep's
// characters when the line sets IFS (set) to sep.
func ifsFields(text, sep string, set bool) []string {
	if !set {
		return strings.Fields(text)
	}
	return strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(sep, r) })
}

// checkReadInput refuses read, mapfile or readarray (the command of
// mwords, in the cut seg of line ending at end) that takes input the line
// writes (inputReadings) where the guard cannot tell what each name gets:
// read with an option that takes part of a line (-d, -n, -N, zsh's -k), or
// without -r when the input may hold a backslash (read drops it and joins
// lines), or with a separator the line sets and several names or an array;
// mapfile with -d; an array filled from a printer's pipe, whose lines the
// guard cannot place; more readings than the guard keeps (maxValues).
// Input from a file or another command gives no readings and is read as
// written.
func (v lineVars) checkReadInput(cl *call, line, seg string, end int, mwords []string, bodies func() []string, home, cwd string) guardDecision {
	prog, args := program(mwords)
	if prog != "read" && prog != "mapfile" && prog != "readarray" {
		return allow()
	}
	if len(v.inputReadings(cl, prog, line, seg, end, bodies, home, cwd)) == 0 {
		return allow()
	}
	flags, names := readFlags(prog, args), readNames(prog, args)
	array := prog != "read" || strings.ContainsAny(flags, "aA")
	unsure := strings.ContainsRune(flags, 'd') || array && pipedFrom(line, seg, end) != ""
	if prog == "read" {
		backslash := strings.Contains(seg, `\`) || strings.Contains(pipedFrom(line, seg, end), `\`) ||
			strings.Contains(seg, "<<") && slices.ContainsFunc(bodies(), func(b string) bool { return strings.Contains(b, `\`) })
		_, set, known := v.lineIFS(mwords)
		unsure = unsure || strings.ContainsAny(flags, "nNk") || !strings.ContainsRune(flags, 'r') && backslash ||
			set && (array && !known || len(names) > 1)
	}
	if unsure || len(v.setReadings(cl, prog, args, mwords, names[0], line, seg, end, bodies, home, cwd)) > maxValues {
		return plainFormDeny("read, mapfile or readarray takes text the line writes in a way the guard cannot follow (a part of a line, a backslash without -r, a separator for several names, a printer's pipe into an array, or too many lines)",
			"read one name with -r from a here-string, or write the value plainly")
	}
	return allow()
}
