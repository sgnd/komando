package cli

import (
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// checkHandedText checks the text the shell line raw hands to a shell, or
// to a program that runs it in one, each as a line one level deeper: the
// input of a shell (a here-string, a here-document, what echo, printf or
// cat print into a pipe), a <( ) file a shell or source runs, env -S, at,
// cmd /c and PowerShell's text. komando's policy reads it
// (policy.HandedText), so both see the same text. Text the policy cannot
// read with confidence is refused. The rest is read with cwd and vars
// (handedContext), but for text the guard's own readers already read on
// the line in that same folder and with those same variables (own: bash
// -c, eval, trap ...): reading it again would give the same answer.
func checkHandedText(cl *call, raw, home, cwd string, depth int, vars lineVars, own ownTexts) guardDecision {
	texts, ok := policy.HandedText(raw)
	if !ok {
		return deny("komando's guard cannot read the text this line hands to a shell to run (a lone carriage return, a here-document whose end is unclear, or text that grows past what it reads); write the commands on the line itself")
	}
	texts = append(texts, ranBodies(raw)...)
	for _, t := range texts {
		if own[t] {
			continue
		}
		if depth >= guardDepth {
			return tooDeep()
		}
		if d := checkShellIn(cl, t, home, cwd, depth+1, vars); d.Deny {
			return d
		}
	}
	return allow()
}

// handedContext is the working folder and the variables a text handed on
// by a line runs with. The guard does not know which command of the line
// hands the text on, nor which quotes it had, so each variable holds every
// value it has anywhere on the line: the one before the line (start),
// each one the line sets (end; lineVars.set adds a value to those a
// variable had), the ones in front of a shell on the line (inFront), and
// empty for a name the line did not prove exported, which a shell started
// on the line does not get. The folder is lostDir when the line's
// commands change it (moved), where a relative name is read as after a cd
// the guard cannot follow.
func handedContext(cl *call, start, end, inFront lineVars, home, cwd string, moved bool) (string, lineVars) {
	vars := maps.Clone(start)
	for k, vals := range end {
		if !varName.MatchString(k) {
			vars[k] = vals // the guard's own marks first: set reads them
		}
	}
	for k, vals := range end {
		if varName.MatchString(k) {
			vars.set(cl, k, vals, vals != nil, false, home, cwd)
		}
	}
	for k, vals := range inFront {
		vars.set(cl, k, vals, vals != nil, false, home, cwd)
	}
	for k, vals := range vars {
		if varName.MatchString(k) && vals != nil && !slices.Contains(vals, "") && !vars.exported(cl, k) {
			vars[k] = append(slices.Clone(vals), "")
		}
	}
	if moved {
		cwd = lostDir
	}
	return cwd, vars
}

// ownTexts are the texts the guard's own readers read as lines of a line
// (checkProgram) where the line is.
type ownTexts map[string]bool

func (o ownTexts) add(text string) {
	if o != nil {
		o[text] = true
	}
}

// sameVars says the line left its variables as they were: the same names,
// each with the same values, or unknown in both.
func sameVars(a, b lineVars) bool {
	return maps.EqualFunc(a, b, func(x, y []string) bool { return (x == nil) == (y == nil) && slices.Equal(x, y) })
}

// ranBodies are the bodies of the quoted here-documents of the shell line
// raw that a command writes to a file which the line then runs: as a
// shell's script file, with source or ., as the program itself, or as a
// shell's input. The guard reads a quoted body as data
// (stripQuotedHeredocs), which it is until the line runs it; then it is a
// shell line one level deeper (checkHandedText). A file written by an
// earlier tool call is outside the guard, as its limits say.
func ranBodies(raw string) []string {
	var out []string
	for _, h := range heredocs(raw) {
		if !h.quoted || h.script || h.body < 1 {
			continue
		}
		// the command with the <<: from the start of its line to the body
		start := strings.LastIndexByte(raw[:h.body-1], '\n') + 1
		rest := dropHeredocs(raw[h.end:], false)
		for _, f := range bodyTargets(raw[start : h.body-1]) {
			if runsFile(rest, f) {
				out = append(out, raw[h.body:h.end])
				break
			}
		}
	}
	return out
}

// bodyTargets are the files the command cmd writes its here-document to:
// its redirects, and tee's files.
func bodyTargets(cmd string) []string {
	files, _ := redirectWrites(cmd)
	for _, seg := range splitShell(cmd) {
		prog, args := program(shellWords(dropRedirects(seg)))
		if filepath.Base(prog) != "tee" {
			continue
		}
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				files = append(files, a)
			}
		}
	}
	return files
}

// inputFile is the file of a < redirect (not << or <<<).
var inputFile = regexp.MustCompile(`(?:^|[^<])<\s*([^\s;&|<>()]+)`)

// runsFile says whether the shell line rest runs the file f: names it as
// the program, as a shell's, source's, .'s or eval's word, in a command
// output of the line with such a program (sh -c "$(cat f)"), or gives it
// to a shell that reads its input (sh < f, cat f | sh).
func runsFile(rest, f string) bool {
	same := func(w string) bool {
		w = strings.Trim(w, `"'`)
		return w != "" && filepath.Clean(w) == filepath.Clean(f)
	}
	inWord := func(w string) bool {
		return same(w) || slices.ContainsFunc(strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune(" \t$()`\"'", r) }), same)
	}
	// a command output that names f, handed to a shell, eval, source or .
	// (sh -c "$(cat f)", eval `cat f`): splitShell cuts the output away
	// from the program, so the line is read whole for it
	inOutput := slices.ContainsFunc(bodyOutputs(rest), func(o string) bool {
		return slices.ContainsFunc(strings.FieldsFunc(o, func(r rune) bool { return strings.ContainsRune(" \t$()`\"'<", r) }), same)
	})
	named := false // an earlier command of rest names f (cat f | sh)
	for _, seg := range splitShell(rest) {
		words := shellWords(dropRedirects(seg))
		prog, args := program(words)
		base := filepath.Base(prog)
		switch {
		case prog == "":
		case same(prog):
			return true
		case isShell(base) || base == "source" || base == "." || base == "eval":
			if inOutput || slices.ContainsFunc(args, inWord) {
				return true
			}
			if isShell(base) && shellScript(args) == "" && !slices.ContainsFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") }) {
				for _, m := range inputFile.FindAllStringSubmatch(seg, -1) {
					if same(m[1]) {
						return true
					}
				}
				if named {
					return true
				}
			}
		}
		named = named || slices.ContainsFunc(words, inWord)
	}
	return false
}
