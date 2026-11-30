package cli

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// checkRunBodies refuses a line that writes a quoted here-document naming
// a guard file (namesGuardFile) to a file and later runs that file: as a
// shell's script file, with source or ., as the program itself, or as a
// shell's input. The guard reads a quoted body as data (stripQuotedHeredocs),
// which it is until the line runs it. A file written by an earlier tool
// call is outside the guard, as its limits say.
func checkRunBodies(raw string) guardDecision {
	for _, h := range heredocs(raw) {
		if !h.quoted || h.script || h.body < 1 {
			continue
		}
		named := namesGuardFile.FindString(raw[h.body:h.end])
		if named == "" {
			continue
		}
		// the command with the <<: from the start of its line to the body
		start := strings.LastIndexByte(raw[:h.body-1], '\n') + 1
		rest := dropHeredocs(raw[h.end:], false)
		for _, f := range bodyTargets(raw[start : h.body-1]) {
			if runsFile(rest, f) {
				return deny("the line writes text that names %s to %s and then runs it; an AI agent does not change komando's guard: %s",
					strings.TrimRight(named, "\"' ;&|)"), f, selfWayOut(""))
			}
		}
	}
	return allow()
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
// the program, as a shell's, source's, .'s or eval's word (in a command
// output too: sh -c "$(cat f)"), or gives it to a shell that reads its
// input (sh < f, cat f | sh).
func runsFile(rest, f string) bool {
	same := func(w string) bool {
		w = strings.Trim(w, `"'`)
		return w != "" && filepath.Clean(w) == filepath.Clean(f)
	}
	inWord := func(w string) bool {
		return same(w) || slices.ContainsFunc(strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune(" \t$()`\"'", r) }), same)
	}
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
			if slices.ContainsFunc(args, inWord) {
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
