package cli

import (
	"path/filepath"
	"slices"
	"strings"
)

// startFileVars move the start files a shell reads before its first
// command: zsh reads all of its own from ZDOTDIR, and bash -c runs the
// file BASH_ENV names. The guard never sees what such a file runs, so an
// agent's line may not set them at all (checkAgentVars reads every way a
// line sets one). ENV, the file an interactive sh, dash or ksh runs, is
// a common name for other things (ENV=production): it counts only for a
// shell the line starts (checkStartFiles).
var startFileVars = []string{"ZDOTDIR", "BASH_ENV"}

// startFilesHint is what an agent does instead.
const startFilesHint = "start the shell without changing where it reads its start files"

// startFileVarDenied is the guard's answer to a line that sets name, one
// of startFileVars.
func startFileVarDenied(name string) guardDecision {
	return deny("%s changes where a shell reads its start files, which run code komando's guard does not see; %s", name, startFilesHint)
}

// checkStartFiles refuses a shell started with HOME moved, or with ENV
// set: every shell reads its start files from HOME (zsh's .zshenv even for
// zsh -c, bash's .bash_profile for bash -l), and an interactive sh, dash
// or ksh runs the file ENV names. Either may be set in front of the shell
// (HOME=DIR zsh, env HOME=DIR zsh, HOME=DIR sudo -E zsh, env -S '...') or
// earlier on the line (export HOME=DIR; zsh), which vars holds. HOME set
// to the real home as written ($HOME, ~, the home's own path) is no move.
func checkStartFiles(cl *call, words []string, vars lineVars, home, cwd string) guardDecision {
	words = envSplitWords(words)
	at := readWrappers(words, nil).at
	if at < 0 || !isShell(filepath.Base(words[at])) {
		return allow()
	}
	shell := filepath.Base(words[at])
	if _, set := vars["ENV"]; set || slices.ContainsFunc(words[:at], func(w string) bool { return envAssign.MatchString(w) && assignName(w) == "ENV" }) {
		return deny("ENV names a file %s runs when it starts, code komando's guard does not see; %s", shell, startFilesHint)
	}
	// HOME as the line set it; code the guard does not read (source, eval)
	// is outside it, as its limits say
	vals, moved := vars["HOME"]
	known := vals != nil
	for _, w := range words[:at] {
		if envAssign.MatchString(w) && assignName(w) == "HOME" {
			_, val, _ := strings.Cut(w, "=")
			vals, known = vars.expand(cl, val, home, cwd)
			moved = true
		}
	}
	if moved && (!known || slices.ContainsFunc(vals, func(v string) bool { return !realHome(tildeHome(v, home), home) })) {
		return deny("HOME moved to another folder makes %s read its start files there, which run code komando's guard does not see; %s", shell, startFilesHint)
	}
	return allow()
}

// envSplitWords is words with env's -S WORDS (--split-string) split into
// the words env runs.
func envSplitWords(words []string) []string {
	for i, w := range words {
		if filepath.Base(w) != "env" {
			continue
		}
		for j := i + 1; j < len(words); j++ {
			a := words[j]
			val, ok := strings.CutPrefix(a, "--split-string=")
			if !ok && (a == "-S" || a == "--split-string") && j+1 < len(words) {
				val, ok = words[j+1], true
				j++
			}
			if ok {
				return slices.Concat(words[:i+1], shellWords(val), words[j+1:])
			}
			if !strings.HasPrefix(a, "-") {
				break
			}
		}
	}
	return words
}

// realHome says whether v is the home folder by its full path: the
// guard's home or one of guardHomes.
func realHome(v, home string) bool {
	if !filepath.IsAbs(v) {
		return false
	}
	return sameDir(v, home) || slices.ContainsFunc(guardHomes(), func(h string) bool { return sameDir(v, h) })
}

// tildeHome is v with a leading ~ or ~/ as home: the shell expands it in
// an assignment's value.
func tildeHome(v, home string) string {
	if v == "~" {
		return home
	}
	if rest, ok := strings.CutPrefix(v, "~/"); ok {
		return filepath.Join(home, filepath.FromSlash(rest))
	}
	return v
}
