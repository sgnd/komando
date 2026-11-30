package cli

import (
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// checkShellIn is checkShell for a line run depth shells, evals or command
// outputs deep, where outer's variables are set: a shell's -c script, or
// eval's.
func checkShellIn(cl *call, line, home, cwd string, depth int, outer lineVars) guardDecision {
	raw := line
	line = decodeDollarQuotes(joinContinuedLines(stripQuotedHeredocs(line)))
	if d := checkWholeLine(line); d.Deny {
		return d
	}
	if d := checkGlobForms(line); d.Deny {
		return d
	}
	vars := maps.Clone(outer)
	if vars == nil {
		vars = lineVars{}
	}
	if h, ok := vars[cdHomeVar]; ok { // HOME=DIR bash -c '...': the script's HOME is DIR
		vars["HOME"] = h
		delete(vars, cdHomeVar)
	}
	vars.aliasesFrom(line, -1) // this code is read after the alias was made
	if redefines.MatchString(line) || namesTrusted(line) {
		vars[redefinedVar] = nil
	}
	// each word with a command output in it is checked whole: splitShell
	// below cuts it where the command starts
	if in := withCommandOutput(cl, line, vars); in != line {
		if depth >= guardDepth {
			return tooDeep()
		}
		if d := checkShellIn(cl, in, home, cwd, depth+1, vars); d.Deny {
			if d.named && !strings.Contains(d.Reason, komandoValueHint) {
				d.Reason += komandoValueHint // the command output is an expansion the nested check cannot see
			}
			return d
		}
	}
	// the checks of reads look at the words a command output names
	rline := strings.ReplaceAll(line, unknownOutput, "")
	start, startCwd, moved, own := maps.Clone(vars), cwd, false, ownTexts{}
	// After a cd that is not proven to have run, the folder is not known:
	// the cd may fail, be skipped, or run in a subshell, a pipe or the
	// background, and the shell stays where it was. dirs holds every folder
	// the shell may be in, and each command is checked in each of them, so
	// a relative name is refused when either reading leads to a protected
	// place. A cd is proven only when it surely runs and && joins it to the
	// commands after it (cdProven): those run in the new folder alone, and
	// the old folder comes back (failed) after the && chain. A line that can
	// run a cd more than once (a loop, a function, a trap, zsh's repeat)
	// has the unknown folder among its readings from the start.
	dirs, failed := []string{cwd}, []string(nil)
	if cdMayRepeat(line) {
		dirs = addDir(dirs, lostDir)
	}
	end := 0
	for _, seg := range splitShell(line) {
		if len(dirs) > maxDirs { // a command runs after them: one check for each folder is too many
			return deny("the line moves between folders in more ways than komando's guard follows (more than %d); run its commands as separate lines", maxDirs)
		}
		if at := strings.Index(line[end:], seg); at >= 0 {
			end += at + len(seg)
		}
		mwords, _ := shellWordsGlob(dropRedirects(seg))
		vars.aliasesFrom(line, end-len(seg))
		vars.learn(cl, line, seg, end, home, oneDir(dirs), mwords)
		segs, ok := wrapperReadings(seg)
		if !ok {
			return deny("komando's guard cannot tell which word is the program: a wrapper on the line has options it does not know (more than %d ways to read them); write each as --name=value, or run the program without the wrapper", maxReadings)
		}
		var next []string
		for _, cwd := range dirs {
			after := cwd
			for i, s := range segs {
				n, d := checkSimple(cl, rline, s, vars, home, cwd, depth, own)
				if d.Deny {
					return d
				}
				if i > 0 && n != after {
					n = lostDir
				}
				after = n
			}
			next = addDir(next, after)
			switch {
			case after == cwd:
			case cdProven(line, seg, end):
				failed = addDir(failed, cwd)
			default:
				next = addDir(next, cwd)
			}
		}
		if strings.TrimSpace(seg) != "" && !andFollows(line, end) {
			for _, d := range failed {
				next = addDir(next, d)
			}
			failed = nil
		}
		dirs = next
		moved = moved || slices.ContainsFunc(dirs, func(d string) bool { return d != startCwd })
	}
	if moved || !sameVars(start, vars) {
		own = nil // read where it runs, the guard's text may differ: read it again
	}
	hcwd, hvars := handedContext(cl, start, vars, home, startCwd, moved)
	return checkHandedText(cl, raw, home, hcwd, depth, hvars, own)
}

// maxDirs is the most folders the guard follows a shell line in; a line
// whose cds give more is refused.
const maxDirs = 16

// addDir is dirs with d added, once.
func addDir(dirs []string, d string) []string {
	if slices.Contains(dirs, d) {
		return dirs
	}
	return append(dirs, d)
}

// oneDir is the folder of dirs when there is one, else lostDir: the
// value of $PWD is not known.
func oneDir(dirs []string) string {
	if len(dirs) == 1 {
		return dirs[0]
	}
	return lostDir
}

// andFollows says whether && follows the command of line that ends at end.
func andFollows(line string, end int) bool {
	return strings.HasPrefix(strings.TrimLeft(line[min(end, len(line)):], " \t"), "&&")
}

// cdProven says whether the commands after the cd seg, which ends at end
// of line, run only once it moved: && joins it to them, ! does not turn its
// status round, || does not stand right before it, also across blanks,
// newlines and a backslash-newline (true || cd X && cmd runs cmd where the
// shell was), and nothing before it puts it in a subshell, a
// group, a pipe or a compound command (mayNotRun, with the && and || of
// the lists before it taken out: L && cd X && cmd runs cmd only when the cd
// ran and moved).
func cdProven(line, seg string, end int) bool {
	words := shellWords(seg)
	before := line[:max(0, end-len(seg))]
	lists := strings.NewReplacer("&&", " ", "||", " ").Replace(before)
	return len(words) > 0 && words[0] != "!" && andFollows(line, end) &&
		!strings.HasSuffix(strings.TrimRightFunc(strings.ReplaceAll(before, "\\\n", ""), unicode.IsSpace), "||") &&
		!mayNotRun.MatchString(lists)
}

var (
	// repeatsCode finds what can run a command of a line more than once,
	// or later than where it stands: a loop, a function, a trap, zsh's
	// repeat
	repeatsCode = regexp.MustCompile(`(^|[\s;&|(){}!])(for|while|until|select|repeat|trap|function)(\s|$)|[\w.:-]+\s*\(\s*\)`)
	// cdWord finds a command that moves the shell
	cdWord = regexp.MustCompile(`(^|[^\w./-])(cd|chdir|pushd|popd)([^\w./-]|$)`)
)

// cdMayRepeat says whether a cd of line can run more than once, or before
// a command written ahead of it: the folder a command runs in is then not
// known from the line's order.
func cdMayRepeat(line string) bool {
	return cdWord.MatchString(line) && repeatsCode.MatchString(line)
}

// cdTarget is the folder the directory command base (cd, chdir, pushd)
// with ARGS, words of a line with vars, moves to from cwd (nextDir). An
// option no shell knows for base, a word with more than one value or one
// the guard cannot read, and a relative name CDPATH can send elsewhere,
// give lostDir; so do two folder words (zsh's cd OLD NEW puts NEW for OLD
// in the folder's name), +N or -N (a folder on the stack) and pushd alone.
// pushd -n stays: it only adds to the stack. cd alone goes to the HOME the
// line gave it (cdHome).
func cdTarget(cl *call, base string, args []string, vars lineVars, home, cwd string) string {
	dirs, stays, unknown := cdArgs(base, args)
	switch {
	case unknown:
		return lostDir
	case stays:
		return cwd
	case len(dirs) > 1, len(dirs) == 1 && stackWord.MatchString(dirs[0]), len(dirs) == 0 && base == "pushd":
		return lostDir
	case len(dirs) == 0:
		h, ok := cdHome(cl, vars, home, cwd)
		switch {
		case !ok:
			return lostDir
		case h == "":
			return cwd // an empty HOME: cd stays
		}
		return nextDir(cl, []string{h}, home, cwd)
	}
	_, cdpath := vars["CDPATH"]
	cdpath = cdpath || cl.getenv("CDPATH") != ""
	for k, a := range dirs {
		x, known := vars.expand(cl, a, home, cwd)
		if !known || len(x) != 1 {
			return lostDir
		}
		dirs[k] = x[0]
		if d := x[0]; cdpath && !strings.HasPrefix(d, "-") && d != "." && d != ".." && !strings.HasPrefix(d, "./") && !strings.HasPrefix(d, "../") && !filepath.IsAbs(guardPath(cl, d, home)) {
			return lostDir
		}
	}
	return nextDir(cl, dirs, home, cwd)
}

// cdLetters are the option letters some shell knows for each directory
// command: -L, -P, -e, -@ (bash) and -q, -s (zsh), and pushd's -n (bash).
var cdLetters = map[string]string{"cd": "LPe@qs", "chdir": "LPe@qs", "pushd": "LPnqs"}

// stackWord is cd's or pushd's +N or -N: a folder on the stack.
var stackWord = regexp.MustCompile(`^[+-][0-9]+$`)

// cdArgs reads ARGS of the directory command base: its folder words (those
// after its options and --), whether an option leaves the shell where it
// is (pushd -n), and whether an option has a letter no shell knows for
// base, after which the guard cannot know the folder. So does a word like
// an option after the first folder word: bash 3.2 and sh leave it and
// move (pushd .. -n goes to ..), bash 5.3 and zsh refuse the line.
func cdArgs(base string, args []string) (dirs []string, stays, unknown bool) {
	opts := true
	for _, a := range args {
		switch {
		case opts && a == "--":
			opts = false
		case len(a) > 1 && a[0] == '-' && !stackWord.MatchString(a):
			unknown = unknown || !opts || strings.Trim(a[1:], cdLetters[base]) != ""
			stays = stays || base == "pushd" && strings.Contains(a, "n")
		default:
			dirs = append(dirs, a)
			opts = false
		}
	}
	return dirs, stays, unknown
}

// shellDirCommands are the commands that move the shell itself.
var shellDirCommands = map[string]bool{"cd": true, "chdir": true, "pushd": true, "popd": true}

// wrappedDir is the folder the shell is in after the directory command at
// words[at], when wrappers stand before it: an outside program (env,
// nohup, nice, sudo, exec and the others) cannot move the shell, so it
// stays in cwd; command runs cd in bash and an outside program in zsh, so
// the folder is not known (lostDir). time and builtin run it in the shell.
func wrappedDir(words []string, at int, next, cwd string) string {
	for _, w := range words[:at] {
		switch {
		case w == "command":
			next = lostDir
		case w != "time" && isWrapper(filepath.Base(w)):
			return cwd
		}
	}
	return next
}

// cdHome is the folder cd alone goes to, and whether the guard knows it:
// the HOME in front of the cd (cdHomeVar), else the HOME the line set,
// else the account's home folder.
func cdHome(cl *call, vars lineVars, home, cwd string) (string, bool) {
	vals, ok := vars[cdHomeVar]
	if ok {
		ok = vals != nil
	} else {
		vals, ok = vars.values(cl, "HOME", home, cwd)
	}
	if !ok || len(vals) != 1 {
		return "", false
	}
	return vals[0], true
}

// prefixValue is the value the NAME=value words in front of a program
// (words, up to and with the program) give name, and whether they set it.
// NAME+=value adds to the value before.
func prefixValue(words []string, name string) (string, bool) {
	val, set := "", false
	for _, w := range words {
		if !envAssign.MatchString(w) {
			continue
		}
		if v, ok := strings.CutPrefix(w, name+"="); ok {
			val, set = v, true
		} else if v, ok := strings.CutPrefix(w, name+"+="); ok {
			if !set {
				val = "${" + name + "}"
			}
			val, set = val+v, true
		}
	}
	return val, set
}

// tilde is the word w with each ~ the shell reads as the home folder (at
// its start, after the = of NAME=, after a : of NAME=a:b) written as
// ${HOME}, when the line set HOME or ran code that can set any variable.
// Else w stays, and guardPathOn reads ~ as the account's home folder.
func (v lineVars) tilde(w string) string {
	_, set := v["HOME"]
	_, any := v[anyVar]
	if !set && !any {
		return w
	}
	starts := []int{0}
	if m := nameEquals.FindStringIndex(w); m != nil {
		starts = append(starts, m[1])
		for i := m[1]; i < len(w); i++ {
			if w[i] == ':' {
				starts = append(starts, i+1)
			}
		}
	}
	for k := len(starts) - 1; k >= 0; k-- { // from the end: the starts before stay where they are
		i := starts[k]
		if i < len(w) && w[i] == '~' && (i+1 == len(w) || w[i+1] == '/' || k > 0 && w[i+1] == ':') {
			w = w[:i] + "${HOME}" + w[i+1:]
		}
	}
	return w
}

// nameEquals is the NAME= or NAME+= at the start of a word.
var nameEquals = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)

// homeReadings are the ways the guard reads the word w's ~: as the HOME
// the line set (tilde) and as the account's home folder. bash 5.3 reads a
// ~ in a command of the shell itself with the HOME the shell started
// with, even after the line set HOME; sh, zsh and bash 3.2 read it with
// the new one. One reading when w has no such ~ or the line kept HOME.
func (v lineVars) homeReadings(w string) []string {
	if t := v.tilde(w); t != w {
		return []string{t, w}
	}
	return []string{w}
}

// lostRead says whether v, a relative name a command reads from a folder
// the guard cannot know, may name a protected file: a part names a
// protected folder or file, where config counts only as the last part (a
// project's src/config is its own). With recursive, the folder itself or
// one above it counts too.
func lostRead(cl *call, v, home string, recursive bool) bool {
	parts := strings.Split(path.Clean(filepath.ToSlash(v)), "/")
	above := true
	for i, p := range parts {
		if p == "." || p == ".." {
			continue
		}
		above = false
		if protectedName(cl, p, home) && (p != "config" || i == len(parts)-1) {
			return true
		}
	}
	return recursive && above
}

// fileReaders read the words that are no option as files; patternFirst
// take a pattern or a script before them (grep PATTERN FILE...).
var (
	fileReaders = map[string]bool{"cat": true, "tac": true, "less": true, "more": true, "head": true, "tail": true, "nl": true,
		"wc": true, "cut": true, "sort": true, "uniq": true, "diff": true, "cmp": true, "od": true, "xxd": true, "hexdump": true,
		"strings": true, "base64": true, "md5": true, "md5sum": true, "shasum": true, "sha1sum": true, "sha256sum": true,
		"file": true, "cp": true, "jq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "awk": true, "gawk": true, "sed": true}
	patternFirst = map[string]bool{"jq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "awk": true, "gawk": true, "sed": true}
)

// fileOperands marks the words of args the program base reads as files:
// for a fileReaders program the words that are no option, after its
// pattern. A bare name among them (cat config) is a file name too.
func fileOperands(base string, args []string) []bool {
	if !fileReaders[base] {
		return nil
	}
	out := make([]bool, len(args))
	pattern, opts := patternFirst[base], true
	for i, a := range args {
		switch {
		case opts && a == "--":
			opts = false
		case opts && len(a) > 1 && a[0] == '-':
		case pattern:
			pattern = false
		default:
			out[i] = true
		}
	}
	return out
}
