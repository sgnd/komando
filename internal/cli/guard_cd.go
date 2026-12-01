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
	vars := startVars(line, outer)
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
	start, startCwd, moved, own, inFront := maps.Clone(vars), cwd, false, ownTexts{}, lineVars{}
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
	end, feeds := 0, &feedReader{raw: raw} // the hidden shells fed text, read as sh at the end
	for _, seg := range splitShell(line) {
		if len(dirs) > maxDirs { // a command runs after them: one check for each folder is too many
			return deny("the line moves between folders in more ways than komando's guard follows (more than %d); run its commands as separate lines", maxDirs)
		}
		if at := strings.Index(line[end:], seg); at >= 0 {
			end += at + len(seg)
		}
		mwords, _ := shellWordsGlob(dropRedirects(seg))
		inFront.addShellPrefix(cl, mwords, vars, home, oneDir(dirs))
		if d := feeds.add(cl, line, seg, end, mwords, vars, home, oneDir(dirs)); d.Deny {
			return d
		}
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
	hcwd, hvars := handedContext(cl, start, vars, inFront, home, startCwd, moved)
	if d := feeds.check(cl, home, hcwd, depth, hvars, own); d.Deny {
		return d
	}
	return checkHandedText(cl, raw, home, hcwd, depth, hvars, own)
}

// startVars are the variables checkShellIn starts line with: a copy of
// outer (for a script a command runs, its view: commandView), with the
// aliases line makes (this code is read after the alias was made), and
// redefinedVar when line redefines a command or names a trusted program.
func startVars(line string, outer lineVars) lineVars {
	vars := maps.Clone(outer)
	if vars == nil {
		vars = lineVars{}
	}
	vars.aliasesFrom(line, -1)
	if redefines.MatchString(line) || namesTrusted(line) {
		vars[redefinedVar] = nil
	}
	return vars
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
		"file": true, "cp": true, "jq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "awk": true, "gawk": true, "sed": true,
		"ugrep": true, "ag": true, "ack": true, "ack-grep": true, "look": true, "paste": true, "rev": true, "fold": true, "pr": true,
		"expand": true, "unexpand": true, "fmt": true, "column": true, "comm": true, "join": true, "iconv": true, "split": true,
		"csplit": true, "shuf": true, "tsort": true, "ptx": true, "sum": true, "cksum": true, "b2sum": true, "sha224sum": true,
		"sha384sum": true, "sha512sum": true, "base32": true, "basenc": true, "hd": true, "vis": true, "dd": true, "tar": true,
		"bsdtar": true, "gtar": true, "zip": true, "zcat": true, "gzcat": true, "bzcat": true, "xzcat": true, "zstdcat": true,
		"zless": true, "zmore": true, "gzip": true, "bzip2": true, "xz": true, "zstd": true, "lz4": true, "bat": true, "batcat": true,
		"view": true, "vi": true, "vim": true, "nvim": true, "nano": true, "emacs": true, "ed": true, "ex": true}
	patternFirst = map[string]bool{"jq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "awk": true, "gawk": true, "sed": true,
		"ugrep": true, "ag": true, "ack": true, "ack-grep": true, "look": true}
)

// valueAny, valuePattern and valueFile are what an option's value is: any
// value, the program's pattern or script (grep -e), or a file it reads
// (grep -f).
const (
	valueAny = iota + 1
	valuePattern
	valueFile
)

// readerOptions are the options of patternFirst programs that take a
// value, by letter or long name. Only options that take one in every
// version are listed: a listed option hides its value word from the file
// check. A pattern or file option gives the pattern, so the first word
// that is no option is a file then. grep's --context is not listed: macOS
// grep takes its value only joined (--context=3), and the next word is the
// pattern there.
var readerOptions = func() map[string]map[string]int {
	grep := map[string]int{"e": valuePattern, "regexp": valuePattern, "f": valueFile, "file": valueFile, "exclude-from": valueFile,
		"A": valueAny, "B": valueAny, "C": valueAny, "m": valueAny, "d": valueAny, "D": valueAny, "after-context": valueAny,
		"before-context": valueAny, "max-count": valueAny, "directories": valueAny, "devices": valueAny,
		"include": valueAny, "exclude": valueAny, "exclude-dir": valueAny, "label": valueAny, "binary-files": valueAny}
	awk := map[string]int{"f": valueFile, "file": valueFile, "v": valueAny, "assign": valueAny, "F": valueAny, "field-separator": valueAny}
	return map[string]map[string]int{"grep": grep, "egrep": grep, "fgrep": grep, "ugrep": grep,
		"rg": {"e": valuePattern, "regexp": valuePattern, "f": valueFile, "file": valueFile, "ignore-file": valueFile, "g": valueAny,
			"glob": valueAny, "iglob": valueAny, "t": valueAny, "type": valueAny, "T": valueAny, "type-not": valueAny,
			"A": valueAny, "B": valueAny, "C": valueAny, "after-context": valueAny, "before-context": valueAny, "context": valueAny,
			"m": valueAny, "max-count": valueAny, "M": valueAny, "max-columns": valueAny, "j": valueAny, "threads": valueAny,
			"E": valueAny, "encoding": valueAny, "r": valueAny, "replace": valueAny, "d": valueAny, "max-depth": valueAny},
		"sed": {"e": valuePattern, "expression": valuePattern, "f": valueFile, "file": valueFile},
		"awk": awk, "gawk": awk, "jq": {"f": valueFile, "from-file": valueFile}}
}()

// fileOperands marks the words of args the program base reads as files:
// for a fileReaders program the words that are no option, after its
// pattern, and the file an option names (grep -f FILE, dd if=FILE). Each
// mark is where the name starts in the word (-1: no file; 2 in -fFILE).
// paths says whether a word that is no option names a file: without one,
// a recursive grep or rg reads the folder it runs in.
func fileOperands(base string, args []string) (marks []int, paths bool) {
	if !fileReaders[base] {
		return nil, false
	}
	marks = make([]int, len(args))
	for i := range marks {
		marks[i] = -1
	}
	opts := readerOptions[base]
	pattern, end := patternFirst[base], false
	// value is the option kind's mark on the value word i+1 when the
	// option word i holds no value (at is past its end)
	value := func(i, at, kind int) int {
		pattern = pattern && kind == valueAny
		switch {
		case at < len(args[i]):
			if kind == valueFile {
				marks[i] = at
			}
		case i+1 < len(args):
			if kind == valueFile {
				marks[i+1] = 0
			}
			return i + 1
		}
		return i
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !end && a == "--":
			end = true
		case !end && strings.HasPrefix(a, "--"):
			name, _, joined := strings.Cut(a[2:], "=")
			if kind := opts[name]; kind != 0 && joined {
				value(i, 0, kind) // checkReadWords reads --file=FILE as FILE
			} else if kind != 0 {
				i = value(i, len(a), kind)
			}
		case !end && len(a) > 1 && a[0] == '-':
			for k := 1; k < len(a); k++ {
				if kind := opts[a[k:k+1]]; kind != 0 {
					i = value(i, k+1, kind)
					break
				}
			}
		case base == "dd":
			if strings.HasPrefix(a, "if=") {
				marks[i] = 3
			}
		case pattern:
			pattern = false
		default:
			marks[i], paths = 0, true
		}
	}
	return marks, paths
}

// lostReadWhy is the refusal of a relative name read from a folder the
// guard cannot know.
const lostReadWhy = "%s names a file in the folder a cd on this line moved to, which komando's guard cannot know before the line runs; read it by its full path"

// lostOperand is the name v (the value of argument k) gives a file a
// program reads in the folder cwd, and whether it is a file operand
// (fileOperands' marks) there: only in a folder the guard cannot know
// (lostDir), where a bare name may be a protected file. A name after an
// option's letters (-fFILE, dd if=FILE) starts at its mark; a long
// option's (--file=FILE) has mark 0, as checkReadWords reads it as FILE.
func lostOperand(v, cwd string, k int, marks []int) (string, bool) {
	if cwd != lostDir || k < 0 || k >= len(marks) || marks[k] < 0 {
		return v, false
	}
	if at := marks[k]; at > 0 && at <= len(v) {
		return v[at:], true
	}
	return v, true
}

// readsHere are the recursive readers that read the folder they run in
// when no word names a file or folder (grep -r PATTERN, rg PATTERN).
var readsHere = map[string]bool{"grep": true, "egrep": true, "fgrep": true, "ugrep": true, "rg": true, "ag": true, "ack": true, "ack-grep": true}

// checkLostRedirects refuses a redirect's word with a protected name in a
// folder the guard cannot know (lostDir): the shell opens the file there
// (cat < config after cd ~/.kube), and a program may read a here-string's
// word as a file name (xargs cat <<< config). A write there is refused
// before, by checkWritten.
func checkLostRedirects(cl *call, words []string, vars lineVars, home, cwd string) guardDecision {
	if cwd != lostDir {
		return allow()
	}
	for _, w := range words {
		values, _ := vars.expand(cl, w, home, cwd)
		for _, v := range values {
			if !filepath.IsAbs(guardPath(cl, v, home)) && lostRead(cl, v, home, false) {
				return deny(lostReadWhy, w)
			}
		}
	}
	return allow()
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

// hiddenFeed is seg, a shell komando's reader of handed text does not see
// as one (runsScriptNow's hidden: named by a value, or behind busybox or
// toybox) that reads its script from its input while the line hands it
// text there (a here-document, a here-string, a pipe), with its program
// written as sh and busybox or toybox left out: the text it is fed is then
// read as for a shell named outright (feedReader). ok is false for any
// other command; fed is "" when the guard cannot place the words in seg.
// seg is the command of line that ends at line[end:], words its words.
func hiddenFeed(cl *call, line, seg string, end int, words []string, vars lineVars, home, cwd string) (fed string, ok bool) {
	_, _, hidden := vars.runsScriptNow(cl, words, home, cwd)
	if !hidden {
		return "", false
	}
	if _, args := program(words); !interactiveShell(args) {
		return "", false // a -c text or a script file: read as such
	}
	before := strings.TrimRight(line[:max(0, end-len(seg))], " \t")
	piped := strings.HasSuffix(before, "|") && !strings.HasSuffix(before, "||")
	if !piped && !strings.Contains(seg, "<<") {
		return "", false
	}
	raw := rawWords(dropRedirects(seg))
	at := readWrappers(words, nil).at
	if len(raw) != len(words) || at < 0 {
		return "", true
	}
	var b strings.Builder
	cur := 0
	for i, tok := range raw {
		k := strings.Index(seg[cur:], tok)
		if k < 0 {
			return "", true
		}
		b.WriteString(seg[cur : cur+k])
		switch base := filepath.Base(words[i]); {
		case i == at:
			b.WriteString("sh")
		case i < at && (base == "busybox" || base == "toybox"):
		default:
			b.WriteString(tok)
		}
		cur += k + len(tok)
	}
	b.WriteString(seg[cur:])
	return b.String(), true
}

// feedEdit is where a hidden shell's command stands in a raw line, and
// its text as hiddenFeed gives it.
type feedEdit struct {
	start, end int
	text       string
}

// feedReader collects the hidden shells of the raw line raw that the line
// feeds text (hiddenFeed), each placed in raw after the one before, and
// reads the line with them written as sh (check).
type feedReader struct {
	raw    string
	rawEnd int
	edits  []feedEdit
}

// add places the command seg of line (ending at line[end:], words its
// words) in raw, and keeps it when it is a hidden shell fed text; one the
// guard cannot place is refused.
func (f *feedReader) add(cl *call, line, seg string, end int, words []string, vars lineVars, home, cwd string) guardDecision {
	at := strings.Index(f.raw[f.rawEnd:], seg)
	if at >= 0 {
		at += f.rawEnd
		f.rawEnd = at + len(seg)
	}
	fed, ok := hiddenFeed(cl, line, seg, end, words, vars, home, cwd)
	switch {
	case !ok:
	case fed == "" || at < 0:
		return deny("the line hands text to a shell that komando's guard does not read as one (behind busybox or toybox, or named by a variable or a command output), in a form it cannot place; run the shell by its name, or give the text with -c")
	default:
		f.edits = append(f.edits, feedEdit{at, at + len(seg), fed})
	}
	return allow()
}

// check reads the text handed on by raw with each kept command written as
// sh, as checkHandedText reads a line.
func (f *feedReader) check(cl *call, home, cwd string, depth int, vars lineVars, own ownTexts) guardDecision {
	if f.edits == nil {
		return allow()
	}
	line := f.raw
	for i := len(f.edits) - 1; i >= 0; i-- {
		e := f.edits[i]
		line = line[:e.start] + e.text + line[e.end:]
	}
	return checkHandedText(cl, line, home, cwd, depth, vars, own)
}
