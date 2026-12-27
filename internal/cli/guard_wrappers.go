package cli

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// shellKeyword are words that can start a simple command before the
// command itself: `{ unset X; }`, `! unset X`, `if unset X`, `builtin unset X`.
var shellKeyword = map[string]bool{"{": true, "}": true, "!": true, "if": true, "then": true, "else": true, "elif": true, "fi": true,
	"do": true, "done": true, "while": true, "until": true, "builtin": true, "coproc": true, "noglob": true, "nocorrect": true, "function": true}

// program is the command a simple command runs, after shell keywords,
// VAR=value words and wrappers such as sudo, env, time, timeout and nohup.
func program(words []string) (string, []string) {
	at := readWrappers(words, nil).at
	if at < 0 {
		return "", nil
	}
	return words[at], words[at+1:]
}

// wrapperRead is what readWrappers finds in a simple command's words: the
// program's index (-1 for none), the wrapper options the guard does not
// know, the folder a wrapper runs the program in when chdir is set (env -C
// DIR, sudo -D DIR; lostDir or "" when the guard cannot read it), and where
// the NAME=value words stand (the model in guard_shell_text.go): assigns
// are the ones the program gets as variables (in front of it, after the
// keyword time, env's and sudo's own; never an option's value or the word
// a wrapper runs), unsure those of them where shells differ (after zsh's
// nocorrect, noglob or coproc), timeAt the keyword time (-1 for none),
// wrapAt the first wrapper (-1 for none: the ones before it are the
// shell's own), and resets the words that start the program with the
// variables before them reset or changed (sudo, doas, an option of env or
// exec other than a folder).
type wrapperRead struct {
	at      int
	unknown []int
	dir     string
	chdir   bool
	outputs []wrapperFile
	assigns []int
	unsure  []int
	timeAt  int
	wrapAt  int
	resets  []int
}

// wrapperFile is a file a wrapper opens itself (time -o FILE): the value
// and the index of the word that holds it.
type wrapperFile struct {
	at    int
	value string
}

// readWrappers reads words as program does, where each wrapper option the
// guard does not know whose index is in valued takes the next word as its
// value; the others take none.
func readWrappers(words []string, valued map[int]bool) wrapperRead {
	r := wrapperRead{at: -1, timeAt: -1, wrapAt: -1}
	wrapper, pos, modifier, opening := "", 0, "", true
	for i := 0; i < len(words); i++ {
		w := words[i]
		base := filepath.Base(w)
		switch {
		case wrapper == "" && opening && w == "time" && !timeBinary(words[i+1:]):
			// the shell's keyword, in front of a command: time -p X=1 prog
			r.timeAt = i
			if i+1 < len(words) && (words[i+1] == "-p" || words[i+1] == "--") {
				i++
			}
			continue
		case wrapper == "" && shellKeyword[w]:
			switch w {
			case "function":
				i++
			case "builtin", "noglob", "nocorrect", "coproc":
				modifier, opening = w, false
			}
			continue
		case envAssign.MatchString(w):
			opening = false
			switch {
			case wrapper == "" && modifier == "builtin": // builtin X=1 runs the builtin X=1
			case wrapper == "" && modifier != "":
				r.assigns, r.unsure = append(r.assigns, i), append(r.unsure, i)
			case wrapper == "" || wrapper == "env" || wrapper == "sudo":
				r.assigns = append(r.assigns, i)
			}
			continue
		case isWrapper(base) && base != "env":
			wrapper, pos, opening = base, 0, false
			if r.wrapAt < 0 {
				r.wrapAt = i
			}
			if base == "sudo" || base == "doas" {
				r.resets = append(r.resets, i)
			}
			continue
		case base == "env" && i+1 < len(words): // env alone lists the variables
			wrapper, pos, opening = "env", 0, false
			if r.wrapAt < 0 {
				r.wrapAt = i
			}
			continue
		case strings.HasPrefix(w, "-") && i > 0:
			// a wrapper's option, e.g. sudo -u app: skip its value too
			name, value, next, known := wrapperOption(wrapper, w)
			if !known && wrapper != "" {
				r.unknown = append(r.unknown, i)
				next = valued[i]
			}
			if next && i+1 < len(words) {
				i++
				value = words[i]
			}
			if outputOption[wrapper][name] && value != "" {
				r.outputs = append(r.outputs, wrapperFile{i, value})
			}
			if (wrapper == "env" || wrapper == "exec") && w != "--" && !strings.HasPrefix(w, "-C") && !strings.HasPrefix(w, "--chdir") {
				r.resets = append(r.resets, i) // env -i, env -u NAME, exec -c
			}
			switch {
			case chdirOption[wrapper][name]:
				r.dir, r.chdir = value, true
			case mayChdir(wrapper, w, known):
				r.dir, r.chdir = lostDir, true
			}
			continue
		case pos < wrapperPositional[wrapper]:
			pos++
			continue
		}
		r.at = i
		return r
	}
	return r
}

// timeBinary says whether time with the words rest after it is the program
// time, not the shell's keyword: an option other than -p or -- (time -o
// FILE) is GNU time's.
func timeBinary(rest []string) bool {
	return len(rest) > 0 && strings.HasPrefix(rest[0], "-") && rest[0] != "-p" && rest[0] != "--"
}

// assignWords are the words of words the program gets as variables
// (wrapperRead.assigns).
func assignWords(words []string) []string {
	var out []string
	for _, i := range readWrappers(words, nil).assigns {
		out = append(out, words[i])
	}
	return out
}

// wrapperOption reads w, an option word of wrapper: the option in it that
// takes a value ("" for none), that value when w holds it (--chdir=DIR,
// -CDIR), whether the next word is the value instead, and whether the
// guard knows each option in w.
func wrapperOption(wrapper, w string) (name, value string, next, known bool) {
	if w == "-" || w == "--" {
		return "", "", false, true
	}
	if strings.HasPrefix(w, "--") || wholeWordOptions[wrapper] {
		n, v, eq := strings.Cut(w, "=")
		switch {
		case wrapperValue[wrapper][n]:
			return n, v, !eq, true
		case eq || wrapperFlag[wrapper][n]:
			return "", "", false, true
		}
		return "", "", false, false
	}
	for k := 1; k < len(w); k++ {
		o := "-" + w[k:k+1]
		switch {
		case wrapperValue[wrapper][o]:
			return o, w[k+1:], k == len(w)-1, true
		case !wrapperFlag[wrapper][o] && !(wrapper == "nice" && w[k] >= '0' && w[k] <= '9'):
			return "", "", false, false // nice -10 is a flag
		}
	}
	return "", "", false, true
}

// outputOption are the wrapper options that name a file the wrapper
// writes: time -o FILE (GNU time writes its -f text there).
var outputOption = map[string]map[string]bool{"time": {"-o": true, "--output": true}}

// chdirOption are the wrapper options that run the program in another folder.
var chdirOption = map[string]map[string]bool{"env": {"-C": true, "--chdir": true}, "sudo": {"-D": true, "--chdir": true}}

// mayChdir reports whether w, an option of wrapper that is no chdirOption
// itself, may still be one: the start of a long one (GNU takes --ch for
// --chdir), or a cluster the guard does not know (known) holding its letter.
func mayChdir(wrapper, w string, known bool) bool {
	n, _, _ := strings.Cut(w, "=")
	for o := range chdirOption[wrapper] {
		if strings.HasPrefix(o, "--") && len(n) > 2 && n != o && strings.HasPrefix(o, n) ||
			!known && !strings.HasPrefix(w, "--") && strings.Contains(w[1:], o[1:]) {
			return true
		}
	}
	return false
}

// maxReadings is how many other ways of reading a simple command's wrapper
// options the guard checks (wrapperReadings).
const maxReadings = 8

// bodiesUnsure says whether a here-document of done that starts in a
// command output (at: the depth of frames there, or -1) reads otherwise in
// macOS sh and bash, which read its body and end line as code of the
// output: the output ends before its body (fewer frames at the line
// break, depth), or its quotes or parentheses are not in pairs
// (lexerUnsure).
func bodiesUnsure(line string, done []heredoc, at []int, depth int) bool {
	for k, h := range done {
		end := len(line)
		if j := strings.IndexByte(line[h.end:], '\n'); j >= 0 {
			end = h.end + j
		}
		if at[k] >= 0 && (depth < at[k] || lexerUnsure(line, h.body, end)) {
			return true
		}
	}
	return false
}

// lexerUnsure says whether macOS sh and bash (3.2) may end a command
// output elsewhere for line[from:to], a comment or a here-document in it
// that they read as code: a ( or ) not in a pair, a quote or backquote
// left open, a \ at the end of a line, a $'...', or a "..." or `...` that
// holds a \, $ or backquote, which they read in ways of their own.
func lexerUnsure(line string, from, to int) bool {
	depth := 0
	for i := from; i < to; i++ {
		switch c := line[i]; c {
		case '\\':
			if i++; i >= to || line[i] == '\n' {
				return true
			}
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return true
			}
		case '\'', '"', '`':
			k := strings.IndexByte(line[i+1:to], c)
			if k < 0 || c == '\'' && i > 0 && line[i-1] == '$' || c != '\'' && strings.ContainsAny(line[i+1:i+1+k], "\\$`") {
				return true
			}
			i += k + 1
		}
	}
	return depth != 0
}

// readApart says whether the shells read line[i], where the scan s stands,
// in ways of their own: a ( ) { or line break, or a # that starts a word,
// unquoted right inside ${...} (bash, zsh and dash read them as text or
// end the ${ elsewhere, macOS sh and bash end a command output there), any
// $[ (dash reads it as words of its own, the others as arithmetic), and a
// ', $' or " anywhere below a ${...} that stands in "...": bash reads a '
// there as a quote, zsh reads it as text, dash as either by the operator,
// and the shells read a " there as a quote inside the outer one, where the
// guard's own reading of a line's commands and words ends the outer one.
func readApart(s *lineScan, line string, i int, word bool) bool {
	c := line[i]
	return s.q != '\'' && c == '$' && strings.HasPrefix(line[i+1:], "[") ||
		s.q == 0 && s.in() == '}' && (strings.IndexByte("(){\n", c) >= 0 || c == '#' && !word) ||
		(c == '\'' || c == '"' || c == '$' && strings.HasPrefix(line[i+1:], "'")) && s.inQuotedBrace()
}

// arithUnsure says whether the shells may end the arithmetic text (from
// its (( to where arithEnd ends it) at different places: its parentheses
// are not in pairs, it does not end in )), it holds a line break or a
// quote (bash reads one there, also in a ${...} in "...", and ends the
// arithmetic after the quote's end), or a ( of its own stands beside a
// ${, $[, backquote, \ or #, which the shells read in ways of their own
// there.
func arithUnsure(text string) bool {
	text = strings.TrimPrefix(text, "$")
	open := strings.Count(text, "(")
	return open != strings.Count(text, ")") || !strings.HasSuffix(text, "))") || strings.ContainsAny(text, "\n'\"") ||
		open > 2 && (strings.Contains(text, "${") || strings.Contains(text, "$[") || strings.ContainsAny(text, "`\\#"))
}

// outputEndsDiffer says whether the shells may end a command output of raw
// at different places (scanHeredocs), read as written or with its
// continued lines joined, as the shell joins them before it reads words.
func outputEndsDiffer(raw string) bool {
	_, written, _, _ := scanHeredocs(raw)
	_, joined, _, _ := scanHeredocs(joinContinuedLines(raw))
	return written || joined
}

// checkOutputEnds refuses a line with a command output, ${...}, $[...],
// $'...' or arithmetic whose end the shells do not agree on
// (outputEndsDiffer).
func checkOutputEnds(raw string) guardDecision {
	if outputEndsDiffer(raw) {
		return plainFormDeny("the shells do not agree where a command output, a ${...}, a $'...' or an arithmetic expansion on it ends, since they read a ) with no ( of its own such as a case pattern's, a comment or here-document in an output, a ( ) { or # in ${...}, a quote in a ${...} inside \"...\", a quote in arithmetic, a \\' in $'...', $[...], and a backquote inside backquotes each in ways of their own, so they read the rest of the line otherwise",
			"set a value that needs ( ) { # or a quote on a line of its own first and use the plain variable (a quoted pattern keeps its meaning without the outer quotes: y=${x#\"$p\"}, then \"$y\"), write a ' in $'...' as \\x27, write $((...)) for $[...], give each case pattern its own ( or write the choice with if, and keep the quotes and parentheses of a comment or here-document in $( ) in pairs or write that text to a file first")
	}
	return allow()
}

// wrapperReadings are seg and the other ways its wrappers may read: a
// wrapper option the guard does not know may take the next word as its
// value (`nice --adjustment 5 rm`) or not (`sudo -B rm`). In each other way
// the options that take one are joined to it with =, one word to the
// shell, and seg's redirects, which seg itself checks, are left out. It is
// false past maxReadings ways.
func wrapperReadings(seg string) ([]string, bool) {
	raw := rawWords(seg)
	words := shellWords(strings.Join(raw, " "))
	ways := optionWays(words)
	if len(ways) == 0 {
		return []string{seg}, true
	}
	if len(ways) > maxReadings || len(words) != len(raw) {
		return nil, false
	}
	out := []string{seg}
	for _, valued := range ways {
		var b strings.Builder
		for i, w := range raw {
			if i > 0 && valued[i-1] {
				b.WriteByte('=')
			} else if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(w)
		}
		out = append(out, b.String())
	}
	return out, true
}

// optionWays are the ways words' wrapper options the guard does not know
// may take a value, other than program's, where none does: for each, the
// indexes of the options that take the next word.
func optionWays(words []string) []map[int]bool {
	var ways []map[int]bool
	var walk func(valued map[int]bool, from int)
	walk = func(valued map[int]bool, from int) {
		for _, u := range readWrappers(words, valued).unknown {
			if u < from || len(ways) > maxReadings {
				continue
			}
			next := map[int]bool{u: true}
			for k := range valued {
				next[k] = true
			}
			ways = append(ways, next)
			walk(next, u+1)
		}
	}
	walk(nil, 0)
	return ways
}

// wrapperCwd is the folder the program of words runs in: the one a wrapper
// names (env -C DIR, sudo -D DIR), lostDir when the guard cannot read it,
// else cwd; and whether a wrapper names one.
func wrapperCwd(cl *call, words []string, vars lineVars, home, cwd string) (string, bool) {
	r := readWrappers(words, nil)
	switch {
	case !r.chdir:
		return cwd, false
	case r.dir == "" || r.dir == lostDir:
		return lostDir, true
	}
	return cdTarget(cl, "cd", []string{r.dir}, vars, home, cwd), true
}

// programRun is what a simple command may run: the base names of the
// programs, the words they are given, whether the shell globs each,
// whether each holds a value outside quotes, and whether they run under
// xargs.
type programRun struct {
	bases       []string
	words       []string
	globs, bare []bool
	xargs       bool
}

// valueRuns are what a simple command may run whose program word,
// words[0], has the values progs; programs given the same words share one
// run. A value not quoted (split) is split at the line's separators, and
// its fields and the words after it are read as a line is (program): an
// empty value is gone and a wrapper runs the program after it. A program
// that is still a value is one the guard cannot name.
func valueRuns(progs, words []string, globs, bare []bool, split bool, seps string) []programRun {
	var runs []programRun
	add := func(base string, r programRun) {
		for i, o := range runs {
			if o.xargs == r.xargs && slices.Equal(o.words, r.words) && slices.Equal(o.globs, r.globs) && slices.Equal(o.bare, r.bare) {
				if !slices.Contains(o.bases, base) {
					runs[i].bases = append(o.bases, base)
				}
				return
			}
		}
		r.bases = []string{base}
		runs = append(runs, r)
	}
	for _, p := range progs {
		if p == words[0] { // the program written on the line, $ or ` as text
			add(filepath.Base(p), programRun{words: words[1:], globs: globs[1:], bare: bare[1:]})
			continue
		}
		fields := []string{p}
		if split {
			fields = splitAt(p, seps)
		}
		all, allGlobs := slices.Clone(words[1:]), slices.Clone(globs[1:])
		for i := len(fields) - 1; i >= 0; i-- {
			all = slices.Insert(all, 0, strings.ReplaceAll(fields[i], "$", literalDollar))
			allGlobs = slices.Insert(allGlobs, 0, split && wordHasGlob(fields[i]))
		}
		allBare := append(make([]bool, len(fields)), bare[1:]...)
		next, rest := program(all)
		if next == "" {
			continue
		}
		at := len(all) - len(rest)
		base := filepath.Base(next)
		if strings.ContainsAny(next, "$`") || strings.Contains(next, unknownOutput) {
			base = anyProgram
		}
		add(base, programRun{words: rest, globs: allGlobs[at:], bare: allBare[at:], xargs: slices.ContainsFunc(all[:at-1], isXargs)})
	}
	return runs
}

// checkValuePrograms is checkProgram and checkReadWords for a simple command
// whose program word is a value: each program the value may run is checked
// with its own words (valueRuns), and each word with a blank given to a
// program the guard cannot name is read as a shell line, as that program may
// be eval or a shell. It gives the working folder after the command.
func checkValuePrograms(cl *call, seg string, vars, child lineVars, home, cwd string, depth int, plain bool) (string, guardDecision) {
	if !strings.ContainsAny(seg, "$`") && !strings.Contains(seg, unknownOutput) {
		return cwd, allow()
	}
	// a $ in single quotes is text to the program (literalMarks); a \$ still
	// counts as a value here, as a program word nothing else reads
	words, globs, bare := shellWordsFlags(dropRedirects(literalMarks(seg, false)))
	prog, args := program(words)
	if !strings.ContainsAny(prog, "$`") && !strings.Contains(prog, unknownOutput) {
		return cwd, allow()
	}
	first := len(words) - len(args)
	runs := []programRun{{[]string{anyProgram}, args, globs[first:], bare[first:], false}}
	if vars.ownLanguageLookup(prog) {
		name, _ := lookedUp(prog)
		runs[0].bases = []string{name} // "$(command -v python3)": python3's own words
	}
	progs, known := vars.expand(cl, prog, home, cwd)
	seps, _ := vars.separators()
	if _, aliased := vars[aliasVar]; known && !aliased {
		runs = valueRuns(progs, words[first-1:], globs[first-1:], bare[first-1:], bare[first-1], seps)
	} else if !known {
		// a value the guard cannot know: each value expand gives (a part it
		// cannot know taken as itself and as empty, so ${x}y is y too) is
		// a program, and so is the word after each run of values that may
		// all be empty ($A $B prog)
		vals := slices.DeleteFunc(slices.Clone(progs), func(p string) bool { return p == prog })
		runs = append(runs, valueRuns(vals, words[first-1:], globs[first-1:], bare[first-1:], bare[first-1], seps)...)
		for i := first - 1; i+1 < len(words) && i-first+1 < maxValues && (strings.ContainsAny(words[i], "$`") || strings.Contains(words[i], unknownOutput)); i++ {
			runs = append(runs, valueRuns([]string{""}, words[i:], globs[i:], bare[i:], true, seps)...)
		}
	}
	// where seg starts a command (plain), a program the guard cannot name,
	// or a pattern a value gives, is refused before any run is read; the
	// runs are then read as before. A language's own lookup names its
	// program (runs[0] above), so it is not refused.
	plain = plain && !hasNote(vars, splitOutputsVar) // checkWithOutputs
	for _, r := range runs {
		if plain && slices.ContainsFunc(r.bases, func(b string) bool { return b == anyProgram || patternWord(b, true) }) {
			return cwd, plainFormDeny(fmt.Sprintf("the program comes from %s, a value it cannot read before the line runs", shownWord(prog)), writeProgramName)
		}
	}
	after, set := cwd, false
	for _, r := range runs {
		for _, b := range r.bases {
			if d := checkInterpreterCode(cl, b, seg, home, cwd, depth, vars); d.Deny {
				return cwd, d // the code given to the program a value names
			}
			next, d := checkValueProgram(cl, b, r, vars, child, home, cwd, depth)
			if d.Deny {
				return cwd, d
			}
			if set && next != after {
				next = lostDir
			}
			after, set = next, true
		}
	}
	return after, allow()
}

// checkValueProgram is checkValuePrograms for one program b of the run r.
func checkValueProgram(cl *call, b string, r programRun, vars, child lineVars, home, cwd string, depth int) (string, guardDecision) {
	if child == nil {
		child = vars
	}
	switch b {
	case "komando":
		return cwd, allow()
	case anyProgram:
		words := unmarked(r.words)
		for i, w := range words {
			// a word with a blank, or the word after a -c group ($0 -c
			// printenv): a shell may run it as a line
			if !strings.ContainsAny(w, " \t\n") && (i == 0 || !dashC.MatchString(words[i-1])) {
				continue
			}
			if depth >= guardDepth {
				return cwd, tooDeep()
			}
			if d := checkShellIn(cl, w, home, cwd, depth+1, child); d.Deny {
				if !strings.ContainsAny(w, " \t\n") {
					// say why the word was read as a line at all
					return cwd, deny("the program of this line is a value komando's guard cannot know, so the word after %s may run as a shell's line, and as one it is refused: %s. Write the program's name instead of the value", words[i-1], d.Reason)
				}
				return cwd, d
			}
		}
		return cwd, allow()
	}
	// a script runner reads its script again: a $ in it is a value there
	words := unmarked(r.words)
	next, d := checkProgram(cl, b, words, words, r.globs, vars, child, home, cwd, depth, nil)
	if d.Deny {
		return cwd, d
	}
	return next, checkReadWords(cl, b, r.words, r.globs, r.words, vars, home, cwd)
}

func isXargs(w string) bool { return filepath.Base(w) == "xargs" }

// dashC is a group of short options with c in it (-c, -lc, -ec): the
// next word is the line a shell runs.
var dashC = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)

func isWrapper(w string) bool { return wrapperNames[w] }

// wrapperNames are the programs the guard reads as running the program
// after them; the policy's table must hold each (the guard's test of the
// two tables ranges over this one).
var wrapperNames = map[string]bool{"env": true, "sudo": true, "doas": true, "time": true, "nohup": true, "exec": true, "command": true,
	"nice": true, "xargs": true, "timeout": true, "setsid": true, "stdbuf": true, "chrt": true, "ionice": true, "taskset": true,
	"caffeinate": true, "busybox": true, "toybox": true, "unbuffer": true, "rtk": true, "arch": true, "sandbox-exec": true, "xcrun": true,
	"wsl": true, "wsl.exe": true}

// wrapperValue are the wrappers' flags that take the next word as a value.
var wrapperValue = map[string]map[string]bool{
	"env": {"-u": true, "--unset": true, "-C": true, "--chdir": true, "-S": true, "--split-string": true, "-a": true, "--argv0": true,
		"-P": true, "-L": true, "-U": true},
	"sudo": {"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-r": true, "-t": true, "-U": true, "-T": true, "-R": true,
		"--user": true, "--group": true, "--host": true, "--prompt": true, "--close-from": true, "--chdir": true, "--role": true,
		"--type": true, "--other-user": true, "--command-timeout": true, "--chroot": true},
	"doas": {"-u": true, "-C": true, "-a": true},
	"nice": {"-n": true, "--adjustment": true},
	"exec": {"-a": true},
	"time": {"-f": true, "-o": true, "--format": true, "--output": true},
	"xargs": {"-I": true, "-n": true, "-P": true, "-L": true, "-d": true, "-E": true, "-s": true, "-a": true, "-J": true, "-R": true, "-S": true,
		"--max-args": true, "--max-procs": true, "--delimiter": true, "--max-chars": true, "--arg-file": true, "--process-slot-var": true},
	"timeout":    {"-s": true, "--signal": true, "-k": true, "--kill-after": true},
	"stdbuf":     {"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true},
	"ionice":     {"-c": true, "-n": true, "-p": true, "-P": true, "-u": true, "--class": true, "--classdata": true, "--pid": true, "--pgid": true, "--uid": true},
	"chrt":       {"-T": true, "-P": true, "-D": true, "--sched-runtime": true, "--sched-period": true, "--sched-deadline": true},
	"caffeinate": {"-t": true, "-w": true},
	// macOS: arch -arch NAME, -e NAME=VALUE, -d NAME; sandbox-exec's
	// profile; xcrun's SDK and toolchain
	"arch":         {"-arch": true, "-e": true, "-d": true},
	"sandbox-exec": {"-f": true, "-n": true, "-p": true, "-D": true},
	"xcrun":        {"-sdk": true, "--sdk": true, "-toolchain": true, "--toolchain": true},
	// Windows: wsl.exe runs the command after its options (and --) inside
	// WSL; -e runs the next word without a shell, so it is a flag here
	"wsl":     wslValue,
	"wsl.exe": wslValue,
}

// wslValue are wsl.exe's options that take the next word as a value.
var wslValue = map[string]bool{"-d": true, "--distribution": true, "-u": true, "--user": true, "--cd": true, "--shell-type": true}

// wslFlag are wsl.exe's options that take no value.
var wslFlag = map[string]bool{"-e": true, "--exec": true, "--system": true}

// wholeWordOptions are the wrappers whose single-dash options are whole
// words (arch -arm64, xcrun -sdk NAME), not groups of letters.
var wholeWordOptions = map[string]bool{"arch": true, "xcrun": true}

// wrapperFlag are the wrappers' options that take no value. An option in
// neither table is read both ways (wrapperReadings).
var wrapperFlag = map[string]map[string]bool{
	"env": {"-i": true, "-0": true, "-v": true, "--ignore-environment": true, "--null": true, "--debug": true, "--block-signal": true,
		"--default-signal": true, "--ignore-signal": true, "--list-signal-handling": true},
	"sudo": {"-A": true, "-B": true, "-b": true, "-E": true, "-e": true, "-H": true, "-i": true, "-K": true, "-k": true, "-l": true, "-N": true,
		"-n": true, "-P": true, "-S": true, "-s": true, "-V": true, "-v": true, "--askpass": true, "--background": true, "--bell": true,
		"--edit": true, "--login": true, "--list": true, "--non-interactive": true, "--no-update": true, "--preserve-env": true,
		"--preserve-groups": true, "--remove-timestamp": true, "--reset-timestamp": true, "--set-home": true, "--shell": true,
		"--stdin": true, "--validate": true, "--version": true},
	"doas":    {"-n": true, "-s": true, "-L": true},
	"exec":    {"-c": true, "-l": true},
	"command": {"-p": true, "-v": true, "-V": true},
	"time":    {"-p": true, "-l": true, "-v": true, "-a": true, "-q": true, "-h": true, "--portability": true, "--verbose": true, "--append": true, "--quiet": true},
	"xargs": {"-0": true, "-r": true, "-t": true, "-p": true, "-x": true, "-o": true, "-e": true, "-i": true, "-l": true, "--null": true,
		"--no-run-if-empty": true, "--verbose": true, "--interactive": true, "--exit": true, "--open-tty": true, "--replace": true,
		"--max-lines": true, "--eof": true},
	"timeout":    {"-v": true, "-f": true, "-p": true, "--foreground": true, "--preserve-status": true, "--verbose": true},
	"setsid":     {"-c": true, "-f": true, "-w": true, "--ctty": true, "--fork": true, "--wait": true},
	"caffeinate": {"-d": true, "-i": true, "-m": true, "-s": true, "-u": true},
	"arch":       {"-arm64": true, "-arm64e": true, "-x86_64": true, "-x86_64h": true, "-i386": true, "-c": true, "-32": true, "-64": true},
	"xcrun": {"-r": true, "--run": true, "-l": true, "--log": true, "-n": true, "--no-cache": true, "-k": true, "--kill-cache": true,
		"-v": true, "--verbose": true},
	"ionice":  {"-t": true, "--ignore": true},
	"taskset": {"-a": true, "-c": true, "-p": true, "--all-tasks": true, "--cpu-list": true, "--pid": true},
	"chrt": {"-a": true, "-m": true, "-p": true, "-v": true, "-b": true, "-d": true, "-f": true, "-i": true, "-o": true, "-r": true, "-R": true,
		"--all-tasks": true, "--max": true, "--pid": true, "--verbose": true, "--batch": true, "--deadline": true, "--fifo": true,
		"--idle": true, "--other": true, "--rr": true, "--reset-on-fork": true},
	"unbuffer": {"-p": true},
	"wsl":      wslFlag,
	"wsl.exe":  wslFlag,
}

// wrapperPositional are the wrappers that take words before the program:
// timeout DURATION, chrt PRIORITY, taskset MASK.
var wrapperPositional = map[string]int{"timeout": 1, "chrt": 1, "taskset": 1}

func isShell(base string) bool {
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish":
		return true
	}
	return false
}

// shellScript is the script a shell's arguments give with -c, or "": -c can
// come in a cluster (`bash -lc`, `sh -ec`), and options and their values
// (`-o pipefail`, `--`) can come between it and the script.
func shellScript(args []string) string {
	c := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if c && i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case a == "--rcfile" || a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if a[0] == '-' && strings.ContainsRune(a[1:], 'c') {
				c = true
			}
			if strings.ContainsAny(a[1:], "oO") {
				i++ // -o pipefail
			}
		default:
			if c {
				return a
			}
			return "" // a script file
		}
	}
	return ""
}

// scriptOption are programs that run the text of their -c (or --command)
// option as a shell line.
var scriptOption = map[string]bool{"script": true, "su": true, "runuser": true, "flock": true}

// commandScript is the shell line base ARGS runs: watch's words after its
// options, the -c text of a scriptOption program, or the command BSD's
// script FILE COMMAND runs; "" when there is none.
func commandScript(base string, args []string) string {
	if base == "script" && !slices.ContainsFunc(args, func(a string) bool { return a == "-c" || strings.HasPrefix(a, "--command") }) {
		for i, a := range args {
			if !strings.HasPrefix(a, "-") {
				if i+1 < len(args) {
					return findCommandLine(args[i+1:], "{}")
				}
				return ""
			}
		}
		return ""
	}
	if base == "watch" {
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-n" || a == "--interval" || a == "-q" || a == "--equexit":
				i++
			case a == "--":
				return strings.Join(args[i+1:], " ")
			case !strings.HasPrefix(a, "-"):
				return strings.Join(args[i:], " ")
			}
		}
		return ""
	}
	for i, a := range args {
		if (a == "-c" || a == "--command") && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "--command="); ok {
			return v
		}
	}
	return ""
}

// checkSplitArgs checks the program base again with each of its args that
// is a variable outside quotes ($NAME, ${NAME}) put in as the fields of
// each value the guard knows, or reads, for it: bash $X runs the -c line X
// holds. Past maxValues readings of all of them together, each variable is
// read on its own, the other words as written.
func checkSplitArgs(cl *call, base, seg string, args []string, vars, child lineVars, home, cwd string, depth int) guardDecision {
	_, _, bare := shellWordsFlags(dropRedirects(seg))
	first := len(bare) - len(args)
	if first < 0 {
		return allow()
	}
	seps, _ := vars.separators()
	alts := make([][][]string, len(args))
	total, changed := 1, false
	for i, a := range args {
		alts[i] = [][]string{{a}}
		if name := plainVarRef(a); name != "" && bare[first+i] {
			if vals, _ := vars.values(cl, name, home, cwd); len(vals) > 0 {
				alts[i], changed = nil, true
				for _, val := range vals {
					alts[i] = append(alts[i], splitAt(val, seps))
				}
			}
		}
		total = min(total*len(alts[i]), maxValues+1)
	}
	if !changed {
		return allow()
	}
	var readings [][]string
	if total <= maxValues {
		readings = [][]string{nil}
		for _, alt := range alts {
			var next [][]string
			for _, r := range readings {
				for _, a := range alt {
					next = append(next, append(slices.Clone(r), a...))
				}
			}
			readings = next
		}
	} else {
		for i, alt := range alts {
			for _, a := range alt {
				r := append(slices.Clone(args[:i]), a...)
				readings = append(readings, append(r, args[i+1:]...))
			}
		}
	}
	for _, r := range readings {
		if _, d := checkProgram(cl, base, r, r, make([]bool, len(r)), vars, child, home, cwd, depth, nil); d.Deny {
			return d
		}
	}
	return allow()
}

// plainVarRef is the name of a word that is one variable, $NAME, ${NAME}
// or an array's element ${NAME[i]} (values reads it with NAME's value), or
// "".
func plainVarRef(w string) string {
	name := strings.TrimPrefix(w, "$")
	if name == w {
		return ""
	}
	braced := strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}")
	if braced {
		name = name[1 : len(name)-1]
	}
	if i := strings.IndexByte(name, '['); braced && i > 0 && strings.HasSuffix(name, "]") && varName.MatchString(name[:i]) {
		return name
	}
	if !varName.MatchString(name) {
		return ""
	}
	return name
}
