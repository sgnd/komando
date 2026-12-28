package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// guideGuardCmd is the hook an agent harness runs before each tool call. It
// reads the call as JSON on stdin and answers in the harness's hook format.
// A hook input it cannot read (a read error, text that is not JSON, JSON
// whose shape cannot hold Claude Code's tool call, a Claude Code Bash
// command that is not text) is refused, and so is a call over
// guardInputMax, which it cannot read whole, and a check that does not
// finish in guardBudget or that crashes.
func guideGuardCmd() *cobra.Command {
	var agent string
	c := &cobra.Command{
		Use:    "guard",
		Short:  "Stop AI agent tool calls that would read secrets on this computer",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			_, err := cl.out.W.Write(guardHook(cl, agent))
			return err
		}),
	}
	c.Flags().StringVar(&agent, "for", "", "the harness: claude (default), cursor, gemini or codex")
	return c
}

// guardHookArgs is the harness named by args when they are a hook line's
// own words (guide guard, with --for H or --for=H), the form
// guardHookLine writes. Such a call runs the guard alone (runGuardHook):
// no command tree, store or vault, which every agent tool call would
// otherwise open. Any other form runs as the command.
func guardHookArgs(args []string) (agent string, ok bool) {
	if len(args) < 2 || args[0] != "guide" || args[1] != "guard" {
		return "", false
	}
	switch rest := args[2:]; {
	case len(rest) == 0:
		return "", true
	case len(rest) == 2 && rest[0] == "--for":
		return rest[1], true
	case len(rest) == 1 && strings.HasPrefix(rest[0], "--for="):
		return strings.TrimPrefix(rest[0], "--for="), true
	}
	return "", false
}

// runGuardHook answers one hook call on cl as guideGuardCmd does, and
// its exit code: a harness refuses the call when the answer cannot be
// written.
func runGuardHook(cl *call, agent string) int {
	if _, err := cl.out.W.Write(guardHook(cl, agent)); err != nil {
		fmt.Fprintf(cl.out.Err, "Error: komando's guard could not write its answer: %v\n", err)
		return 1
	}
	return 0
}

// guardMemory and guardProcs cap one guard process: many agent sessions
// run a guard on every tool call, all at once.
const (
	guardMemory = 64 << 20
	guardProcs  = 2
)

// limitGuardProcess caps this process when it runs only the guard hook.
func limitGuardProcess(args []string) {
	if _, ok := guardHookArgs(args); ok {
		debug.SetMemoryLimit(guardMemory)
		runtime.GOMAXPROCS(guardProcs)
	}
}

// guardBudget is how long the guard may take for one call: under every
// harness's own hook time limit (Gemini's is 5s), so the guard answers.
var guardBudget = 3 * time.Second

// guardHook is the guard's answer to the hook input on stdin, in agent's
// format; nil lets the call through.
func guardHook(cl *call, agent string) []byte {
	if agent == "" {
		agent = "claude"
	}
	decide, budget := guardDecide, guardBudget
	done := make(chan guardDecision, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- deny("the check stopped with an internal error, so the call is refused")
			}
		}()
		done <- decide(cl, agent)
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case d := <-done:
		return guardAnswer(agent, d)
	case <-timer.C:
		return guardAnswer(agent, deny("the check did not finish in %v, so the call is refused; try it again", budget))
	}
}

// guardDecide reads one hook input and decides it for every home komando
// guards: the first denial wins.
var guardDecide = func(cl *call, agent string) guardDecision {
	b, err := io.ReadAll(io.LimitReader(cl.stdin, guardInputMax+1))
	if len(b) > guardInputMax {
		return deny("the tool call is too large for komando's guard to check (over 4 MiB)")
	}
	if err != nil {
		return deny("komando's guard could not read the tool call (%v), so the call is refused", err)
	}
	if !json.Valid(b) {
		return deny("komando's guard could not read the tool call: it is not JSON, so the call is refused")
	}
	var in struct {
		Tool  string         `json:"tool_name"`
		Input map[string]any `json:"tool_input"`
		Cwd   string         `json:"cwd"`
	}
	if agent == "claude" && json.Unmarshal(b, &in) != nil {
		return deny("komando's guard could not read the tool call: it is not the JSON Claude Code sends, so the call is refused")
	}
	if c, ok := in.Input["command"]; ok && in.Tool == "Bash" && !isString(c) {
		return deny("komando's guard could not read the tool call: its command is not text, so the call is refused")
	}
	d := allow()
	for _, home := range guardHomes() {
		if d.Deny {
			break
		}
		if agent == "claude" {
			d = checkTool(cl, in.Tool, in.Input, home, hookCwd(in.Cwd))
		} else {
			d = guardAgent(cl, agent, b, home)
		}
	}
	return d
}

// guardInputMax is the most of one hook input the guard reads; a larger
// call is refused, as one the guard cannot check whole.
const guardInputMax = 4 << 20

// hookCwd is the working folder a hook input names, when it is a usable one.
func hookCwd(cwd string) string {
	if !filepath.IsAbs(cwd) {
		return ""
	}
	return filepath.Clean(cwd)
}

// readOnlyPrograms only look at the paths they name; a redirect of their
// output is checked on its own. Programs that read in one form and write
// in another are in readsOnly.
var readOnlyPrograms = map[string]bool{"cat": true, "less": true, "more": true, "head": true, "tail": true, "grep": true, "cut": true,
	"egrep": true, "fgrep": true, "rg": true, "ls": true, "stat": true, "file": true, "wc": true, "diff": true, "cmp": true,
	"readlink": true, "realpath": true, "which": true, "type": true, "command": true, "test": true, "[": true, "jq": true,
	"echo": true, "printf": true, "md5": true, "md5sum": true, "shasum": true, "sha256sum": true, "cd": true, "pushd": true}

// redirectTarget is what a shell segment writes with >, >>, >|, zsh's >!
// or >&: a file, or after >& an output it copies or closes (redirectFiles).
var redirectTarget = regexp.MustCompile(`[0-9&]?>>?([|&!]?)\s*("[^"]*"|'[^']*'|[^\s;&|<>()]+)`)

// outputNumber is the word after >& that copies or closes an output (2>&1,
// >&2, 2>&-) instead of naming a file.
var outputNumber = regexp.MustCompile(`^([0-9]+-?|-)$`)

// redirectFiles are the files s writes through a redirect.
func redirectFiles(s string) []string {
	var files []string
	for _, m := range redirectTarget.FindAllStringSubmatch(s, -1) {
		if m[1] == "&" && outputNumber.MatchString(m[2]) {
			continue
		}
		files = append(files, strings.Trim(m[2], `"'`))
	}
	return files
}

// redirectWrites are the files a simple command's redirects open for
// writing (>, >>, >|, zsh's >!, N>, <> and >&FILE), as the shell reads
// them: a > in quotes is text, and quotes around the name are removed. For each, glob
// says the shell expands it, as shellWordsGlob does. The shell opens them,
// whatever the program is.
func redirectWrites(seg string) (files []string, globs []bool) {
	var cur strings.Builder
	var q rune
	escaped, target, afterGT, inWord, glob, brace := false, false, false, false, false, false
	flush := func() {
		if target && (cur.Len() > 0 || inWord) {
			files = append(files, cur.String())
			globs = append(globs, glob || brace && strings.Contains(cur.String(), ","))
			target = false
		}
		cur.Reset()
		inWord, glob, brace = false, false, false
	}
	for _, r := range seg {
		gt := afterGT
		afterGT = false
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && q != '\'':
			escaped, inWord = true, true
		case q != 0:
			if r == q {
				q = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			q, inWord = r, true
		case r == '>':
			flush()
			target, afterGT = true, true
		case gt && (r == '&' || r == '|' || r == '!'):
			afterGT = true // >&FILE, >|FILE and >!FILE: the file follows
		case r == ' ' || r == '\t' || r == '<':
			flush()
		default:
			glob = glob || strings.ContainsRune("*?[", r)
			brace = brace || r == '{'
			cur.WriteRune(r)
			inWord = true
		}
	}
	flush()
	return files, globs
}

// writingPrograms change the files their arguments name.
var writingPrograms = map[string]bool{"cp": true, "mv": true, "ln": true, "link": true, "install": true, "tee": true,
	"dd": true, "truncate": true, "chmod": true, "chown": true, "chgrp": true, "rm": true, "rmdir": true, "unlink": true,
	"shred": true, "touch": true, "mkdir": true, "mkfifo": true, "rsync": true, "patch": true, "sponge": true, "rename": true,
	"ditto": true, "gzip": true, "gunzip": true, "bzip2": true, "bunzip2": true, "xz": true, "unxz": true, "zstd": true,
	"unzstd": true, "lz4": true, "compress": true, "uncompress": true, "ed": true, "ex": true, "split": true, "csplit": true,
	"zip": true, "plutil": true, "xattr": true, "trash": true}

// writesFiles says whether the program base, run with args, changes the
// files its arguments name: a writing program, sed, sort, uniq or awk in a
// form that writes (readerArgs), or less with a log file.
func writesFiles(base string, args []string) bool {
	if writingPrograms[base] {
		return !plutilReads(base, args)
	}
	if base == "less" {
		return slices.ContainsFunc(args, func(a string) bool {
			return strings.HasPrefix(a, "-o") || strings.HasPrefix(a, "-O") || strings.HasPrefix(a, "--log-file") || strings.HasPrefix(a, "--LOG-FILE")
		})
	}
	if _, ok := readerSpecs[base]; ok && base != "go" {
		_, reads := readerArgs(base, args)
		return !reads
	}
	return false
}

// checkWrites refuses a command that writes a file the guard cannot name
// before the line runs, a secret path or a guard file: each file its
// redirects open, whatever the program is, and each argument of a program
// that writes the files its arguments name (writesFiles) or whose name the
// guard cannot read. The program's words are seg's without its redirects.
// The shell opens the redirects in its folder cwd; the program runs in run
// (env -C, sudo -D), where its arguments name files.
func checkWrites(cl *call, seg string, vars lineVars, home, cwd, run string) guardDecision {
	d := checkWritesIn(cl, literalMarks(seg, true), vars, home, cwd, run)
	d.Reason = unmark(d.Reason)
	return d
}

// literalDollar and literalTilde stand for a $ and a ~ the shell gives the
// program as text: private-use characters, which no shell line a person
// writes holds.
const (
	literalDollar = "\ue001"
	literalTilde  = "\ue002"
)

// literalMarks is seg with each $ and ~ the shell gives the program as
// text written as literalDollar and literalTilde: a $ or ~ in single
// quotes or after a backslash, a ~ in double quotes, and a $ right before
// a backslash or the double quote that closes it ("$"HOME is $HOME as
// text). expand then reads no value there ('{print $1}'), and reads such
// a word both as written and with its marks, as text: '~/x' is x in a
// folder named ~ of the working folder, not in the home folder. Without
// all, only a $ in single quotes is marked.
func literalMarks(seg string, all bool) string {
	var b strings.Builder
	var q rune
	escaped := false
	rs := []rune(seg)
	for i, r := range rs {
		next := rune(0)
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		text := false
		switch {
		case escaped:
			escaped, text = false, true
		case r == '\\' && q != '\'':
			escaped = true
		case q == '\'' && r == '\'':
			q = 0
		case q == '\'':
			text = true
		case q == '"' && r == '"':
			q = 0
		case q == '"':
			text = r == '~' || r == '$' && (next == '"' || next == '\\')
		case r == '\'' || r == '"':
			q = r
		case r == '$':
			text = next == '\\'
		}
		switch {
		case text && r == '$' && (all || q == '\''):
			b.WriteString(literalDollar)
		case text && r == '~' && all:
			b.WriteString(literalTilde)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// checkTildeForms refuses a line with a ~ that shells read apart: bash and
// dash read it as text where empty quotes stand right before it, or quotes
// or a backslash before its first / (~"/x", ~\/x), zsh as the home folder.
// komando's guard does not know which shell runs the line. Such a ~ is
// looked for where a word starts, and after an = or a : outside quotes
// (x=~'/y'). The command of a command output is read as a line of its
// own, whose quotes start anew, also inside "...".
func checkTildeForms(line string) guardDecision {
	var q byte
	start := true
	for i := 0; i < len(line); i++ {
		c := line[i]
		if q == 0 && start {
			j := i
			for strings.HasPrefix(line[j:], "''") || strings.HasPrefix(line[j:], `""`) {
				j += 2
			}
			if j < len(line) && line[j] == '~' {
				k := j + 1
				for k < len(line) && !strings.ContainsRune("/ \t\n;&|()<>:", rune(line[k])) && !strings.ContainsRune(`'"\`, rune(line[k])) {
					k++
				}
				if j > i || k < len(line) && strings.ContainsRune(`'"\`, rune(line[k])) {
					return deny("a ~ on the line is next to a quote or a backslash, which bash reads as text and zsh as the home folder (%s); write ~/ and the path plainly, or quote the whole word", line[i:min(len(line), k+1)])
				}
			}
		}
		start = false
		switch {
		case q == '\'' && c == '\'', q == '"' && c == '"':
			q = 0
		case q == '"' && c == '\\':
			i++
		case q != '\'' && (c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '('):
			end, bodyEnd := outputEnd(line, i)
			if d := checkTildeForms(outputCommand(line, i, bodyEnd, q == '"')); d.Deny {
				return d
			}
			i = end - 1
		case q != 0:
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			q = c
		default:
			start = strings.ContainsRune(" \t\n;&|()<>=:", rune(c))
		}
	}
	return allow()
}

// unmark is s with each literalDollar and literalTilde the character it
// stands for again.
func unmark(s string) string {
	return strings.NewReplacer(literalDollar, "$", literalTilde, "~").Replace(s)
}

// unmarked is words with each mark of literalMarks the character it stands
// for again: what the program itself is given.
func unmarked(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = unmark(w)
	}
	return out
}

// checkWritesIn is checkWrites for seg with its literal dollars marked.
func checkWritesIn(cl *call, seg string, vars lineVars, home, cwd, run string) guardDecision {
	files, fglobs := redirectWrites(seg)
	for i, f := range files {
		if d := checkWritten(cl, f, fglobs[i], true, vars, home, cwd); d.Deny {
			return d
		}
	}
	words, globs, bare := shellWordsFlags(dropRedirects(seg))
	// the files a wrapper writes itself, whatever it runs: in the folder
	// it starts in or the one a wrapper before it moves to
	for _, o := range readWrappers(words, nil).outputs {
		for _, dir := range []string{cwd, run} {
			if d := checkWritten(cl, o.value, globs[o.at], true, vars, home, dir); d.Deny {
				return d
			}
		}
	}
	cwd = run
	prog, args := program(words)
	if prog == "" {
		return allow()
	}
	progs, known := vars.expand(cl, prog, home, cwd)
	_, aliased := vars[aliasVar]
	// git as written, or named by a value: $G, $(command -v git)
	if !known || aliased || slices.ContainsFunc(progs, func(p string) bool { return filepath.Base(p) == "git" }) {
		if d := checkGitPlaces(cl, assignWords(words), unmarked(args), vars, home, cwd); d.Deny {
			return d
		}
	}
	first := len(words) - len(args)
	runs := []programRun{{[]string{anyProgram}, words[first:], globs[first:], bare[first:], false}}
	if known && !aliased {
		seps, _ := vars.separators()
		runs = valueRuns(progs, words[first-1:], globs[first-1:], bare[first-1:], bare[first-1], seps)
	}
	xargs := slices.ContainsFunc(words[:first-1], isXargs)
	for _, r := range runs {
		r.xargs = r.xargs || xargs
		if d := checkRun(cl, r, vars, home, cwd); d.Deny {
			return d
		}
	}
	return allow()
}

// checkRun is checkWrites for what a simple command may run (programRun).
func checkRun(cl *call, r programRun, vars lineVars, home, cwd string) guardDecision {
	var writers []string
	for _, b := range r.bases {
		if b == anyProgram || writesFiles(b, unmarked(r.words)) {
			writers = append(writers, b)
			continue
		}
		if d := checkPartWriters(cl, b, r.words, r.globs, vars, home, cwd); d.Deny {
			return d
		}
		if d := checkOutputOptions(cl, b, r.words, r.globs, vars, home, cwd); d.Deny {
			return d
		}
	}
	if writers == nil {
		return allow()
	}
	if r.xargs {
		return deny("xargs gives %s names of files to change that komando's guard cannot read before the line runs; name the files on the line", strings.Join(writers, " or "))
	}
	var later guardDecision // the write rule's refusal, given after the folder rule's
	texts := make([]map[int]bool, len(writers))
	for i, b := range writers {
		texts[i] = scriptWords(b, r.words)
	}
	fromLater := runLaterSources(cl, writers, r.words, r.globs, vars, home, cwd) // copied from, not written
	removes := !slices.ContainsFunc(writers, func(b string) bool { return !removingPrograms[b] })
	for j, w := range r.words {
		_, known := vars.expand(cl, w, home, cwd)
		if !known && !slices.ContainsFunc(texts, func(text map[int]bool) bool { return !text[j] }) {
			continue // code or a file read for each program: a value in it names no written file
		}
		if r.bare[j] && !known {
			return deny("%s names files this line writes with a value komando's guard cannot read before the line runs, outside quotes, where the shell can make more names of it; name the files on the line", strings.ReplaceAll(w, unknownOutput, "$(...)"))
		}
		d, hw := checkWrittenThen(cl, w, r.globs[j], false, true, removes, vars, home, cwd)
		if d.Deny {
			return d
		}
		if hw.Deny && !later.Deny && !fromLater[j] && !(slices.Equal(writers, []string{"mkdir"}) && plainMkdir(r.words) && !r.globs[j] && homeFolderItself(cl, w, home, cwd)) {
			later = hw // mkdir of the folder itself makes it and writes nothing in it
		}
	}
	// the folder rule's reason before the write rule's: rm, mv or chmod of
	// a whole protected folder changes it and everything under it
	if d := checkTreeChange(cl, r.bases, r.words, r.globs, vars, home, cwd); d.Deny {
		return d
	}
	if later.Deny {
		return later
	}
	for _, b := range writers {
		if !copyPrograms[b] {
			continue
		}
		if d := checkCopyInto(cl, b, r.words, r.globs, vars, home, cwd); d.Deny {
			return d
		}
	}
	return allow()
}

// copyPrograms write in a destination folder names the line does not
// write out (checkCopyInto).
var copyPrograms = map[string]bool{"cp": true, "mv": true, "install": true, "rsync": true, "ln": true, "link": true, "ditto": true}

// outputOptions are the options many programs take for the file they
// write: cc -o FILE, curl --output FILE, go build -o FILE, openssl -out
// FILE, wget --output-document FILE. wget's -O and -P are too.
var outputOptions = map[string]bool{"-o": true, "--output": true, "--output-file": true, "--output-document": true,
	"-out": true, "--out": true, "--log-file": true, "--logfile": true, "--directory-prefix": true}

// checkOutputOptions checks, as checkWritten does, the file an output
// option of a program that is not only a reader names (outputOptions).
// komando's -o is a format, and komando checks the files it writes itself.
func checkOutputOptions(cl *call, base string, args []string, globs []bool, vars lineVars, home, cwd string) guardDecision {
	if readOnlyPrograms[base] || base == "komando" {
		return allow()
	}
	if d := firstDeny(checkFetchNames(cl, base, args, globs, vars, home, cwd), checkGhFileValues(cl, base, args, vars, home, cwd)); d.Deny {
		return d
	}
	for j := 0; j < len(args); j++ {
		a := args[j]
		file, glob, ok := "", false, false
		if name, val, eq := strings.Cut(a, "="); eq && strings.HasPrefix(a, "--") && outputOptions[name] {
			file, glob, ok = val, globs[j], true
		} else if (outputOptions[a] || base == "wget" && (a == "-O" || a == "-P")) && j+1 < len(args) {
			j++
			file, glob, ok = args[j], globs[j], true
		}
		if !ok {
			continue
		}
		if d := checkWritten(cl, file, glob, true, vars, home, cwd); d.Deny {
			return d
		}
		// --output=~/x: no shell reads that ~, and most programs open it as written
		if strings.HasPrefix(file, "~") && strings.Contains(a, "=") {
			if d := checkWritten(cl, "./"+file, glob, true, vars, home, cwd); d.Deny {
				return d
			}
		}
	}
	return allow()
}

// checkGhFileValues refuses a protected file gh reads through a file
// option (ghFileValue, ghFileOption), its value in the same word or the
// next: -F$HOME/.ssh/id_x, -wF FILE, --body-file=FILE, --input FILE, a
// field's @FILE.
func checkGhFileValues(cl *call, base string, args []string, vars lineVars, home, cwd string) guardDecision {
	if base != "gh" {
		return allow()
	}
	for k, a := range args {
		w, glued, next := ghFileValue(a)
		if (next || ghFileOption(a)) && k+1 < len(args) {
			w, glued = args[k+1], args[k+1] // -F f=@FILE, --body-file FILE
		}
		if _, f, ok := strings.Cut(glued, "=@"); ok {
			glued = f
		}
		values, _ := vars.expand(cl, glued, home, cwd)
		for _, v := range values {
			if why := secretWord(cl, v, home, cwd, wordHasGlob(v)); glued != "" && why != "" {
				return secretDeny(w, why, "", false)
			}
		}
	}
	return allow()
}

// ghFileValue reads the gh word a for a file option: a group of short
// options with F, f or b gives the rest of the word after that letter as
// the value (glued), or says the next word is it (next); --body-file=,
// --input= and --field= give their value.
func ghFileValue(a string) (w, glued string, next bool) {
	if name, val, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "--") {
		if slices.Contains([]string{"--body-file", "--input", "--field"}, name) {
			return a, val, false
		}
		return a, "", false
	}
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return a, "", false
	}
	if i := strings.IndexAny(a[1:], "Ffb"); i >= 0 {
		return a, strings.TrimPrefix(a[i+2:], "="), i+2 == len(a) // gh drops the = of -F=VALUE
	}
	return a, "", false
}

// checkTrapMoves refuses a trap whose text can move the shell while the
// line runs: a cd, pushd, popd or chdir in it, or, for a trap that runs
// before the end (DEBUG, RETURN, ERR, a signal), text built from a value
// or an output. The guard would read the commands after it in the wrong
// folder.
func checkTrapMoves(base string, args []string) guardDecision {
	if base != "trap" || len(args) < 2 || strings.HasPrefix(args[0], "-") {
		return allow()
	}
	early := slices.ContainsFunc(args[1:], func(s string) bool { return s != "EXIT" && s != "0" && s != "SIGEXIT" })
	if trapMove.MatchString(args[0]) || early && strings.ContainsAny(args[0], "$`"+unknownOutput) {
		return deny("the trap's text can move the shell to another folder while the line runs, which komando's guard cannot follow; run the cd as a command of its own")
	}
	return allow()
}

var trapMove = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])(cd|pushd|popd|chdir)([^A-Za-z0-9_.-]|$)`)

// fdNumber is the file descriptor of >&N, or the - of >&-.
var fdNumber = regexp.MustCompile(`^([0-9]+|-)$`)

// unreadName says whether the shell gives the word w, a file name, a value
// the guard does not read: zsh's =NAME (the program NAME in PATH), ~+ and
// ~- (the working folder and the one before), ~N (a folder on the stack),
// and ~NAME other than the user's own (another user's home folder, or a
// zsh named folder: hash -d, or a variable that holds a folder).
func unreadName(cl *call, w string, vars lineVars, home string) bool {
	if len(w) > 1 && w[0] == '=' && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-", rune(w[1])) {
		return true
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(w, "~"), "/")
	if !strings.HasPrefix(w, "~") || name == "" {
		return false
	}
	if name != filepath.Base(home) || !userName.MatchString(name) {
		return true
	}
	_, set := vars[name]
	_, redefined := vars[redefinedVar]
	return set || redefined || cl.getenv(name) != ""
}

// checkWritten refuses w, a word that names a file the command writes: a
// redirect's file, or an argument of a program that writes. Refused are a
// value with a part the guard cannot read (expand) in a shape unknownWhy
// refuses, a relative name after a cd it could not follow (lostDir) read
// the same way, a secret path and a guard file. An argument is read as the
// program reads it too: after = (dd of=FILE, --target-directory=DIR) and
// after a short option's letters (-tDIR).
func checkWritten(cl *call, w string, glob, redirect bool, vars lineVars, home, cwd string) guardDecision {
	d, _ := checkWrittenThen(cl, w, glob, redirect, false, false, vars, home, cwd)
	return d
}

// checkWrittenThen is checkWritten. removes: the line's programs only
// delete what they name (removingPrograms), so a refusal of a secret file
// says that the person deletes it by hand. With homeLater, a refusal by the write
// rule for protected home folders (homeWriteWhy) is not given at once but
// as later, after every other reason of w: checkRun gives the folder
// rule's reason before it (rm -rf ~/.ssh removes the folder and everything
// under it).
func checkWrittenThen(cl *call, w string, glob, redirect, homeLater, removes bool, vars lineVars, home, cwd string) (d, later guardDecision) {
	shown := strings.ReplaceAll(w, unknownOutput, "$(...)")
	values, known := vars.expand(cl, w, home, cwd)
	if !known {
		shapes, ok := vars.shapes(cl, w, home, cwd)
		if !ok {
			return deny("%s %s", shown, unknownName), allow()
		}
		for _, s := range shapes {
			for _, c := range writtenNames(s, redirect) {
				if why := unknownWhy(cl, c, home); why != "" {
					return deny("%s %s", shown, why), allow()
				}
			}
		}
	}
	for _, v := range values {
		if cwd == lostDir && v != "" && !strings.HasPrefix(v, "-") && !fdNumber.MatchString(v) && !filepath.IsAbs(guardPath(cl, v, home)) &&
			unknownWhy(cl, unknownOutput+"/"+v, home) != "" {
			return deny("%s names a file in the folder a cd on this line moved to, which komando's guard cannot know before the line runs; write to a full path", shown), allow()
		}
		for _, c := range writtenNames(v, redirect) {
			if c == "" {
				continue
			}
			if unreadName(cl, c, vars, home) {
				return deny("%s names the file this line writes with a value komando's guard cannot read before the line runs; write to a file named on the line", shown), allow()
			}
			g := glob || c != w && c != unmark(w) && wordHasGlob(c)
			if !redirect && !g && !wordIsPath(cl, c, home, cwd) {
				continue
			}
			if rest, up := vars.unknownUpRaw(cl, c, home, cwd, g); up && strings.Trim(rest, "/.") != "" {
				if why := unknownWhy(cl, unknownOutput+"/"+rest, home); why != "" {
					return deny("%s %s", shown, why), allow()
				}
			}
			if why := secretWord(cl, c, home, cwd, g); why != "" {
				return secretDeny(shown, why, spaceTextHint(c), removes), allow()
			}
			if why := homeWriteWhy(cl, c, home, cwd, g); why != "" {
				if !homeLater {
					return refuseHomeWrite(shown, why), allow()
				}
				if !later.Deny {
					later = refuseHomeWrite(shown, why)
				}
				continue
			}
			why := guardSelfWordWhy(cl, c, home, cwd)
			if g {
				why = guardGlobWhy(cl, c, home, cwd)
			}
			if why != "" {
				return refuseSelf(shown, why), allow()
			}
		}
	}
	return allow(), later
}

// writtenNames are the file names a value that names a written file can
// give: the value, and for a program's argument the part after = and each
// part after a short option's letters (-ft/x gives t/x and /x). Such a part
// that starts with ~ is read in the home folder and in a folder named ~ of
// the working folder too: bash reads of=~/x as the home folder, sh and zsh
// hand it on as written, and most programs do not read ~ themselves.
func writtenNames(v string, redirect bool) []string {
	names := []string{v}
	if redirect {
		return names
	}
	if i := strings.IndexByte(v, '='); i > 0 {
		names = append(names, v[i+1:])
	}
	if len(v) > 2 && v[0] == '-' && v[1] != '-' {
		for k := 2; k < len(v); k++ {
			names = append(names, v[k:])
			if c := v[k]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
				break
			}
		}
	}
	for _, n := range names[1:] {
		if strings.HasPrefix(n, "~") {
			names = append(names, "./"+n)
		}
	}
	return names
}

// checkLinkTargets refuses ln or link OPS when a target is or holds a
// protected path or a guard file, or goes up with a .. from a folder
// komando's guard cannot know before the line runs (afterUnknownUp). A
// relative target of ln -s leads from the link's folder (dvals are the
// link's values): the folder it is in, or the link's own name when that is
// a folder now.
func checkLinkTargets(cl *call, ops, dvals []string, vars lineVars, home, cwd string) guardDecision {
	from, folders := []string{cwd}, []string{cwd}
	for _, d := range dvals {
		for _, dp := range guardPathsAt(cl, d, home, cwd) {
			if d != "" && filepath.IsAbs(dp) {
				from, folders = append(from, dp, filepath.Dir(dp)), append(folders, filepath.Dir(dp))
				if fi, err := os.Stat(dp); err == nil && fi.IsDir() {
					folders = append(folders, dp)
				}
			}
		}
	}
	for _, s := range ops {
		vals, _ := vars.expand(cl, s, home, cwd)
		for _, v := range vals {
			for _, f := range from {
				_, up := vars.unknownUpRaw(cl, v, home, f, false)
				for _, p := range guardPathsAt(cl, v, home, f) {
					if filepath.IsAbs(p) && (up && slices.Contains(folders, f) || touchesProtected(cl, p, home, vars)) {
						return deny("%s is, holds or may lead to komando's data, private keys or guard files; a link to it would let a later write reach them. Link a project folder instead", s)
					}
				}
			}
		}
	}
	return allow()
}
