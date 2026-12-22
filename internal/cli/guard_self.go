package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sgnd/komando/internal/policy"
)

// hookSettingFiles are, per AI agent folder, the files that hold its hooks
// or can switch them off.
var hookSettingFiles = map[string][]string{
	".claude": {"settings.json", "settings.local.json"},
	".codex":  {"hooks.json", "config.toml"},
	".gemini": {"settings.json"},
	".cursor": {"hooks.json"},
}

// guardSelfWhy says why an AI agent may not write, move or delete p, or "":
// an agent's folder, a file that holds its hooks, or the komando program
// the guard hook runs. Links are followed; names are folded where the
// file system folds them.
func guardSelfWhy(p string) string {
	if p == "" {
		return ""
	}
	for _, c := range withReal([]string{filepath.Clean(p)}, realPath(p)) {
		name := c
		if caseFoldFS {
			name = foldCase(c)
		}
		base, parent := filepath.Base(name), filepath.Base(filepath.Dir(name))
		if _, ok := hookSettingFiles[base]; ok {
			return agentFolderWhy
		}
		if slices.Contains(hookSettingFiles[parent], base) {
			return hookFileWhy
		}
		if inAgentHooks(name) {
			return hookScriptWhy
		}
		if why := hookPlaceWhy(c); why != "" {
			return why
		}
		if why := movedAgentWhy(c); why != "" {
			return why
		}
		if lb := strings.ToLower(base); (lb == "komando" || lb == "komando.exe") && !komandoFolderOK(c) {
			return komandoNamedWhy
		}
		for _, prog := range guardPrograms() {
			if samePath(c, prog) {
				return "the komando program the guard hook runs"
			}
		}
	}
	return ""
}

// guardSelfWordWhy is guardSelfWhy for the word w, read from cwd, at each
// place it names (guardPathsAt): an agent's Write tool opens the cleaned
// path, the system the one past the links.
func guardSelfWordWhy(cl *call, w, home, cwd string) string {
	for _, p := range guardPathsAt(cl, w, home, cwd) {
		if why := guardSelfWhy(p); why != "" {
			return why
		}
	}
	return ""
}

// guardPrograms are the komando programs a guard hook runs: this one and
// the komando in PATH, each as named and as its link leads. A running
// check finds them once (lookups).
func guardPrograms() []string { return keptPrograms(findGuardPrograms) }

func findGuardPrograms() []string {
	countRead()
	var l []string
	if self, err := os.Executable(); err == nil {
		l = withReal(l, self)
	}
	if p, err := exec.LookPath("komando"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			l = withReal(l, abs)
		}
	}
	return l
}

// samePath says whether a and b name one file: by identity when both
// exist, else by their cleaned path.
func samePath(a, b string) bool {
	if fa, fb := statOf(a), statOf(b); fa != nil && fb != nil {
		return os.SameFile(fa, fb)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// writesKomandoByName is a shell line whose program changes a file named by
// a command that names komando: rm "$(command -v komando)", chmod 777
// `which komando`. splitShell gives the command its own segment, so this
// reads the whole line.
var writesKomandoByName = regexp.MustCompile("(^|[;&|(\\s])(rm|unlink|mv|cp|ln|chmod|chown|install|truncate|tee|dd|shred|sed|perl)\\s[^;&|\\n]*(\\$\\(|`)[^)`]*\\bkomando\\b")

// checkSelfWrite refuses a shell segment that writes, moves, deletes or
// changes the mode of a guard file (guardSelfWhy): through a redirect, or
// as an argument of a program that is not only a reader.
func checkSelfWrite(cl *call, line, seg, base string, args []string, home, cwd, run string) guardDecision {
	if d := checkSelfRedirects(cl, seg, home, cwd); d.Deny || readsOnly(base, args) {
		return d
	}
	cwd = run
	words, globs := shellWordsGlob(seg)
	off := len(words) - len(args) // args are the last words of seg
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		for _, p := range guardPathsAt(cl, a, home, cwd) {
			why := guardSelfWhy(p)
			if off >= 0 && globs[off+i] {
				why = guardGlobWhy(cl, a, home, cwd)
			}
			if why == "" || why == komandoNamedWhy && (komandoWordHarmless(line, p) || ghSlugOnly(line, a)) {
				continue
			}
			if why == komandoNamedWhy && ghRepoValue(line, a) {
				return deny("%s is %s; an AI agent does not change it: %s", a, komandoSlugWhy, selfWayOut(why))
			}
			d := refuseSelf(a, why)
			d.Reason += valueHint(line, why)
			d.named = why == komandoNamedWhy
			return d
		}
	}
	return allow()
}

// checkSelfRedirects refuses a shell segment whose redirect writes a guard
// file (guardSelfWhy), whatever the program is: the shell writes it.
func checkSelfRedirects(cl *call, seg, home, cwd string) guardDecision {
	for _, w := range redirectFiles(seg) {
		if why := guardSelfWordWhy(cl, w, home, cwd); why != "" {
			return refuseSelf(w, why)
		}
	}
	return allow()
}

func refuseSelf(w, why string) guardDecision {
	return deny("%s is %s; an AI agent does not change it: %s", w, why, selfWayOut(why))
}

// komandoSlugWhy is komandoNamedWhy for the -R or --repo value of a gh
// command (a repository name) that stays refused: komando says what makes
// it a path here instead of calling a repository name a program.
const komandoSlugWhy = "a gh repository name only in a gh command that writes no local file and when the line names it nowhere else; here it can be a program named komando, which a guard hook could run in place of komando"

// checkWholeLine refuses what a line does as a whole, before it is split
// into commands: reading the vault passphrase or a process environment, and
// changing the komando program through a command that names it.
func checkWholeLine(line string) guardDecision {
	switch {
	case readsVaultPass.MatchString(line):
		return deny("KOMANDO_VAULT_PASS opens komando's vault; it is for the user only")
	case writesKomandoByName.MatchString(line):
		return deny("the line changes the komando program the guard hook runs; an AI agent does not change it. Ask the user to do it")
	case procEnviron.MatchString(line): // /proc/PID/environ, not words like "environments"
		return deny("process environments hold secrets; ask the user for the one value you need")
	}
	return allow()
}

// komandoNamedWhy is guardSelfWhy's reason for a file named komando.
const komandoNamedWhy = "a program named komando, which a guard hook could run in place of komando"

// komandoValueHint tells an agent what to do when a word the shell changes
// (lineExpands) keeps harmlessKomandoLine from clearing a word named komando.
const komandoValueHint = ". A variable, a glob or a {a,b} list on the line is read as written: write the words out in full"

// valueHint is komandoValueHint when why is komandoNamedWhy and a word of
// the line changes before its program sees it (lineExpands), else "".
func valueHint(line, why string) string {
	if why == komandoNamedWhy && lineExpands(line) {
		return komandoValueHint
	}
	return ""
}

// selfWayOut is what an AI agent does instead of changing a guard file:
// a program it builds gets another name; anything else is the user's.
func selfWayOut(why string) string {
	if why == komandoNamedWhy {
		return "build it under another name (for example go build -o komando-dev), or ask the user to run it"
	}
	return "ask the user to do it"
}

// komandoFolderOK says whether c, named komando, is a folder an agent may
// name: a real folder, not a link, outside every PATH folder, such as
// cmd/komando in the repo (go build ./cmd/komando). A link, or a folder in
// a PATH folder, can be swapped for a program by the same line before a
// hook that names komando by its bare name finds it.
func komandoFolderOK(c string) bool {
	fi, err := os.Lstat(c)
	if err != nil || !fi.IsDir() {
		return false
	}
	dir := filepath.Dir(c)
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" {
			d = "."
		}
		if abs, err := filepath.Abs(d); err == nil && samePath(abs, dir) {
			return false
		}
	}
	return true
}

// namesGuardFile is a hook file, an agent's settings folder itself, as a
// line writes it anywhere: after ~, $HOME or a full path, in code or in a
// variable, with / or with \ (PowerShell and cmd on Windows).
var namesGuardFile = regexp.MustCompile(`(?i)\.claude[/\\]settings[^/\\\s'"]*\.json|\.codex[/\\](hooks\.json|config\.toml)|\.gemini[/\\]settings\.json|\.cursor[/\\]hooks\.json|\.(claude|codex|gemini|cursor)[/\\]?(["'\s;&|)]|$)`)

// komandoPathWord is a word of a line that ends in /komando or
// /komando.exe (or \komando on Windows).
var komandoPathWord = regexp.MustCompile(`(?i)([^\s'"=;&|()<>,]*[/\\]komando(\.exe)?)(["'\s;&|)<>,}\]` + "`" + `]|$)`)

var komandoWord = regexp.MustCompile(`(?i)\bkomando\b`)

// inlineCode are programs that run code given on their line (-c, -e).
var inlineCode = map[string]bool{"python": true, "python2": true, "python3": true, "node": true, "nodejs": true, "deno": true, "bun": true,
	"ruby": true, "perl": true, "php": true, "lua": true, "osascript": true, "pwsh": true, "powershell": true, "tclsh": true}

// checkGuardFiles refuses a segment of line that changes a guard file:
// named as its argument or redirect (checkSelfWrite), or anywhere on the
// line when its program is not only a reader (checkGuardFileNamed). A
// program that writes in another form (sed, awk, sort, uniq, go) is
// checked against the line too, without the files the readers on it
// read (lineWithoutReadFiles): a path in its script or a flag still counts.
// komando's own commands check the files they write themselves; their
// redirects, which the shell writes, are checked here too. The shell opens
// the redirects in cwd; the program runs in run (env -C, sudo -D).
func checkGuardFiles(cl *call, line, seg, prog string, args []string, home, cwd, run string) guardDecision {
	base := filepath.Base(prog)
	if base == "komando" {
		return checkSelfRedirects(cl, seg, home, cwd) // the shell writes them
	}
	if d := checkSelfWrite(cl, line, seg, base, args, home, cwd, run); d.Deny || prog == "" || readOnlyPrograms[base] {
		return d
	}
	whole := line
	line = lineForOthers(line, seg)
	if _, ok := readerArgs(base, args); ok {
		return checkGuardFileNamed(cl, lineWithoutReadFiles(line), whole, base, args, home, run)
	}
	return checkGuardFileNamed(cl, line, whole, base, args, home, run)
}

// checkGuardFileNamed refuses a command that is not only a reader when its
// line names a guard file anywhere, not only as its own argument: in code
// given to an interpreter (python3 -c "open('~/.claude/settings.json','w')"),
// or in a variable a later command uses (f=~/.claude/settings.json; rm "$f").
// Code given to an interpreter may not name komando at all (it can find the
// program by name, shutil.which), nor an agent's settings variable. Whether a
// word named komando that names no file may stay is read from whole, the
// line as written with its quotes.
func checkGuardFileNamed(cl *call, line, whole, base string, args []string, home, cwd string) guardDecision {
	refuse := func(what, why string) guardDecision {
		return deny("the line names %s and runs %s, which can change it; an AI agent does not change komando's guard: %s", what, base, selfWayOut(why))
	}
	if m := guardFileNamedIn(line); m != "" {
		return refuse(strings.TrimRight(m, "\"' ;&|)"), "")
	}
	for _, m := range komandoPathWord.FindAllStringSubmatch(line, -1) {
		w := m[1]
		if runtime.GOOS == "windows" { // \ is a separator there, not an escape
			w = strings.ReplaceAll(w, `\`, "/")
		}
		for _, p := range guardPathsAt(cl, w, home, cwd) {
			if why := guardSelfWhy(p); why != "" && !(why == komandoNamedWhy && (komandoWordHarmless(whole, p) || ghSlugOnly(whole, m[1]))) {
				d := refuse(m[1], why)
				d.Reason += valueHint(whole, why)
				d.named = why == komandoNamedWhy
				return d
			}
		}
	}
	if b := strings.TrimSuffix(strings.ToLower(base), ".exe"); inlineCode[b] || strings.HasPrefix(b, "python3.") {
		for _, a := range args {
			if what, why := inlineCodeNames(a, line, args); what != "" {
				return refuse(what, why)
			}
		}
	}
	return allow()
}

// The guard refuses, for an AI agent, a line it cannot read with
// certainty and asks for the plain form: a program that is a value it
// cannot know, an operator form, a glob or a {a,b} list (checkProgramWord,
// checkValuePrograms); a variable read by a name the line builds
// (checkIndirection); interpreter or awk code that reads the whole
// environment (checkEnvironmentCode); a line it cannot read whole
// (checkReadWhole). The guard runs for agents only, so a person's lines
// do not change.

// plainFormLead starts the guard's refusal of a line it cannot read with
// certainty; the rest says what it could not read and what to write.
const plainFormLead = "komando's guard cannot read this line with certainty"

// writeProgramName is the plain form of a program word.
const writeProgramName = "write the program's name"

// plainFormDeny is the refusal of a line the guard cannot read with
// certainty: what it could not read, and the plain form to write.
func plainFormDeny(what, write string) guardDecision {
	return deny("%s: %s. Write it plainly: %s", plainFormLead, what, write)
}

// shownWord is a word as the line wrote it, for a refusal.
func shownWord(w string) string {
	return strings.ReplaceAll(unmark(w), unknownOutput, "$(…)")
}

// checkReadWhole refuses a line the policy's reader cannot read whole: a
// quote or a substitution left open, a here-document whose end is
// unclear, a lone carriage return, or more text than it reads.
func checkReadWhole(raw string) guardDecision {
	if _, whole := policy.CommandNames(raw); !whole {
		return plainFormDeny("the line has a quote or a $( ) left open, a here-document without its end line, or more than it reads", "close the quote or the $( ), end the here-document, or split the line")
	}
	return allow()
}

// firstDeny is the first refusal of ds, in order, or allow.
func firstDeny(ds ...guardDecision) guardDecision {
	for _, d := range ds {
		if d.Deny {
			return d
		}
	}
	return allow()
}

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
// (ending at end) gives it, also through the ( of subshells seg is the
// first command of, or "". A while, until or { in front of seg is part of
// seg.
func pipedFrom(line, seg string, end int) string {
	before := strings.TrimRight(line[:end-len(seg)], " \t")
	for strings.HasSuffix(before, "(") { // the ( of $( <( >( leaves $ < >, not a |
		before = strings.TrimRight(strings.TrimSuffix(before, "("), " \t")
	}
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
	if !slices.ContainsFunc(mwords, func(w string) bool { return w == "read" || w == "mapfile" || w == "readarray" }) {
		return allow() // no such program among the words: skip reading the program
	}
	prog, args := program(mwords)
	if prog != "read" && prog != "mapfile" && prog != "readarray" {
		return allow()
	}
	flags, names := readFlags(prog, args), readNames(prog, args)
	readings := v.setReadings(cl, prog, args, mwords, names[0], line, seg, end, bodies, home, cwd)
	if len(readings) == 0 { // at least one for each text of inputReadings
		return allow()
	}
	array := prog != "read" || strings.ContainsAny(flags, "aA")
	unsure := strings.ContainsRune(flags, 'd') || array && pipedFrom(line, seg, end) != ""
	if prog == "read" {
		backslash := strings.Contains(seg, `\`) || strings.Contains(pipedFrom(line, seg, end), `\`) ||
			strings.Contains(seg, "<<") && slices.ContainsFunc(bodies(), func(b string) bool { return strings.Contains(b, `\`) })
		_, set, known := v.lineIFS(mwords)
		unsure = unsure || strings.ContainsAny(flags, "nNk") || !strings.ContainsRune(flags, 'r') && backslash ||
			set && (array && !known || len(names) > 1)
	}
	if unsure || len(readings) > maxValues {
		return plainFormDeny("read, mapfile or readarray takes text the line writes in a way the guard cannot follow (a part of a line, a backslash without -r, a separator for several names, a printer's pipe into an array, or too many lines)",
			"read one name with -r from a here-string, or write the value plainly")
	}
	return allow()
}

// arrayPart is a part of an array a word names: ${NAME[SUB]REST}, or zsh's
// $NAME[SUB] without braces (in bash $NAME followed by text).
var arrayPart = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\[([^\]]*)\]([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)\[`)

// checkArrayPart refuses a word of seg that takes part of an array whose
// value the guard reads from text the line writes (its readings: read -a,
// mapfile, readarray): a slice (${NAME[@]:1}), another operator after the
// subscript, zsh's range (${NAME[2,3]}) or a subscript without braces.
// The guard reads an element (${NAME[1]}) and the whole array, not the
// elements a slice joins.
func checkArrayPart(seg string, vars lineVars) guardDecision {
	for _, m := range arrayPart.FindAllStringSubmatch(seg, -1) {
		name, part := m[1], m[3] != "" || strings.Contains(m[2], ",")
		if name == "" {
			name, part = m[4], true
		}
		if _, ok := vars[partVar(name)]; ok && part {
			return plainFormDeny("a part of the array "+name+", whose value the line writes, is not read", "use the whole array or one element (${"+name+"[1]})")
		}
	}
	return allow()
}

// lineScan is where a reading of a line is: the quote it is in, the case
// commands open, the { or [ open in the ${ or $[ it is right inside, the
// case words with no esac yet (word), and the frames of the $(, `, (, ${
// and $[ around it. The command of a command output starts with no quote
// open, also inside "...", and the state outside it comes back after it.
// unsure is set where the shells may end a command output at different
// places (paren, scanHeredocs).
type lineScan struct {
	q                   byte
	depth, cases, words int
	unsure              bool
	stack               []scanFrame
}

// scanFrame is a $(, `, (, ${ or $[ with the state outside it.
type scanFrame struct {
	q                   byte
	depth, cases, words int
	tick, sub, proc     bool // a backquote output; a ( that is no $( output; such a ( that opens a process substitution
	close               byte // } or ] of ${ or $[; 0 for $(, ` and (
	end                 int  // of a backquote output: where every shell ends it, its first backquote not after a \
}

func (s *lineScan) push(f scanFrame) {
	f.q, f.depth, f.cases, f.words = s.q, s.depth, s.cases, s.words
	s.stack = append(s.stack, f)
	s.q, s.depth, s.cases, s.words = 0, 0, 0, 0
}

func (s *lineScan) pop() {
	f := s.stack[len(s.stack)-1]
	s.q, s.depth, s.cases, s.words, s.stack = f.q, f.depth, f.cases, f.words, s.stack[:len(s.stack)-1]
}

// inOutput says whether the scan is in a command output, at any depth: a
// $(...), a process substitution, or a backquote output in "...". macOS sh
// and bash (3.2) find where such an output ends by counting its quotes and
// parentheses alone: they read no case, comment or here-document there.
func (s *lineScan) inOutput() bool {
	return slices.ContainsFunc(s.stack, func(f scanFrame) bool {
		return f.proc || f.tick && f.q == '"' || !f.tick && !f.sub && f.close == 0
	})
}

// paren reads line[i], a ( or ) outside quotes, as code does, and says
// whether it closed a $( output. In a command output it notes (unsure) a )
// that closes nothing of its own, and a ) that closes a frame whose case
// words have no esac yet: macOS sh and bash end the output at such a ),
// the other shells read a case pattern there. A ( right after < or >
// opens a process substitution.
func (s *lineScan) paren(line string, i int) bool {
	n, out, open := len(s.stack), s.inOutput(), s.words > 0
	closed := s.code(line, i)
	switch {
	case line[i] == '(' && i > 0 && (line[i-1] == '<' || line[i-1] == '>'):
		s.stack[n].proc = true
	case line[i] == ')' && out && (len(s.stack) == n || open):
		s.unsure = true
	}
	return closed
}

// word reads a word that starts at line[i] outside quotes: case and a blank
// adds a case word to the frame wherever it stands, since the scan reads
// no case after if, while or time, nor zsh's case with braces; an esac
// where a command starts (caseWord) takes one away. A case split by a \
// and a line break is read on the joined line (outputEndsDiffer).
func (s *lineScan) word(line string, i int) {
	if rest := line[i:]; len(rest) > 4 && strings.HasPrefix(rest, "case") && (rest[4] == ' ' || rest[4] == '\t') {
		s.words++
	} else if caseWord(line, i) < 0 {
		s.words = max(0, s.words-1)
	}
}

// inQuotedBrace says whether the scan is below a ${ that stands in "...",
// at any depth (readApart).
func (s *lineScan) inQuotedBrace() bool {
	return slices.ContainsFunc(s.stack, func(f scanFrame) bool { return f.close == '}' && f.q == '"' })
}

// in is the close of the ${ or $[ the scan is right inside, or 0.
func (s *lineScan) in() byte {
	if n := len(s.stack); n > 0 {
		return s.stack[n-1].close
	}
	return 0
}

// output reads line[i], outside single quotes, when it opens a $( output
// or opens or closes a backquote one, and says how many bytes it read: 2
// for $(, 1 for a backquote, else 0.
func (s *lineScan) output(line string, i int) int {
	switch {
	case line[i] == '$' && i+1 < len(line) && line[i+1] == '(':
		s.push(scanFrame{})
		return 2
	case line[i] != '`':
		return 0
	case s.tickCloses():
		s.pop()
	default:
		_, end := outputEnd(line, i)
		s.push(scanFrame{tick: true, end: end})
	}
	return 1
}

// tickCloses says whether a backquote read now closes the backquote
// output the scan is right inside: no quote of its command is open.
func (s *lineScan) tickCloses() bool {
	n := len(s.stack)
	return n > 0 && s.stack[n-1].tick && s.q == 0
}

// tickEndMissed says whether the scan, at line[i], has passed the place
// where every shell ends the innermost backquote output it is in
// (scanFrame.end), or stands there and does not close it: in a quote, a
// (, a ${ or a comment of that output, the shells still end it there.
func (s *lineScan) tickEndMissed(i int) bool {
	for k := len(s.stack) - 1; k >= 0; k-- {
		if f := s.stack[k]; f.tick {
			return i > f.end || i == f.end && !s.tickCloses()
		}
	}
	return false
}

// inQuotedTick says whether the scan is right inside a backquote output
// that stands in "...": there \" is a quote of its command too.
func (s *lineScan) inQuotedTick() bool {
	n := len(s.stack)
	return n > 0 && s.stack[n-1].tick && s.stack[n-1].q == '"'
}

// code reads line[i], a byte outside quotes: a ( opens a frame of its own,
// the ) of a case pattern of the frame closes none, and another ) closes
// the frame of a ( or of the $( output the scan is right inside, which
// code then says. A case or esac where a command starts opens or closes a
// case command of the frame.
func (s *lineScan) code(line string, i int) bool {
	switch n := len(s.stack); {
	case line[i] == '(':
		s.push(scanFrame{sub: true})
	case line[i] != ')':
		s.cases = max(0, s.cases+caseWord(line, i))
	case s.cases > 0: // a case pattern ends
	case n > 0 && s.stack[n-1].sub:
		s.pop()
	case n > 0 && !s.stack[n-1].tick && s.stack[n-1].close == 0:
		s.pop()
		return true
	}
	return false
}

// caseWord is +1 when a case command starts at line[i] (case, its word and
// in), -1 when its esac stands there, each where a command starts, else 0.
func caseWord(line string, i int) int {
	if c := line[i]; c != 'c' && c != 'e' || i > 0 && strings.IndexByte(" \t\n;&|()`", line[i-1]) < 0 || !commandAt(line, i) {
		return 0
	}
	switch rest := line[i:]; {
	case caseStart.MatchString(rest):
		return 1
	case strings.HasPrefix(rest, "esac") && (len(rest) == 4 || strings.IndexByte(" \t\n;&|()`", rest[4]) >= 0):
		return -1
	}
	return 0
}

// caseStart is the start of a case command: case, its word, and in.
var caseStart = regexp.MustCompile(`^case[ \t]+[^\n;&|]*?[ \t]in(?:[ \t\n]|$)`)

// commandAt says whether a word at line[i] stands where a command starts:
// at the start, after ; & | ( ) ` or a line break, or after then, else, do,
// { or !, blanks between.
func commandAt(line string, i int) bool {
	j := strings.TrimRight(line[:i], " \t")
	if j == "" || strings.IndexByte(";&|()`\n", j[len(j)-1]) >= 0 {
		return true
	}
	w := j[strings.LastIndexAny(j, " \t\n;&|()`")+1:]
	return w == "then" || w == "else" || w == "do" || w == "{" || w == "!"
}
