package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// foldCase is s as a file system that ignores case compares it (APFS on
// macOS, NTFS on Windows). strings.ToLower is not enough: those systems
// fold ſ (U+017F) to s, and K (U+212A, the Kelvin sign) to k, so ~/.ſsh is
// ~/.ssh there.
func foldCase(s string) string {
	return strings.Map(func(r rune) rune { return unicode.ToLower(unicode.ToUpper(r)) }, s)
}

// kernelPath is the absolute path p, uncleaned, as the system resolves it:
// part by part, each link followed before the next part is read, so a ..
// after a link goes up from where the link leads (proj/l/../x with
// l -> ~/.ssh/sub is ~/.ssh/x), not from proj as filepath.Clean says. The
// parts that do not exist yet are added as they are written.
func kernelPath(p string) string {
	hops := maxLinkHops
	return kernelPathHops(p, &hops)
}

// kernelPathHops is kernelPath with the links to places not made yet it
// may still follow (realPathHops).
func kernelPathHops(p string, hops *int) string {
	if !filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	vol := filepath.VolumeName(p)
	cur := vol + string(filepath.Separator)
	missing := false
	for _, e := range strings.FieldsFunc(p[len(vol):], func(r rune) bool { return r == '/' || r == filepath.Separator }) {
		switch {
		case e == ".":
			continue
		case e == "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, e)
		if !missing {
			if r, err := evalLinks(next); err == nil {
				cur = r
				continue
			}
			if r := realPathHops(next, hops); r != next {
				cur = r // a link to a place not made yet (realPath)
				continue
			}
			missing = true
		}
		cur = next
	}
	return cur
}

// hasDotDot reports whether p has a .. part.
func hasDotDot(p string) bool {
	return slices.Contains(strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator }), "..")
}

// pathForms are the places the absolute path raw, as written (not
// cleaned), names: cleaned, where a program that tidies a path before it
// opens it goes, and, when a .. in it comes after a link, where the system
// goes (kernelPath), last.
func pathForms(raw string) []string {
	c := filepath.Clean(raw)
	if !filepath.IsAbs(raw) || !hasDotDot(raw) {
		return []string{c}
	}
	if k := kernelPath(raw); k != realPath(c) {
		return []string{c, k}
	}
	return []string{c}
}

// lexOrKernel is the absolute path raw as the guard reads it: cleaned, as
// it was, unless a .. in it comes after a link, where the system goes
// elsewhere: then the path the system reaches (kernelPath).
func lexOrKernel(raw string) string {
	f := pathForms(raw)
	return f[len(f)-1]
}

// localRaws are the absolute paths, not cleaned, a command on this
// computer may open for the path p it was given: read from the working
// folder when relative (on Windows from the drive's own for C:x, from its
// root for \x), and ~/... both as the home folder, for a command that
// expands ~, and as a folder named ~ in the working folder, for one that
// does not.
func localRaws(p string) ([]string, error) {
	var raws []string
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		raws = append(raws, home+string(filepath.Separator)+rest)
	}
	if filepath.IsAbs(p) {
		return append(raws, p), nil
	}
	at := filepath.VolumeName(p)
	if rest := p[len(at):]; rest != "" && os.IsPathSeparator(rest[0]) {
		at += rest[:1]
	}
	base, err := filepath.Abs(at + ".")
	if err != nil {
		return nil, err
	}
	return append(raws, strings.TrimSuffix(base, string(filepath.Separator))+string(filepath.Separator)+p[len(at):]), nil
}

// localPlaces are the places a command on this computer reaches by the
// path p it was given: each of localRaws, cleaned and where the system
// goes (pathForms). A check of a file argument reads them all, as filepath.Abs
// alone drops a .. before the links in front of it are followed.
func localPlaces(p string) []string {
	raws, err := localRaws(p)
	if err != nil {
		return []string{filepath.Clean(p)}
	}
	var places []string
	for _, raw := range raws {
		for _, q := range pathForms(raw) {
			if !slices.Contains(places, q) {
				places = append(places, q)
			}
		}
	}
	return places
}

// onDrive is p, a Windows path that starts at the root but names no
// drive (/tmp, \Temp), on the drive of the working folder cwd (D:/tmp), as
// the agent's file tools and Windows read it; on home's drive when cwd
// names none (not known, or lostDir). Go reads such a path as relative,
// so it was joined to the working folder: each `cd /tmp` of a line went
// one folder deeper. Other paths stay as they are.
func onDrive(p, cwd, home string) string {
	if p == "" || p[0] != '/' && p[0] != '\\' || len(p) > 1 && (p[1] == '/' || p[1] == '\\') {
		return p // relative, a drive, or a share (//server/share)
	}
	for _, d := range []string{cwd, home} {
		if len(d) >= 2 && d[1] == ':' && ('a' <= d[0]|0x20 && d[0]|0x20 <= 'z') {
			return d[:2] + p
		}
	}
	return p
}

// underHome is p, a path that starts with the real path of home (home
// with its links followed: /private/var/... for /var/...), written from
// home again, so it compares with the folders the guard names in home.
func underHome(p, home string) string {
	rh := realPath(home)
	if rh == home {
		return p
	}
	if rel, err := filepath.Rel(rh, p); err == nil && filepath.IsLocal(rel) {
		return filepath.Join(home, rel)
	}
	if p == rh {
		return home
	}
	return p
}

// looksLikePath: a word that names a file, not a flag or a plain word
// (e.g. `grep password` is fine, `cat .env` is not).
func looksLikePath(w string) bool {
	w = strings.Trim(w, `"'`)
	if strings.ContainsAny(w, " \t") {
		// a sentence (a commit message), unless it is a path from its first
		// letter: "/Users/First Last/.ssh/id_rsa"
		return pathFromStart(w)
	}
	if i := strings.Index(w, "="); i >= 0 && strings.HasPrefix(w, "-") {
		w = w[i+1:]
	}
	for _, v := range []string{"$HOME", "${HOME}", "$KOMANDO_HOME", "${KOMANDO_HOME}"} {
		if strings.HasPrefix(w, v) {
			return true
		}
	}
	// on Windows a path may name its parts with \ alone and start at a
	// drive (D:\a\kh\config): a path too
	if filepath.Separator == '\\' && (filepath.IsAbs(w) || strings.ContainsRune(w, '\\')) {
		return true
	}
	return strings.ContainsAny(w, "/~.") || w == "credentials" || strings.HasPrefix(w, "id_")
}

// pathStart is the start of a word that is a path from its first letter: a
// root, the home (~, $HOME), the working folder, a drive or a share.
var pathStart = regexp.MustCompile(`^(/|~(/|\\|$)|\$\{?HOME\}?(/|\\|$)|\$\{?KOMANDO_HOME\}?(/|\\|$)|\.\.?(/|\\)|[A-Za-z]:(/|\\)|\\\\)`)

// pathFromStart says whether w, a word with a space, is a path from its
// first letter on one line: text that only names a path starts with a
// word.
func pathFromStart(w string) bool {
	return !strings.ContainsAny(w, "\n\r") && pathStart.MatchString(w)
}

// spaceTextHint is the end of a refusal of a word with a space, which may
// be text rather than a file: how to write it as text.
func spaceTextHint(w string) string {
	if !strings.ContainsAny(w, " \t") {
		return ""
	}
	return "; if it is text and not a file, put a word before the path"
}

// nextDir is the folder `cd ARGS` moves to from cwd, on a line with the
// variables vars: lostDir when the guard cannot know it (`cd -`, `cd
// "$DIR"`, a glob, or a relative folder from a lost one), and "" for a
// relative folder when cwd is "".
func nextDir(cl *call, vars lineVars, args []string, home, cwd string) string {
	for _, a := range args {
		if a == "--" || a == "-L" || a == "-P" || a == "-e" || a == "-@" {
			continue
		}
		if a == "-" || strings.ContainsAny(strings.NewReplacer("$HOME", "", "${HOME}", "", "$KOMANDO_HOME", "", "${KOMANDO_HOME}", "").Replace(a), "$`"+unknownOutput) {
			return lostDir
		}
		if wordHasGlob(a) {
			return lostDir // the word is checked as a glob with the others
		}
		p := guardRawOn(cl, a, home, cwd)
		if !filepath.IsAbs(p) {
			if cwd == "" || cwd == lostDir {
				return cwd
			}
			p = cwd + string(filepath.Separator) + p
		}
		// cd reads a .. after a link as written (cd -L, the shells' default),
		// cd -P where the system goes: which one is not known, nor where a ..
		// after a part the line can change goes (afterUnknownUp)
		if _, up := vars.afterUnknownUp(p, false); !up {
			if f := pathForms(p); len(f) == 1 {
				return f[0]
			}
		}
		return lostDir
	}
	return home
}

// lineVars are the values the variables a shell line sets may have for its
// later commands. A name whose value the guard cannot know (read NAME,
// NAME=$(command)) maps to nil. redefinedVar, anyVar and aliasVar are keys
// no variable has: the line can change what a command name runs, it ran
// code that can set any variable (eval, source, a trap, a name
// reference), and a command name may be an alias, so the program of a
// command is not known. aliasFrom holds where the line made an alias: the
// shell reads a line whole before it runs it, so the alias counts from the
// next line on. inUseVar holds the agent settings folders of the project
// in use (agentFoldersInUse), when the guard knows them. onlyLookupVar
// says the line is one lookup command and nothing else (onlyLookup).
type lineVars map[string][]string

// agentFolders are the agent settings folders of the project in use, and
// whether the guard knows them.
func (v lineVars) agentFolders() ([]string, bool) {
	dirs := v[inUseVar]
	return dirs, dirs != nil
}

const (
	redefinedVar  = "\x00redefined"
	anyVar        = "\x00any"
	aliasVar      = "\x00alias"
	aliasFrom     = "\x00alias-from"
	inUseVar      = "\x00in-use"
	onlyLookupVar = "\x00only-lookup"
	// cdHomeVar holds the HOME a NAME=value word gives the program in
	// front of which it stands (HOME=DIR cd): cd alone goes there
	cdHomeVar = "\x00cd-home"
)

// redefiningCommands change what a command name runs: the line's
// redefinedVar note holds when its text has one (redefines) and when a
// command runs one (runsRedefining). zsh's emulate -c runs its text as
// eval does.
var redefiningCommands = []string{"alias", "unalias", "hash", "rehash", "enable", "disable", "eval", "source", "function", "functions", "autoload", "zmodload", "emulate"}

// redefines finds what can make a command's output other than the one
// outputValue proves: a redefiningCommand or . as a command (after a
// separator, a keyword or a command word such as command or builtin), a
// function, and PATH, path or TMPDIR set (also in (( )) arithmetic), unset
// or declared. The same words as text or as a value read ($TMPDIR, find .,
// source-parser.ts) change nothing.
var redefines = regexp.MustCompile(`(^|[;&|\n(){}\x60!]|\b(then|do|else|elif|if|while|until|time|command|builtin|exec|coproc|nocorrect|noglob)\s)\s*(` + strings.Join(redefiningCommands, "|") + `)([\s;&|)}]|$)` +
	`|(^|[;&|\n({]|\b(then|do|else|elif|if|while|until|time|command|builtin|exec)\s)[ \t]*\.(\s|$)` +
	`|(^|[;&|\n{(])\s*[A-Za-z0-9_.:-]+\s*\(\s*\)` +
	`|(^|[\s;&|(])(PATH|path|TMPDIR)\+?=` +
	`|\(\([^)]*\b(PATH|path|TMPDIR)\s*([-+*/%^&|]|<<|>>)?=([^=]|$)` +
	`|\b(unset|export|readonly|declare|typeset|local)\b[^;&|\n]*\b(PATH|path|TMPDIR)\b`)

// runsRedefining says whether a command with the program word prog and
// the words args runs a redefiningCommand or .: as the shell reads the
// word (\hash, 'hash'), by the values the guard knows it has (X=hash; $X;
// an empty one runs the next word), or by a lookup ("$(command -v hash)").
// A value the guard cannot know is taken for none, as learn takes it for
// no eval.
func (v lineVars) runsRedefining(cl *call, prog string, args []string, home, cwd string) bool {
	names := []string{prog}
	if strings.ContainsAny(prog, "$`") || strings.Contains(prog, unknownOutput) {
		vals, known := v.expand(cl, prog, home, cwd)
		if name, ok := lookedUp(prog); ok {
			vals, known = []string{name}, true
		}
		names = names[:0]
		for _, x := range vals {
			if f := strings.Fields(x); len(f) > 0 {
				names = append(names, f[0])
			} else if known && len(args) > 0 && v.runsRedefining(cl, args[0], args[1:], home, cwd) {
				return true
			}
		}
	}
	return slices.ContainsFunc(names, func(n string) bool { return n == "." || slices.Contains(redefiningCommands, n) })
}

// hasNote says whether the line holds the guard's note key.
func hasNote(v lineVars, key string) bool {
	_, ok := v[key]
	return ok
}

// aliasAt notes that the command of a line that ends at end can make a
// command name an alias.
func (v lineVars) aliasAt(end int) {
	_, on := v[aliasVar]
	if _, noted := v[aliasFrom]; !on && !noted {
		v[aliasFrom] = []string{strconv.Itoa(end)}
	}
}

// aliasesFrom turns a noted alias on for a command of line that starts at
// start on a later line, or for code read later (start < 0: an eval's or a
// shell's script).
func (v lineVars) aliasesFrom(line string, start int) {
	at, ok := v[aliasFrom]
	if !ok || len(at) != 1 {
		return
	}
	n, _ := strconv.Atoi(at[0])
	if start < 0 || n <= start && strings.Contains(line[n:start], "\n") {
		v[aliasVar] = nil
		delete(v, aliasFrom)
	}
}

// lostDir is the working folder after a cd the guard cannot follow
// (cd -, cd "$DIR" with an unknown DIR): a path relative to it is unknown.
const lostDir = "\x00"

// varRef is a variable's value in a word: $NAME, ${...}, $1, $@ and the like.
var varRef = regexp.MustCompile(`\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])`)

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// zshDollar finds the forms zsh gives a value other than the variable's
// own: $=NAME, $~NAME, $^NAME and $+NAME (split, used as a glob, spread,
// set or not), and $NAME[...] and $NAME:MOD (a part of it, or a change
// such as :h, :r or :s/a/b/).
var zshDollar = regexp.MustCompile(`\$[=~^+]+[A-Za-z_{(]|\$[A-Za-z_][A-Za-z0-9_]*[\[:]|\$\{[A-Za-z_][A-Za-z0-9_]*\}[\[:]`)

// shellNumbers are the parameters the shell sets to a number; [0-9]* stands
// for every value they may have.
var shellNumbers = map[string]bool{"$": true, "?": true, "#": true, "!": true, "RANDOM": true, "SRANDOM": true,
	"SECONDS": true, "EPOCHSECONDS": true, "EPOCHREALTIME": true, "LINENO": true, "BASHPID": true, "PPID": true,
	"UID": true, "EUID": true, "HISTCMD": true}

// shellOwn are variables the shell sets itself, whatever the environment
// the guard sees holds ($_ is the last word of the command before).
var shellOwn = map[string]bool{"_": true, "OLDPWD": true, "SHLVL": true, "REPLY": true, "OPTARG": true, "OPTIND": true,
	"BASH_COMMAND": true, "BASH_SOURCE": true, "BASH_ARGV0": true, "FUNCNAME": true, "MATCH": true, "MAPFILE": true,
	"PIPESTATUS": true}

// maxValues is the most values the guard follows for one word; past it the
// word is unknown.
const maxValues = 64

// expand gives the values the word w, run in cwd, may have when the line
// runs, and whether the guard knows them all. A command output it cannot
// know, a variable no rule gives a value and a ${...} with more than a name
// in it are unknown; for the checks of reads such a part is tried as itself
// and as empty. A variable's value also gives the fields the shell may
// split it into. A word with a $ or ~ the shell gives as text
// (literalMarks) is read both as if it had none and with its marks kept,
// which guardRawOn reads as text; a value that starts with a ~ the line
// does not write there ($e~/x, $p) is read in a folder named ~ too
// (textReading): the shell reads a ~ as the home folder only where the
// line writes it.
func (v lineVars) expand(cl *call, w, home, cwd string) (words []string, known bool) {
	known = true
	add := func(x []string, k bool) {
		known = known && k
		for _, y := range x {
			if !slices.Contains(words, y) {
				words = append(words, y)
			}
		}
	}
	plain := unmark(w)
	for _, r := range v.homeReadings(plain) {
		x, k := v.expandWord(cl, r, home, cwd)
		add(x, k)
		if !strings.HasPrefix(plain, "~") {
			add(textReading(x), k)
		}
	}
	if plain != w {
		// the marks stay in the values: guardRawOn reads them as text, also
		// after a {a,b} list puts one at the start of a name
		x, k := v.expandWord(cl, w, home, cwd)
		for i, y := range x {
			if strings.HasPrefix(y, literalTilde) || strings.HasPrefix(y, literalDollar) {
				x[i] = "./" + y
			}
		}
		add(x, k)
	}
	if len(words) > maxValues {
		words, known = words[:maxValues], false
	}
	return words, known
}

// textReading are the values of vals that start with a ~ the shell gives
// as text, as a program opens them: in the working folder (./~/x), where
// guardRawOn reads no home folder.
func textReading(vals []string) []string {
	var out []string
	for _, x := range vals {
		if strings.HasPrefix(x, "~") {
			out = append(out, "./"+x)
		}
	}
	return out
}

// expandWord is expand for a word whose ~ is read one way (homeReadings).
func (v lineVars) expandWord(cl *call, w, home, cwd string) (words []string, known bool) {
	known = !strings.Contains(w, unknownOutput)
	w = strings.ReplaceAll(w, unknownOutput, "")
	for rest := w; known; {
		j := strings.Index(rest, "${")
		if j < 0 {
			break
		}
		if loc := varRef.FindStringIndex(rest[j:]); loc == nil || loc[0] != 0 {
			known = false // a ${ the guard does not read to its }
		}
		rest = rest[j+2:]
	}
	known = known && !zshDollar.MatchString(w)
	split := false
	var walk func(s string, from, n int)
	walk = func(s string, from, n int) {
		loc := varRef.FindStringSubmatchIndex(s[from:])
		if loc == nil || n == 8 || len(words) >= maxValues {
			known = known && loc == nil
			words = append(words, s)
			return
		}
		start, end := from+loc[0], from+loc[1]
		name := strings.TrimSuffix(strings.TrimPrefix(s[from+loc[2]:from+loc[3]], "{"), "}")
		split = true
		vals, ok := v.values(cl, name, home, cwd)
		if !ok {
			known = false
			walk(s, end, n+1)
			vals = append([]string{""}, vals...) // empty, and the readings of its known parts
		}
		for _, val := range vals {
			walk(s[:start]+val+s[end:], start+len(val), n+1)
		}
	}
	walk(w, 0, 0)
	if split {
		var ok bool
		words, ok = v.fields(words)
		known = known && ok
	}
	if len(words) > maxValues {
		words, known = words[:maxValues], false
	}
	return words, known
}

// shapes are the values the word w may have, as expand gives them, with
// each part the guard cannot know written as unknownOutput; ok is false
// when it cannot say where those parts are (a ${ it does not read to its },
// a zsh value form, an IFS it cannot know, too many values).
func (v lineVars) shapes(cl *call, w, home, cwd string) (shapes []string, ok bool) {
	ok = true
	for _, r := range v.homeReadings(w) {
		x, k := v.shapesWord(cl, r, home, cwd)
		ok = ok && k
		for _, y := range x {
			if !slices.Contains(shapes, y) {
				shapes = append(shapes, y)
			}
		}
	}
	return shapes, ok
}

// shapesWord is shapes for a word whose ~ is read one way (homeReadings).
func (v lineVars) shapesWord(cl *call, w, home, cwd string) (shapes []string, ok bool) {
	for rest := w; ; {
		j := strings.Index(rest, "${")
		if j < 0 {
			break
		}
		if loc := varRef.FindStringIndex(rest[j:]); loc == nil || loc[0] != 0 {
			return nil, false
		}
		rest = rest[j+2:]
	}
	if zshDollar.MatchString(w) {
		return nil, false
	}
	ok = true
	var walk func(s string, from, n int)
	walk = func(s string, from, n int) {
		loc := varRef.FindStringSubmatchIndex(s[from:])
		if loc == nil || n == 8 || len(shapes) >= maxValues {
			ok = ok && loc == nil
			shapes = append(shapes, s)
			return
		}
		start, end := from+loc[0], from+loc[1]
		name := strings.TrimSuffix(strings.TrimPrefix(s[from+loc[2]:from+loc[3]], "{"), "}")
		vals, known := v.values(cl, name, home, cwd)
		if !known {
			vals = []string{unknownOutput}
		}
		for _, val := range vals {
			walk(s[:start]+val+s[end:], start+len(val), n+1)
		}
	}
	walk(w, 0, 0)
	shapes, split := v.fields(shapes)
	return shapes, ok && split && len(shapes) <= maxValues
}

// assigned notes w, a NAME=value word of the command seg of line that ends
// at line[end:], for the commands after it (learn); last says w is the
// last word of seg. A ~ at the start of the value, or after a :, is the
// home folder (tildeAt), wherever the value is used later.
func (v lineVars) assigned(cl *call, line, seg string, end int, w string, last bool, home, cwd string) {
	after := line[min(end, len(line)):]
	cut := strings.HasPrefix(after, "$(") || strings.HasPrefix(after, "`")
	sure := surelyRuns(line, end-len(seg), end)
	name, val, _ := strings.Cut(w, "=")
	if !varName.MatchString(name) {
		if i := strings.IndexAny(name, "+["); i > 0 {
			v.set(cl, name[:i], nil, false, false, home, cwd) // NAME+=value, NAME[i]=value
		}
		return
	}
	// NAME="$(...)" ends the segment at NAME=" as NAME=$(...) does at NAME=
	quoted := strings.HasSuffix(seg, `"`)
	if last && val == "" && strings.HasSuffix(strings.TrimSuffix(seg, `"`), "=") {
		switch {
		case strings.HasPrefix(after, "("): // NAME=(...): an array
			v.set(cl, name, nil, false, sure, home, cwd)
			return
		case cut:
			out, ok := "", false
			if o := commandOutputs(after); len(o) > 0 && o[0].start == 0 {
				out, ok = outputValue(cl, o[0].body, false, v)
				rest := after[o[0].end:]
				if quoted {
					ok = ok && strings.HasPrefix(rest, `"`)
					rest = strings.TrimPrefix(rest, `"`)
				}
				ok = ok && (rest == "" || strings.ContainsRune(" \t\n;&|)", rune(rest[0])))
			}
			v.set(cl, name, []string{out}, ok, sure, home, cwd)
			if !ok && len(commandOutputs(after)) > 0 {
				v.addReadings(name, v.printedReadings(cl, printedBody(line, commandOutputs(after)[0].body), home, cwd))
			}
			return
		}
	}
	// zsh and dash leave a ~ after a : as it is, bash reads it as the home
	// folder; bash 5.3 reads a ~ with the HOME the shell started with, the
	// others with the line's
	vals, known := v.expand(cl, tildeAt(val, "${HOME}", false), home, cwd)
	for _, t := range []string{tildeAt(val, "${HOME}", true), tildeAt(val, home, true)} {
		x, k := v.expand(cl, t, home, cwd)
		vals, known = append(vals, x...), known && k
	}
	v.set(cl, name, vals, known && !(last && cut), sure, home, cwd)
}

// tildeAt is val, an assigned value, with each ~ the shell reads as the
// home folder written as h: one at its start, and with colons one after
// each :, where a / or the end of the part follows it. A ~ the shell gives
// as text is marked (literalMarks), never read so.
func tildeAt(val, h string, colons bool) string {
	parts := strings.Split(val, ":")
	for i, p := range parts {
		if (i == 0 || colons) && (p == "~" || strings.HasPrefix(p, "~/")) {
			parts[i] = h + p[1:]
		}
	}
	return strings.Join(parts, ":")
}

// fields adds to vals the fields the shell may split them into: at blanks,
// and at each character of an IFS value the line sets. An IFS the guard
// cannot know leaves them unknown.
func (v lineVars) fields(vals []string) ([]string, bool) {
	seps, ok := v.separators()
	if !ok {
		return vals, false
	}
	out := vals
	for _, val := range vals {
		if f := splitAt(val, seps); len(f) > 1 {
			out = append(out, f...)
		}
	}
	return out, true
}

// separators are the characters the shell may split a value at: blanks,
// and each character of an IFS value the line sets; ok is false when the
// line sets IFS to a value the guard cannot know.
func (v lineVars) separators() (seps string, ok bool) {
	seps = " \t\n"
	ifs, set := v["IFS"]
	if set && ifs == nil {
		return seps, false
	}
	return seps + strings.Join(ifs, ""), true
}

// splitAt is val's fields between the characters of seps, empty ones left
// out.
func splitAt(val, seps string) []string {
	return strings.FieldsFunc(val, func(r rune) bool { return strings.ContainsRune(seps, r) })
}

// values are the values name may have when the line uses it, and whether
// the guard knows them: what the line set it to, the shell's own numbers,
// $PWD, the home folders and the environment.
func (v lineVars) values(cl *call, name, home, cwd string) ([]string, bool) {
	if i := strings.IndexByte(name, '['); i > 0 && strings.HasSuffix(name, "]") && varName.MatchString(name[:i]) {
		return v.values(cl, name[:i], home, cwd) // ${NAME[i]}: an element of NAME, read with NAME's value
	}
	if base := strings.TrimLeft(name, "=~^"); base != name && varName.MatchString(base) {
		return v.values(cl, base, home, cwd) // zsh's ${=NAME}, ${~NAME}, ${^NAME}: NAME's value, split or as a glob
	}
	if i := strings.IndexByte(name, '?'); i > 0 { // ${NAME:?WORD}: NAME's value, or the line stops
		if base := strings.TrimSuffix(name[:i], ":"); varName.MatchString(base) {
			return v.values(cl, base, home, cwd)
		}
	}
	if vals, ok := v[name]; ok {
		if vals == nil {
			return v[partVar(name)], false // unknown, with the readings of its parts the guard knows
		}
		return vals, true
	}
	if _, ok := v[anyVar]; ok && !shellNumbers[name] {
		return nil, false
	}
	switch {
	case shellNumbers[name]:
		return []string{"[0-9]*"}, true
	case name == "PWD":
		return []string{cwd}, cwd != "" && cwd != lostDir
	case name == "HOME":
		return []string{home}, true
	case name == homeVar:
		if h := cl.getenv(homeVar); h != "" {
			return []string{h}, true
		}
		return []string{filepath.Join(home, ".komando")}, true
	case shellOwn[name] || !varName.MatchString(name):
		return nil, false
	}
	if val := cl.getenv(name); val != "" {
		return []string{val}, true
	}
	return nil, false
}

// set adds vals to name's values, or makes them unknown: an assignment may
// not run (false && f=x, (f=x), x | f=x), so it never replaces a value the
// line set. A name the line has not set yet starts from its value before
// the line, or from "" when the environment does not hold it, unless sure
// says the assignment runs (surelyRuns) and no code the guard does not read
// ran before it.
func (v lineVars) set(cl *call, name string, vals []string, known, sure bool, home, cwd string) {
	old, ok := v[name]
	if _, any := v[anyVar]; !ok && sure && !any {
		old, ok = []string{}, true
	}
	if !ok {
		var had bool
		old, had = v.values(cl, name, home, cwd)
		_, any := v[anyVar]
		switch {
		case had:
		case !any && varName.MatchString(name) && !shellOwn[name]:
			old = []string{""}
		default:
			old = nil
		}
	}
	if old == nil || !known {
		v[name] = nil
		v.addReadings(name, vals)
		return
	}
	all := slices.Clone(old)
	for _, x := range vals {
		if !slices.Contains(all, x) {
			all = append(all, x)
		}
	}
	if len(all) > maxValues {
		all = nil
	}
	v[name] = all
}

// mayNotRun finds, before a command of a line, what can skip it, run it in
// a subshell or make it data: && || | & ( ) { } < > # ` and the words of
// compound commands.
var mayNotRun = regexp.MustCompile("[&|(){}<>#`]|\\b(if|then|else|elif|while|until|do|case|for|select|function)\\b")

// surelyRuns says whether the command line[start:end] runs in this shell
// before the commands after it: nothing before it can skip it or put it in
// a subshell, and it is not piped or put in the background. A command
// starts after a cut of the line (shellCuts), so what can come before it
// (mayNotRun) is the line's first such place, found once per check.
func surelyRuns(line string, start, end int) bool {
	after := strings.TrimLeft(line[min(end, len(line)):], " \t")
	first := keptFor(keptKey{name: "may not run", a: line}, func() int {
		countScan()
		if m := mayNotRun.FindStringIndex(line); m != nil {
			return m[0]
		}
		return len(line)
	})
	return first >= start && !strings.HasPrefix(after, "|") && !strings.HasPrefix(after, ")") &&
		(!strings.HasPrefix(after, "&") || strings.HasPrefix(after, "&&"))
}

// forget: the line ran code that can set any variable, so the guard knows
// none from here on.
func (v lineVars) forget() {
	for k := range v {
		if k != redefinedVar && k != aliasVar && k != aliasFrom && k != inUseVar && k != changedVar && k != anyChangeVar && k != treeChangeVar && k != startVar {
			v[k] = nil
		}
	}
	v[anyVar] = nil
}

// checkHandedIn reads the text the line raw hands to a shell
// (feedReader, checkHandedText) in each folder of seen, the folders a
// command of the line may run in, where the text runs as the shell does.
// start, end and inFront are handedContext's.
func checkHandedIn(cl *call, feeds *feedReader, raw string, seen []string, start, end, inFront lineVars, home, cwd string, depth int, own ownTexts) guardDecision {
	var dirs []string
	for _, d := range seen {
		dirs = addDir(dirs, d)
	}
	if len(dirs) > maxDirs {
		return deny("the line moves between folders in more ways than komando's guard follows (more than %d); run its commands as separate lines", maxDirs)
	}
	_, vars := handedContext(cl, start, end, inFront, home, cwd, false)
	for _, d := range dirs {
		if r := firstDeny(feeds.check(cl, home, d, depth, vars, own), checkHandedText(cl, raw, home, d, depth, vars, own)); r.Deny {
			return r
		}
	}
	return allow()
}
