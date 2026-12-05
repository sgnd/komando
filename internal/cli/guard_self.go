package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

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
		p := guardPathAt(cl, a, home, cwd)
		why := guardSelfWhy(p)
		if off >= 0 && globs[off+i] {
			why = guardGlobWhy(cl, a, home, cwd)
		}
		if why != "" && !(why == komandoNamedWhy && (komandoWordHarmless(line, p) || ghSlugOnly(line, a))) {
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
		if why := guardSelfWhy(guardPathAt(cl, w, home, cwd)); why != "" {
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
		p := guardPathAt(cl, w, home, cwd)
		if why := guardSelfWhy(p); why != "" && !(why == komandoNamedWhy && (komandoWordHarmless(whole, p) || ghSlugOnly(whole, m[1]))) {
			d := refuse(m[1], why)
			d.Reason += valueHint(whole, why)
			d.named = why == komandoNamedWhy
			return d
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
	return strings.ReplaceAll(strings.ReplaceAll(w, literalDollar, "$"), unknownOutput, "$(…)")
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

// checkReadSplit refuses read with several names when the guard cannot
// split its input as the shell does: an IFS the line sets, also in front of
// read, or an option that changes what read takes (-d, -n, -N). Each name
// would hold a part of the input the guard cannot name.
func checkReadSplit(mwords []string, vars lineVars) guardDecision {
	prog, args := program(mwords)
	if prog != "read" || len(setNames(prog, args)) < 2 {
		return allow()
	}
	_, ifs := vars["IFS"]
	ifs = ifs || slices.ContainsFunc(mwords, func(w string) bool { return strings.HasPrefix(w, "IFS=") })
	opt := slices.ContainsFunc(args, func(a string) bool { return len(a) > 1 && a[0] == '-' && strings.ContainsAny(a[1:], "dnN") })
	if ifs || opt {
		return plainFormDeny("read splits its input into several names by a separator or an option the guard cannot follow", "read one name, or split the text plainly")
	}
	return allow()
}
