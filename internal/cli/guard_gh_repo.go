package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// ghRepoSlug is a repository as gh's -R takes it, written out:
// [HOST/]OWNER/REPO, each part starting with a letter or a digit and made
// of letters, digits, dot, dash and underscore. A part that starts with a
// dash is another flag, and a part of dots only is a path.
var ghRepoSlug = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*/){1,2}[A-Za-z0-9][A-Za-z0-9._-]*$`)

// literalWord says whether the shell hands the word w, written with its
// quotes, to its program as it stands: no $, backtick, backslash, glob
// character, brace, ~ or !, so only plain text and quotes around it.
func literalWord(w string) bool {
	return !strings.ContainsAny(w, "$`\\*?[]{}~!")
}

// ghRepoValues are the words of line, as komandoPathWord finds them, that
// are the value of the -R or --repo flag of the program gh (-R V, -RV,
// -R=V, --repo V, --repo=V) written out as ghRepoSlug. Each flag gives its
// value once, by its place on the line. With readOnly the gh command must
// also have its group and verb written out and write no local file
// (ghReadsOnly). Another program's -R is a flag of its own.
func ghRepoValues(line string, readOnly bool) []string {
	var found []string
	for _, seg := range splitShell(line) {
		raw := rawWords(seg)
		words := shellWords(strings.Join(raw, " "))
		if len(raw) != len(words) {
			continue
		}
		prog, args := program(words)
		first := len(words) - len(args)
		if prog != "gh" || first < 1 || !literalWord(raw[first-1]) {
			continue
		}
		if readOnly && (len(args) < 2 || !literalWord(raw[first]) || !literalWord(raw[first+1]) || !ghReadsOnly(args)) {
			continue
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			at, v := -1, ""
			switch {
			case (a == "-R" || a == "--repo") && i+1 < len(args):
				i++ // the next word is this flag's value, not a flag
				at, v = first+i, args[i]
			case strings.HasPrefix(a, "--repo="):
				at, v = first+i, a[len("--repo="):]
			case strings.HasPrefix(a, "-R") && len(a) > 2:
				at, v = first+i, strings.TrimPrefix(a[2:], "=")
			}
			if at < 0 || !literalWord(raw[at]) || !ghRepoSlug.MatchString(v) {
				continue
			}
			for _, m := range komandoPathWord.FindAllStringSubmatch(raw[at], -1) {
				found = append(found, m[1])
			}
		}
	}
	return found
}

// ghSlugWords are the repositories of line that name no file: the -R and
// --repo values of a gh command that writes no local file.
func ghSlugWords(line string) []string { return ghRepoValues(line, true) }

// ghRepoValue says whether w is the -R or --repo value of a gh command of
// line, whether or not that command writes a file.
func ghRepoValue(line, w string) bool { return slices.Contains(ghRepoValues(line, false), w) }

// ghSlugOnly says whether every word w of line that komandoPathWord finds
// is a repository given to gh (ghSlugWords), so w names no file.
func ghSlugOnly(line, w string) bool {
	slugs := 0
	for _, s := range ghSlugWords(line) {
		if s == w {
			slugs++
		}
	}
	named := 0
	for _, m := range komandoPathWord.FindAllStringSubmatch(line, -1) {
		if m[1] == w {
			named++
		}
	}
	return slugs > 0 && named <= slugs
}

// komandoWordHarmless says whether a word w of line that ends in /komando
// may stay: nothing is at its path p (no file, link or folder), and line
// cannot create it (harmlessKomandoLine). A repo slug (gh -R sgnd/komando),
// a URL and a loop over repo slugs name no file.
func komandoWordHarmless(line, p string) bool {
	if _, err := os.Lstat(p); err == nil || p == "" {
		return false
	}
	return harmlessKomandoLine(line)
}

// harmlessKomandoLine is a line that creates no file by a name it holds:
// no redirect, no command or process substitution, no variable set, no
// word the shell changes before its program sees it (wordExpands: the
// guard reads a word as written, so a flag or a command group could hide
// in it), and every command a reader, a for loop's list, or gh or git in
// a form that only reads (ghReadsOnly, gitReadsOnly). A for loop over
// plain words may stand for each of them as a whole later word (for n in
// 1 2; do gh pr view $n -R sgnd/komando; done; not down$n, which can spell
// a word the guard refuses), but not in the program of sed or awk, which
// the guard reads as code.
func harmlessKomandoLine(line string) bool {
	if len(redirectFiles(line)) > 0 || strings.ContainsAny(line, "`") || strings.Contains(line, "$(") ||
		strings.Contains(line, "<(") || strings.Contains(line, ">(") {
		return false
	}
	loopVars := map[string]bool{}
	for _, seg := range splitShell(line) {
		raw := rawWords(seg) // <in may stand before the program
		words := shellWords(strings.Join(raw, " "))
		if len(words) > 0 && words[0] == "for" {
			// for NAME in WORDS: a list, not a command
			if !noteLoop(words, loopVars) {
				return false
			}
			continue
		}
		if slices.ContainsFunc(words, envAssign.MatchString) {
			return false
		}
		prog, args := program(words)
		base := filepath.Base(prog)
		refs := loopVars
		if _, code := readerSpecs[base]; code {
			refs = nil // a loop's word in a sed or awk program is code the guard does not read
		}
		if slices.ContainsFunc(raw, func(w string) bool { return wordExpands(w, refs) }) {
			return false
		}
		if len(setNames(base, args)) > 0 {
			return false // printf -v NAME, read, mapfile: a later word reads the value
		}
		switch {
		case prog == "" || readsOnly(base, args):
		case base == "gh" && ghReadsOnly(args):
		case base == "git" && gitReadsOnly(args):
		case base == "orca" && orcaNamesNoFile(args):
		default:
			return false
		}
	}
	return true
}

// noteLoop reads the words of a for loop's head (for NAME in WORDS) and
// notes NAME as a variable of plain words when every word of the list is
// plain (plainLoopWord); any other loop takes NAME off the list, as it
// sets NAME again. It is false when the head holds an expansion.
func noteLoop(words []string, loopVars map[string]bool) bool {
	if len(words) > 1 {
		delete(loopVars, words[1])
	}
	if slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, "$") || strings.Contains(w, unknownOutput) }) {
		return false
	}
	if len(words) >= 4 && words[2] == "in" && varName.MatchString(words[1]) &&
		!slices.ContainsFunc(words[3:], func(w string) bool { return !plainLoopWord(w) }) {
		loopVars[words[1]] = true
	}
	return true
}

// plainLoopWord is a word of a for loop's list that cannot stand for a
// flag, a path or a gh form that writes a file: one word (no space, so the
// shell cannot split it), no glob, brace or ~, no leading -, and not a
// word ghReadsOnly refuses.
func plainLoopWord(w string) bool {
	return w != "" && !strings.ContainsAny(w, "*?[{~ \t\n") && !strings.HasPrefix(w, "-") && !ghWritesLocal(w)
}

// loopRef is a plain reference to a variable: $NAME or ${NAME}.
var loopRef = regexp.MustCompile(`^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)

// wordExpands says whether the shell changes the word w, written with its
// quotes, before its program sees it: a $ outside single quotes that is
// not a plain reference to a name of loopVars (loopRef) that is the whole
// word (wholeWord), or outside quotes
// a glob (*, ?, a [ ] list) or a {a,b} or {a..b} list. A lone [ (the test
// command) and a $ that ends a word or a double quote stay as written. The
// output of a command (unknownOutput, which stands in a line for what the
// guard cannot read) changes the word too.
func wordExpands(w string, loopVars map[string]bool) bool {
	if strings.Contains(w, unknownOutput) {
		return true // the output of a command: the guard does not know what it is
	}
	var q byte
	for i := 0; i < len(w); i++ {
		c := w[i]
		switch {
		case c == '\\' && q != '\'':
			i++ // the next character is plain
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '$':
			if !dollarExpands(w[i+1:], q) {
				continue
			}
			m := loopRef.FindStringSubmatch(w[i:])
			if m == nil || !loopVars[m[1]+m[2]] || !wholeWord(w[:i], w[i+len(m[0]):]) {
				return true
			}
			i += len(m[0]) - 1
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == '*' || c == '?':
			return true
		case c == '[' && strings.IndexByte(w[i+1:], ']') >= 0:
			return true
		case c == '{':
			end := strings.IndexByte(w[i+1:], '}')
			if end >= 0 && (strings.Contains(w[i+1:i+1+end], ",") || strings.Contains(w[i+1:i+1+end], "..")) {
				return true
			}
		}
	}
	return false
}

// wholeWord says whether a reference with before and after around it is the
// whole word, alone or in one pair of double quotes. Stuck to other text a
// loop variable can spell a word the guard refuses (down$n, -$m).
func wholeWord(before, after string) bool {
	return before == "" && after == "" || before == `"` && after == `"`
}

// dollarExpands says whether a $ followed by rest starts an expansion: a
// name, a digit, a special parameter, ${, $(, $[, $' or $". A $ at the end,
// before a blank or before the " that closes a double quote is a plain $.
func dollarExpands(rest string, q byte) bool {
	if rest == "" {
		return false
	}
	c := rest[0]
	if c == '"' {
		return q != '"'
	}
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@*#?$!-{(['", c) >= 0
}

// lineExpands says whether a word of line changes before its program sees
// it (wordExpands with no loop), or the line holds a backquote.
func lineExpands(line string) bool {
	if strings.ContainsRune(line, '`') {
		return true
	}
	for _, seg := range splitShell(line) {
		if slices.ContainsFunc(rawWords(seg), func(w string) bool { return wordExpands(w, nil) }) {
			return true
		}
	}
	return false
}

// orcaNamesNoFile says whether orca, run with args, names only Orca's own
// records (a repo, a worktree, a session: --repo komando): no output and
// no path flag.
func orcaNamesNoFile(args []string) bool {
	for _, a := range args {
		if writesOutput(a) || strings.HasPrefix(a, "--path") || strings.HasPrefix(a, "--file") {
			return false
		}
	}
	return len(args) > 0
}

// writesOutput is a flag that names a file a program writes: -o, -O, -D,
// --output, --dir (also joined to its value).
func writesOutput(a string) bool {
	return a == "-O" || a == "-D" || strings.HasPrefix(a, "--output") || strings.HasPrefix(a, "--dir") ||
		strings.HasPrefix(a, "-o") && !strings.HasPrefix(a, "--")
}

// ghReadsOnly says whether gh, run with args, writes no local file: a
// command group that talks to GitHub only, with no download, clone,
// checkout or copy, and no output flag.
func ghReadsOnly(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "pr", "issue", "run", "release", "repo", "search", "api", "workflow", "label", "status", "auth", "cache", "variable", "ruleset", "project":
	default:
		return false
	}
	for _, a := range args[1:] {
		if writesOutput(a) || ghWritesLocal(a) {
			return false
		}
	}
	return true
}

// ghWritesLocal is a gh word that makes a command write a local file:
// download, checkout, cp, and any clone.
func ghWritesLocal(a string) bool {
	return a == "download" || a == "checkout" || a == "cp" || strings.Contains(a, "clone")
}

// gitReadOnlyCommands only read the repository and the remote.
var gitReadOnlyCommands = map[string]bool{"status": true, "log": true, "show": true, "diff": true, "ls-remote": true, "ls-files": true,
	"ls-tree": true, "rev-parse": true, "rev-list": true, "remote": true, "describe": true, "blame": true, "grep": true,
	"cat-file": true, "shortlog": true, "branch": true, "tag": true, "merge-base": true, "for-each-ref": true, "show-ref": true, "reflog": true}

// gitReadsOnly says whether git, run with args, writes no file outside
// .git: a command in gitReadOnlyCommands, after git's own flags, and no
// output flag.
func gitReadsOnly(args []string) bool {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		if gitValuedOptions[args[i]] {
			i++
		}
	}
	if i >= len(args) || !gitReadOnlyCommands[args[i]] { // past the end: an option's value is missing
		return false
	}
	for _, a := range args[i+1:] {
		if writesOutput(a) {
			return false
		}
	}
	return true
}

// checkGitLineSettings refuses git's words that hand git a program to run
// now, outside the line komando's guard reads: a setting for this one run
// (-c KEY=VALUE, --config-env KEY=VAR, clone's -c and --config) with a key
// not in gitPlainKey, gitLinePlainKey or an empty value; --exec-path=DIR;
// the options that name the program git runs on the other side or for
// each commit (--upload-pack, --receive-pack, --exec, and any start of
// them, which git takes too; clone's -u, rebase's -x, also in a group of
// letters), and an ext:: address, which runs its text as a command. An
// alias such a setting makes (alias.NAME=!...) runs its text in a shell.
func checkGitLineSettings(args []string) guardDecision {
	i := gitSubcommand(args)
	sub := ""
	if i < len(args) {
		sub = args[i]
	}
	for j := 0; j < len(args); j++ {
		a := args[j]
		name, val, eq := strings.Cut(a, "=")
		before, clone := j < i, j > i && sub == "clone"
		config := clone && len(name) > 3 && strings.HasPrefix("--config", name) // git takes the start of a long option
		var kv string
		switch {
		case before && (a == "-c" || a == "--config-env") || clone && (a == "-c" || config && !eq):
			if j+1 < len(args) {
				j++
				kv = args[j]
			}
		case before && name == "--config-env" || config:
			kv = val
		case (before || clone) && strings.HasPrefix(a, "-c") && len(a) > 2:
			kv = a[2:]
		case before && name == "--exec-path" && eq:
			return deny("git --exec-path=DIR runs git's commands from DIR, which komando's guard does not read; run git without it")
		case j > i && len(name) > 2 && strings.HasPrefix(name, "--") && !before &&
			(strings.HasPrefix("--upload-pack", name) || strings.HasPrefix("--receive-pack", name) || strings.HasPrefix("--exec", name)),
			j > i && len(a) > 1 && a[0] == '-' && a[1] != '-' && (sub == "clone" && strings.ContainsAny(a[1:], "uc") || sub == "rebase" && strings.ContainsRune(a[1:], 'x')):
			return deny("git %s %s names a program git runs, which komando's guard does not read; run git without it, or give the user the exact line to run", sub, name)
		case strings.HasPrefix(strings.ToLower(a), "ext::"):
			return deny("git's ext:: address runs its text as a command, which komando's guard does not read; use an ssh or https address")
		default:
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		if v != "" && !gitPlainKey(k) && !gitLinePlainKey(k, v) {
			return deny("the git setting %s for this run may name a program git runs, which komando's guard does not read; run git without it, or give the user the exact line to run", k)
		}
	}
	return allow()
}

// gitLinePlainKey says whether a setting for one git run holds plain data
// beyond gitPlainKey: the common ones that turn a feature off or name a
// protocol, never ext (which runs a command).
func gitLinePlainKey(k, v string) bool {
	k = strings.ToLower(k)
	if sec, rest, ok := strings.Cut(k, "."); ok && sec == "advice" && !strings.Contains(rest, ".") {
		return true
	}
	if k == "protocol.allow" {
		return strings.ToLower(v) != "always"
	}
	if p, ok := strings.CutPrefix(k, "protocol."); ok {
		name, _ := strings.CutSuffix(p, ".allow")
		return p == "version" || strings.HasSuffix(p, ".allow") && name != "ext" && !strings.Contains(name, ".")
	}
	return gitLineKeys[k]
}

// gitLineKeys are more plain keys an agent sets for one git run.
var gitLineKeys = map[string]bool{"gc.auto": true, "core.abbrev": true, "core.commentchar": true, "core.untrackedcache": true,
	"http.sslverify": true, "transfer.fsckobjects": true, "diff.noprefix": true, "submodule.recurse": true, "maintenance.auto": true}

// checkFetchNames checks, as checkWritten does, the files curl and wget
// write that no output option names: curl's other output files (-D, -c,
// --trace and the like), and a file named by the address (curl -O, wget
// without -O) in the folder --output-dir or -P names, or the working
// folder. The name is read as any name in that folder when the guard
// cannot tell it: the server may choose it (curl -J, wget's
// --content-disposition), a word is no plain address (no ://, a curl {a,b}
// or [a-z] range), a list or config file gives the addresses (curl -K,
// wget -i, -e, --config), or wget makes folders (-r, -m, -x, -nH). wget
// takes the start of a long option for the whole (--directory-p=).
func checkFetchNames(cl *call, base string, args []string, globs []bool, vars lineVars, home, cwd string) guardDecision {
	if base != "curl" && base != "wget" {
		return allow()
	}
	dir, dirGlob, remote, named, anyName := "", false, false, false, false
	var addrs []string
	for j := 0; j < len(args); j++ {
		a := args[j]
		name, val, eq := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			name, eq = a, false
		}
		value := func() (string, bool, bool) {
			if eq {
				return val, globs[j], true
			}
			if j+1 < len(args) {
				j++
				return args[j], globs[j], true
			}
			return "", false, false
		}
		long := func(full string, least int) bool {
			if base == "wget" {
				return len(name) >= least && strings.HasPrefix(full, name)
			}
			return name == full
		}
		switch {
		case a == "--":
		case base == "curl" && fetchFiles[name], base == "wget" && (long("--output-file", 10) || long("--append-output", 4)):
			if f, g, ok := value(); ok {
				if d := checkWritten(cl, f, g, true, vars, home, cwd); d.Deny {
					return d
				}
			}
		case base == "curl" && name == "--output-dir", base == "wget" && (name == "-P" || long("--directory-prefix", 4)):
			dir, dirGlob, _ = value()
		case base == "curl" && (name == "-O" || name == "--remote-name" || name == "--remote-name-all"):
			remote = true
		case base == "curl" && (name == "-J" || name == "--remote-header-name" || name == "-K" || name == "--config"),
			base == "wget" && (long("--content-disposition", 4) || long("--trust-server-names", 4) || long("--recursive", 4) ||
				long("--mirror", 4) || long("--force-directories", 4) || long("--no-host-directories", 6) || long("--input-file", 4) ||
				long("--execute", 4) || long("--config", 6) || long("--base", 4)):
			anyName = true
		case base == "curl" && (name == "-o" || name == "--output"), base == "wget" && (name == "-O" || long("--output-document", 10)):
			named = true
			value()
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1:
			// short letters, joined as -sSLO or -sDFILE: a letter that takes a
			// value takes the rest of the word, or the next word
			valued := curlValued
			if base == "wget" {
				valued = wgetValued
			}
			for k := 1; k < len(a); k++ {
				c := a[k]
				remote = remote || base == "curl" && c == 'O'
				anyName = anyName || strings.ContainsRune(map[string]string{"curl": "JK", "wget": "rmxien"}[base], rune(c))
				if base == "wget" && c == 'n' {
					k++ // -n takes the one letter after it: -nv, -nH
					continue
				}
				if !strings.ContainsRune(valued, rune(c)) {
					continue
				}
				f, g, ok := a[k+1:], globs[j], k+1 < len(a)
				if !ok && j+1 < len(args) {
					j++
					f, g, ok = args[j], globs[j], true
				}
				switch {
				case !ok:
				case base == "curl" && (c == 'D' || c == 'c'), base == "wget" && (c == 'o' || c == 'a'):
					if d := checkWritten(cl, f, g, true, vars, home, cwd); d.Deny {
						return d
					}
				case base == "wget" && c == 'P':
					dir, dirGlob = f, g
				}
				named = named || c == 'o' && base == "curl" || c == 'O' && base == "wget"
				break
			}
		case base == "wget" && strings.HasPrefix(a, "--"):
		case !strings.HasPrefix(a, "-"):
			addrs = append(addrs, a)
		}
	}
	if base == "wget" {
		remote = !named
	}
	if !remote {
		return allow()
	}
	return checkFetchedNames(cl, dir, dirGlob, addrs, anyName, vars, home, cwd)
}

// checkFetchedNames checks the files curl -O or wget write in dir (the
// working folder when ""), named after addrs, or any name (checkFetchNames).
func checkFetchedNames(cl *call, dir string, dirGlob bool, addrs []string, anyName bool, vars lineVars, home, cwd string) guardDecision {
	join := func(n string) string {
		if dir == "" {
			return n
		}
		return strings.TrimSuffix(dir, "/") + "/" + n
	}
	var names []string
	for _, u := range addrs {
		names = append(names, fetchName(u))
	}
	if anyName || len(addrs) == 0 || slices.Contains(names, "") {
		// any name: the ones that run later and a protected folder's own files
		names = append(names, ".profile", ".bashrc", "config")
	}
	for _, n := range names {
		if n == "" {
			continue
		}
		if d := checkWritten(cl, join(n), dirGlob, true, vars, home, cwd); d.Deny {
			return d
		}
	}
	return allow()
}

// fetchFiles are curl's options that name a file it writes besides its
// output.
var fetchFiles = map[string]bool{"-D": true, "--dump-header": true, "-c": true, "--cookie-jar": true, "--trace": true,
	"--trace-ascii": true, "--stderr": true, "--etag-save": true, "--libcurl": true, "--hsts": true, "--alt-svc": true}

// curlValued and wgetValued are the short options that take a value.
const (
	curlValued = "ACDEFHKPQTUXYbcdeoruwxyz"
	wgetValued = "ABDIOPQRTUXYaeilotw"
)

// fetchName is the file name curl -O and wget give the address u: the
// last part of its path, without a query; "" when the guard cannot tell
// (no ://, a variable, curl's {a,b} and [a-z] ranges).
func fetchName(u string) string {
	_, rest, ok := strings.Cut(u, "://")
	if !ok || strings.ContainsAny(rest, "$`{}[]") {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "#")
	_, p, hasPath := strings.Cut(rest, "/")
	if !hasPath || p == "" || strings.HasSuffix(p, "/") {
		return "index.html"
	}
	return p[strings.LastIndex(p, "/")+1:]
}

// checkContainerMounts refuses a container program's word that hands a
// host file or folder to a container, which reads it there, each read as
// checkWholeRead reads it: the host side of a bind mount (-v, --volume,
// --mount src=, also in a group of letters: -itv), every operand of a
// build (any may be its context), a build's --build-context, --secret
// src=, --ssh, --env-file and -f files, and a cp source. A named volume
// (no / in its name) is no host folder.
func checkContainerMounts(cl *call, base string, args []string, vars lineVars, home, cwd string) guardDecision {
	if !containerPrograms[base] {
		return allow()
	}
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		if containerGlobalValued[args[i]] {
			i++
		}
	}
	sub := args[min(i, len(args)):]
	for len(sub) > 0 && (sub[0] == "container" || sub[0] == "image" || sub[0] == "buildx" || sub[0] == "builder") {
		sub = sub[1:]
	}
	if len(sub) == 0 {
		return allow()
	}
	build := sub[0] == "build"
	shortValued := "vepwuhlcm" // run's and create's letters that take a value
	if build {
		shortValued = "ft"
	}
	var hosts, operands []string
	mount := func(v string) {
		at := 0
		if len(v) > 2 && v[1] == ':' && (v[2] == '/' || v[2] == '\\') {
			at = 2 // D:/x:/k: the host side keeps its drive
		}
		h, _, _ := strings.Cut(v[at:], ":")
		hosts = append(hosts, v[:at]+h)
	}
	fields := func(v string, keys ...string) { // k=DIR or KEY,src=FILE
		for _, f := range strings.Split(v, ",") {
			if k, v, ok := strings.Cut(f, "="); ok && (len(keys) == 0 || slices.Contains(keys, k)) {
				hosts = append(hosts, v)
			} else if !ok && len(keys) == 0 {
				hosts = append(hosts, f)
			}
		}
	}
	for j := 1; j < len(sub); j++ {
		a := sub[j]
		name, val, eq := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			name, val, eq = a, "", false
		}
		next := func() string {
			if eq {
				return val
			}
			if j+1 < len(sub) {
				j++
				return sub[j]
			}
			return ""
		}
		switch {
		case name == "--volume":
			mount(next())
		case name == "--mount":
			fields(next(), "src", "source")
		case build && name == "--secret":
			fields(next(), "src", "source", "env")
		case build && (name == "--build-context" || name == "--ssh"):
			fields(next())
		case name == "--env-file" || build && name == "--file":
			hosts = append(hosts, next())
		case containerValued[name]:
			next()
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1:
			for k := 1; k < len(a); k++ {
				if !strings.ContainsRune(shortValued, rune(a[k])) {
					continue
				}
				v := a[k+1:]
				if v == "" && j+1 < len(sub) {
					j++
					v = sub[j]
				}
				switch a[k] {
				case 'v':
					mount(v)
				case 'f':
					hosts = append(hosts, v)
				}
				break
			}
		case strings.HasPrefix(a, "-"):
		default:
			operands = append(operands, a)
		}
	}
	switch {
	case build:
		hosts = append(hosts, operands...)
	case sub[0] == "cp":
		if len(operands) > 0 && !strings.Contains(strings.SplitN(operands[0], "/", 2)[0], ":") {
			hosts = append(hosts, operands[0])
		}
	}
	return checkContainerHosts(cl, base, sub[0], hosts, vars, home, cwd)
}

// checkContainerHosts reads each host file or folder of hosts a container
// program's command sub hands to a container (checkContainerMounts): a
// secret file or a kept folder is refused, and a folder written out is
// refused too when it holds one (workingFolderWord).
func checkContainerHosts(cl *call, base, sub string, hosts []string, vars lineVars, home, cwd string) guardDecision {
	for _, h := range hosts {
		if h == "" || h == "-" || strings.Contains(h, "://") || !strings.ContainsAny(h, "/~$."+unknownOutput) {
			continue // a named volume, a context read from the input or an address
		}
		values, known := vars.expand(cl, h, home, cwd) // $(pwd) reads as $PWD (outputText)
		if !known || strings.Contains(h, unknownOutput) {
			return deny("%s %s hands a folder komando's guard cannot read before the line runs to a container; name the folder on the line", base, sub)
		}
		for _, v := range values {
			if why := secretWord(cl, v, home, cwd, wordHasGlob(v)); why != "" {
				return secretDeny(h, why, "", false)
			}
			if !workingFolderWord(h) {
				if d := checkWholeRead(cl, h, v, base+" "+sub, wordHasGlob(v), home, cwd); d.Deny {
					return d
				}
				continue
			}
			for _, p := range guardPathsAt(cl, v, home, cwd) {
				if isProtectedPlace(cl, p, home) {
					return keptReadDeny(h, base+" "+sub, false)
				}
			}
		}
	}
	return allow()
}

// checkOutputVars refuses an argument the program base may open
// (openedArgs) or a < file of seg that names a place inside or around a
// variable the line set from a command output or input (x=$(cmd), read x,
// mapfile x): such a value may be any folder, as the output itself
// (checkOutputPlaces). A whole "$x" stays.
func checkOutputVars(base string, args []string, seg string, vars lineVars) guardDecision {
	var words, places []string // whole values count in opened words; a cd counts a place
	opened := openedArgs(base, args)
	for k, a := range args {
		switch {
		case opened[k]:
			words = append(words, a)
		case shellDirCommands[base]:
			places = append(places, a)
		}
	}
	for _, m := range readRedirect.FindAllStringSubmatch(seg, -1) {
		words = append(words, m[1])
	}
	refuse := func(w, name string) guardDecision {
		return deny("%s names a place by $%s, which the line set from a command's output or input, which komando's guard cannot read before the line runs; name the place by its full path"+komandoValueHint, w, name)
	}
	for _, w := range places {
		for _, m := range outputVarRef.FindAllStringSubmatch(w, -1) {
			if markedVar(vars, m[1]) && strings.ContainsAny(strings.Replace(w, m[0], "", 1), "/~") {
				return refuse(w, m[1])
			}
		}
	}
	// in a word a program may open, any form of a marked value counts
	// (${x:-a}, ${#x}, "$x$y", --file=$x): what is left is not worked out
	for _, w := range words {
		for _, m := range markedRef.FindAllStringSubmatch(w, -1) {
			if markedVar(vars, m[1]) {
				return refuse(w, m[1])
			}
		}
	}
	return allow()
}

// markedVar says whether the line set name from a command's output or
// input: a value the guard does not know, or one that holds an output.
func markedVar(vars lineVars, name string) bool {
	vals, set := vars[name]
	return set && (vals == nil || slices.ContainsFunc(vals, func(v string) bool { return strings.Contains(v, unknownOutput) }))
}

// outputVarRef is a $NAME or ${NAME...} in a word; declareFamily are the
// builtins whose arguments are assignments.
var (
	outputVarRef  = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)(\[[^]]*\])?\}?`)
	markedRef     = regexp.MustCompile(`\$\{?[!#]?([A-Za-z_][A-Za-z0-9_]*)`)
	declareFamily = map[string]bool{"export": true, "local": true, "declare": true, "typeset": true, "readonly": true}
)

// checkFunctionOutputs refuses bash 5.3's command outputs that run in
// this shell, ${ cmd; } and ${| cmd; }: komando's guard does not read them
// as outputs.
func checkFunctionOutputs(raw string) guardDecision {
	if functionOutput.MatchString(raw) {
		return deny("the line holds a ${ ...; } or ${| ...; } command output, which komando's guard does not read; use $( ... ) or run the command on its own")
	}
	return allow()
}

var functionOutput = regexp.MustCompile(`\$\{[\s|]`)

// ghNamesNoFile says whether gh with args is a command whose plain words
// are numbers, names or branches, never files: view, list, checks, diff,
// merge, comment, status of a pr, an issue, a run or a repo. Its file
// options (ghFileOption) are still read.
func ghNamesNoFile(args []string) bool {
	return len(args) > 1 && slices.Contains([]string{"pr", "issue", "run", "repo"}, args[0]) &&
		slices.Contains([]string{"view", "list", "checks", "diff", "merge", "comment", "status"}, args[1])
}

// ghFileOption says whether the gh option o takes a file it reads.
func ghFileOption(o string) bool {
	return slices.Contains([]string{"-F", "--field", "-f", "--raw-field", "--body-file", "--input", "-b", "--body"}, o)
}
