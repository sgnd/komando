package cli

import (
	"fmt"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/store"
)

// The agent guard keeps an AI agent's own tools (reading files, running
// shell commands on this computer) away from secrets, so the agent goes
// through komando, which hides them. komando cannot see what an agent does
// outside it; the agent's harness can, and asks komando before each tool
// call (`komando agent skill install` sets that up for Claude Code).

// guardDecision is what the guard says about one tool call. Deny is false
// for calls it lets through.
type guardDecision struct {
	Deny   bool
	Reason string
	// named is set when the refusal is for a word that names a file called
	// komando (komandoNamedWhy), so a caller that knows the line holds an
	// expansion the check could not see can add komandoValueHint.
	named bool
}

func allow() guardDecision { return guardDecision{} }

func deny(format string, a ...any) guardDecision {
	return guardDecision{Deny: true, Reason: fmt.Sprintf(format, a...)}
}

// checkTool decides about one agent tool call: the tool's name and input as
// Claude Code sends them (Read, Edit, Write, MultiEdit, NotebookEdit, Grep,
// Glob, Bash). cwd is the agent's working folder, from the hook input, or
// "" when it is not known: relative paths are read from it.
func checkTool(cl *call, tool string, in map[string]any, home, cwd string) guardDecision {
	defer beginLookups()()
	str := func(k string) string { s, _ := in[k].(string); return s }
	switch tool {
	case "Read", "Edit", "Write", "MultiEdit", "NotebookEdit":
		p := str("file_path")
		if p == "" {
			p = str("notebook_path")
		}
		if why := secretWord(cl, p, home, cwd, false); why != "" {
			return deny("%s is %s. komando keeps it away from AI agents; ask the user if you need something from it%s", p, why, viaKomando(why))
		}
		if why := guardSelfWordWhy(cl, p, home, cwd); tool != "Read" && why != "" {
			return deny("%s is %s; an AI agent does not change it: %s", p, why, selfWayOut(why))
		}
		if tool != "Read" {
			if why := homeWriteWhy(cl, p, home, cwd, false); why != "" {
				return refuseHomeWrite(p, why)
			}
		}
	case "Grep", "Glob":
		if why := secretWord(cl, str("path"), home, cwd, false); why != "" {
			return deny("%s is %s; ask the user if you need something from it", str("path"), why)
		}
		if g := str("glob"); g != "" && sensitiveName(g) {
			return deny("%s matches files that hold secrets; leave them out of the search", g)
		}
		if tool != "Grep" {
			break // Glob lists names; Grep reads the files
		}
		dir := str("path")
		if dir == "" {
			dir = cwd // Grep searches the working folder by default
		}
		if dir == "" {
			break
		}
		for _, p := range guardPathsAt(cl, dir, home, cwd) {
			switch { // as checkWholeRead reads a folder rg is given
			case isProtectedPlace(cl, p, home):
				return keptReadDeny(dir, "Grep", false)
			case holdsProtected(cl, p, home):
				return heldDeny(cl, dir, p, home, "a search of it reads them", "search a project folder instead")
			}
		}
		if g := str("glob"); g != "" && !filepath.IsAbs(g) {
			// Grep reads what the glob picks: path/.komando/* reads komando's
			// data; dir as written, so a .. in it is read both ways
			if why := secretWord(cl, strings.TrimRight(dir, `/\`)+string(filepath.Separator)+g, home, cwd, true); why != "" {
				return deny("%s in %s matches %s; leave it out of the search", g, dir, why)
			}
		}
	case "Bash":
		return checkShell(cl, str("command"), home, cwd)
	}
	return allow()
}

func viaKomando(why string) string {
	if why == komandoData {
		return ". Use komando commands instead: `komando list`, `komando credential list`, `komando audit list`"
	}
	return ""
}

// secretPath says why a path on this computer is off limits, or "".
func secretPath(cl *call, p, home string) string {
	if p == "" {
		return ""
	}
	p = underHome(guardPath(cl, p, home), home)
	if isProcEnviron(p) {
		return procEnv
	}
	stores, ssh, files := storePlaces(home), sshPlace(home), secretHomeFiles(cl, home)
	komandoDirs := []string{filepath.Join(home, ".komando"), store.Home()}
	if h := cl.getenv("KOMANDO_HOME"); h != "" {
		komandoDirs = append(komandoDirs, h)
	}
	for _, d := range komandoDirs {
		if r := realPath(d); r != d {
			komandoDirs = append(komandoDirs, r) // a path seen through its links matches too
		}
	}
	if caseFoldFS {
		// ~/.KOMANDO/state.json is the same file on these systems
		p = foldCase(p)
		for i, d := range komandoDirs {
			komandoDirs[i] = foldCase(d)
		}
	}
	in := func(dir string) bool {
		if caseFoldFS {
			dir = foldCase(dir)
		}
		return pathIn(p, dir)
	}
	for _, d := range komandoDirs {
		if in(d) {
			if strings.HasSuffix(p, ".pub") {
				return "" // a public key is meant to be shared
			}
			return komandoData
		}
	}
	for _, d := range runPlaces(home) {
		if in(d) {
			return runFolderWhy
		}
	}
	same := func(a, b string) bool {
		if caseFoldFS {
			b = foldCase(b)
		}
		return a == b
	}
	for _, st := range stores {
		for _, d := range st.forms() {
			if in(d) {
				return st.why(credentialStoreWhy, d)
			}
		}
	}
	base := filepath.Base(p)
	for _, d := range ssh.forms() {
		if in(d) && !same(filepath.Clean(p), d) {
			switch {
			case strings.HasSuffix(base, ".pub"), strings.HasPrefix(base, "known_hosts"), base == "config", base == "authorized_keys":
				return ""
			}
			return ssh.why(privateKeyWhy, d)
		}
	}
	for _, f := range files {
		for _, d := range f.place.forms() {
			if same(p, d) {
				return f.place.why(f.what, d)
			}
		}
	}
	if sensitiveName(p) {
		return secretFileWhy
	}
	return ""
}

// caseFoldFS: the file systems macOS and Windows use by default do not
// tell ~/.komando from ~/.KOMANDO.
var caseFoldFS = runtime.GOOS == "darwin" || runtime.GOOS == "windows"

// pathIn reports whether p is dir or a path in it.
func pathIn(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// isProcEnviron: /proc/PID/environ, also /proc/self/task/1/environ, holds
// the variables of a process, komando's vault passphrase among them.
func isProcEnviron(p string) bool {
	// with / on Windows too, where Cygwin and MSYS shells have /proc; a path
	// made absolute there gains a drive (C:\proc\self\environ), which is
	// left out so the check still sees /proc
	p = path.Clean(filepath.ToSlash(strings.TrimPrefix(p, filepath.VolumeName(p))))
	return strings.HasPrefix(p, "/proc/") && path.Base(p) == "environ"
}

// holdsProtected reports whether the folder p holds one of the folders
// secretPath guards (p is the home folder, /Users or /), or where a linked
// file that may not be read really is (~/clusters holds the kube config
// ~/.kube/config leads to): a recursive read of p reads them too.
func holdsProtected(cl *call, p, home string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	places := append(protectedPlaces(cl, home), linkedSecretPlaces(home)...)
	for _, q := range []string{filepath.Clean(p), realPath(p)} {
		for _, d := range places {
			if caseFoldFS {
				q, d = foldCase(q), foldCase(d)
			}
			if q != d && pathIn(d, q) {
				return true
			}
		}
	}
	return false
}

// isProtectedPlace says whether p is itself one of the folders the guard
// keeps (~/.ssh, whose own name is no secret so that ls ~/.ssh stays
// open): reading all of it reads what it keeps.
func isProtectedPlace(cl *call, p, home string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	for _, q := range []string{filepath.Clean(p), realPath(p)} {
		for _, d := range protectedPlaces(cl, home) {
			if q == d || caseFoldFS && foldCase(q) == foldCase(d) {
				return true
			}
		}
	}
	return false
}

// readsProtectedGlob says whether reading all of each folder the glob w
// names, read from cwd, can read a place the guard keeps: a folder it
// matches now is or holds one, or it can match one or a path in one by
// name (~/.ss?, ~/.{ssh,x}, ~/.ssh*), whether or not it is there yet.
func readsProtectedGlob(cl *call, w, home, cwd string) bool {
	pats, whole := expandBraces(w)
	if !whole {
		return true
	}
	for _, pat := range pats {
		for _, p := range guardPathsAt(cl, pat, home, cwd) {
			if !filepath.IsAbs(p) {
				continue // relative, and the folder is not known (lostRead)
			}
			if !wordHasGlob(p) && (isProtectedPlace(cl, p, home) || holdsProtected(cl, p, home)) {
				return true // a brace list leaves plain names
			}
			if m, err := filepath.Glob(p); err == nil {
				for i, f := range m {
					if i == 500 {
						break
					}
					if shellGlobMatches(p, f) && (isProtectedPlace(cl, f, home) || holdsProtected(cl, f, home)) {
						return true
					}
				}
			}
			for _, d := range protectedPlaces(cl, home) {
				for _, q := range []string{p, realPath(p)} {
					if _, ok := globUnder(q, d, home); ok {
						return true
					}
				}
			}
		}
	}
	return false
}

// removingPrograms delete the files and folders their arguments name. A
// refusal of one says that a person deletes such a file by hand.
var removingPrograms = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "shred": true, "trash": true, "srm": true}

// secretDeny refuses an AI agent's use of w, which is why. A delete of it
// (removes) says that the person deletes it by hand; komando's own data
// keeps the way to komando's commands.
func secretDeny(w, why, spaceHint string, removes bool) guardDecision {
	if removes && why != komandoData {
		return deny("%s is %s. komando keeps it away from AI agents; tell the person to delete %s by hand if it should go%s", w, why, w, spaceHint)
	}
	return deny("%s is %s. komando keeps it away from AI agents; ask the user if you need something from it%s%s", w, why, spaceHint, viaKomando(why))
}

// keptReadDeny refuses base, which reads all of each folder it is given,
// for the word w that is (or, as a glob, can name) a folder the guard
// keeps itself.
func keptReadDeny(w, base string, glob bool) guardDecision {
	what := "is a folder"
	if glob {
		what = "can name a folder"
	}
	if removingPrograms[base] {
		return deny("%s %s komando keeps away from AI agents (private keys, credentials or komando's data), and %s deletes all of it; tell the person to delete what should go by hand", w, what, base)
	}
	return deny("%s %s komando keeps away from AI agents (private keys, credentials or komando's data), and %s reads all of it; work on a project folder instead, or ask the user", w, what, base)
}

// secretWord is secretPath for a word as the agent wrote it: a relative path
// is read from cwd, and links and hard links are followed. glob says the
// shell expands the word (it has unquoted *, ?, [ or {): it is then off
// limits when it could match a protected path (`~/.komand?/vault.ke?`),
// whether or not the file is there yet.
func secretWord(cl *call, w, home, cwd string, glob bool) string {
	if w == "" {
		return ""
	}
	if glob {
		return secretGlob(cl, w, home, cwd)
	}
	for _, p := range guardPathsAt(cl, w, home, cwd) {
		if why := secretPath(cl, p, home); why != "" {
			return why
		}
		if real := realPath(p); real != p {
			if why := secretPath(cl, real, home); why != "" {
				return why
			}
		}
		if filepath.IsAbs(p) {
			if why := hardLinkSecret(cl, p, home); why != "" {
				return why
			}
		}
	}
	return ""
}

// guardPathAt is guardPath, with a relative path joined to cwd when cwd is
// known (not "" or lostDir).
func guardPathAt(cl *call, w, home, cwd string) string {
	f := guardPathsAt(cl, w, home, cwd)
	return f[len(f)-1]
}

// guardPathsAt are the places the word w names, read from cwd as
// guardPathAt reads it (pathForms): cleaned, where a tool that tidies a
// path before it opens it goes, and where the system goes, last.
func guardPathsAt(cl *call, w, home, cwd string) []string {
	p := guardRawOn(cl, w, home, cwd)
	if !filepath.IsAbs(p) {
		if cwd == "" || cwd == lostDir {
			return []string{filepath.Clean(p)}
		}
		p = cwd + string(filepath.Separator) + p
	}
	return pathForms(p)
}

func wordHasGlob(w string) bool { return strings.ContainsAny(w, "*?[{") }

// secretGlob: a glob is off limits when a file it matches here is, or when
// it could name a protected folder or something in it: `~/.komand?`,
// `~/.ss?/id_*` and `.komando/keys/*` (from the home folder) all count.
func secretGlob(cl *call, w, home, cwd string) string {
	pats, whole := expandBraces(w)
	if !whole {
		return braceLimitWhy
	}
	for _, pat := range pats {
		for _, p := range guardPathsAt(cl, pat, home, cwd) {
			if why := secretGlobAt(cl, p, home); why != "" {
				return why
			}
		}
	}
	return ""
}

// secretGlobAt is secretGlob for p, one place a pattern of the glob names.
func secretGlobAt(cl *call, p, home string) string {
	if last := filepath.Base(p); strings.HasPrefix(last, ".") {
		for _, n := range []string{".env", ".env.local", ".env.production", ".pgpass", ".my.cnf", ".netrc", ".git-credentials", ".htpasswd", ".npmrc", ".pypirc"} {
			if ok, _ := filepath.Match(last, n); ok {
				return secretFileWhy
			}
		}
	}
	if !filepath.IsAbs(p) {
		return "" // relative, and the folder is not known
	}
	if m, err := filepath.Glob(p); err == nil {
		last := filepath.Base(p)
		for i, f := range m {
			if i == 500 {
				break
			}
			if strings.HasPrefix(filepath.Base(f), ".") && !strings.HasPrefix(last, ".") {
				continue // the shell's * does not match a dot file
			}
			if isCredentialStore(f, home) && filepath.Base(p) == "*" {
				continue // `du -sh ~/*/*` names ~/Library/Keychains, it does not read it
			}
			if why := secretPath(cl, realPath(f), home); why != "" {
				return why
			}
		}
	}
	for _, d := range protectedPlaces(cl, home) {
		for _, q := range []string{p, realPath(p)} {
			if c, ok := globUnder(q, d, home); ok {
				if why := secretPath(cl, c, home); why != "" {
					return why
				}
			}
		}
	}
	return ""
}

// credentialStores are the folders under home that other programs keep
// their credentials in.
var credentialStores = []string{".gnupg", ".password-store", ".aws", ".config/gcloud", ".azure", ".kube", "Library/Keychains"}

func isCredentialStore(p, home string) bool {
	for _, st := range storePlaces(home) {
		for _, d := range st.forms() {
			if p == d || caseFoldFS && foldCase(p) == foldCase(d) {
				return true
			}
		}
	}
	return false
}

// protectedDirs are the folders secretPath guards as a whole.
func protectedDirs(cl *call, home string) []string {
	dirs := []string{filepath.Join(home, ".komando"), filepath.Join(home, ".ssh"), filepath.Join(home, ".docker")}
	if h := cl.getenv("KOMANDO_HOME"); h != "" {
		dirs = append(dirs, filepath.Clean(h))
	}
	for _, d := range credentialStores {
		dirs = append(dirs, filepath.Join(home, d))
	}
	return dirs
}

// globUnder reports whether the glob p can match the folder dir or a path
// in it, and gives that path with the rest of the glob after dir, e.g.
// ~/.komand?/keys/* gives ~/.komando/keys/*. Like the shell, * and ? do
// not match a leading dot. A glob that ends in a bare * at a credential
// store names the folder among others (`du -sh ~/*/*`); it does not count.
func globUnder(p, dir, home string) (string, bool) {
	if caseFoldFS {
		p, dir, home = foldCase(p), foldCase(dir), foldCase(home)
	}
	// by / on every system: a Windows path has \ between its parts
	pc := strings.Split(strings.Trim(filepath.ToSlash(p), "/"), "/")
	dc := strings.Split(strings.Trim(filepath.ToSlash(dir), "/"), "/")
	if len(pc) < len(dc) {
		return "", false
	}
	if len(pc) == len(dc) && pc[len(pc)-1] == "*" && isCredentialStore(dir, home) {
		return "", false
	}
	for i, d := range dc {
		if strings.HasPrefix(d, ".") && !strings.HasPrefix(pc[i], ".") && pc[i] != d {
			return "", false
		}
		if ok, err := filepath.Match(pc[i], d); err != nil || !ok {
			return "", false
		}
	}
	return filepath.Join(append([]string{dir}, pc[len(dc):]...)...), true
}

func guardPath(cl *call, p, home string) string { return guardPathOn(cl, p, home, "") }

// guardPathOn is guardPath for a word read in the working folder cwd: on
// Windows a path that starts at the root but names no drive is on cwd's
// drive (onDrive).
func guardPathOn(cl *call, p, home, cwd string) string {
	if p = guardRawOn(cl, p, home, cwd); filepath.IsAbs(p) {
		return lexOrKernel(p)
	}
	return p // guardPathAt puts the working folder in front, then reads it
}

// guardRawOn is the word p as guardPathOn reads it, before a .. in it is
// read (pathForms): ~, $HOME and $KOMANDO_HOME put in front, ~+ and ~0 the
// working folder cwd when it is known, a relative path left as it is. A ~
// or $ the shell gives as text (literalMarks) is text: at the start, the
// name is one in the working folder.
func guardRawOn(cl *call, p, home, cwd string) string {
	p = strings.Trim(p, `"'`)
	if strings.HasPrefix(p, literalTilde) || strings.HasPrefix(p, literalDollar) {
		p = "./" + p
	}
	p = unmark(p)
	if t, rest, _ := strings.Cut(p, "/"); (t == "~+" || t == "~0" || t == "~+0") && cwd != "" && cwd != lostDir {
		p = cwd + string(filepath.Separator) + rest
	}
	if runtime.GOOS == "windows" {
		p = onDrive(msysDrive(p), cwd, home)
	}
	kh := cl.getenv("KOMANDO_HOME")
	if kh == "" {
		kh = filepath.Join(home, ".komando")
	}
	for _, v := range []struct{ name, dir string }{{"HOME", home}, {"KOMANDO_HOME", kh}} {
		for _, pre := range []string{"$" + v.name, "${" + v.name + "}"} {
			if p == pre {
				return v.dir
			}
			if strings.HasPrefix(p, pre+"/") {
				return v.dir + string(filepath.Separator) + p[len(pre)+1:]
			}
		}
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return home + string(filepath.Separator) + p[2:]
	}
	if name, rest, _ := strings.Cut(p[min(len(p), 1):], "/"); strings.HasPrefix(p, "~") && userName.MatchString(name) {
		return userHome(name, home) + string(filepath.Separator) + rest // ~me/.komando
	}
	return p
}

// msysDrive is the Windows path Git Bash opens for an MSYS or Cygwin drive
// path: /c/Users/x and /cygdrive/c/Users/x are C:/Users/x. Other paths stay.
func msysDrive(p string) string {
	rest := strings.TrimPrefix(p, "/cygdrive")
	if len(rest) < 2 || rest[0] != '/' || !('a' <= rest[1]|0x20 && rest[1]|0x20 <= 'z') || len(rest) > 2 && rest[2] != '/' {
		return p
	}
	return strings.ToUpper(rest[1:2]) + ":/" + strings.TrimPrefix(rest[2:], "/")
}

var userName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]*$`)

// userHome is the home folder of the user name, as ~name names it.
func userHome(name, home string) string {
	if name == filepath.Base(home) {
		return home
	}
	if u, err := user.Lookup(name); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return filepath.Join(filepath.Dir(home), name)
}

// A glob names the files it matches when the line runs. A glob that names a
// file a command writes is checked against the guard files two ways: the
// files it matches now, and the agent folders and hook files it could match
// by name. The shell's * and ? do not match a leading dot; a line that
// changes how globs match, or uses a glob form the guard does not read, is
// refused (checkGlobForms).

// guardGlobWhy is guardSelfWhy for the glob w, read from cwd: why a file
// it matches now, or a guard file it could match by name, may not be
// changed by an AI agent, or "".
func guardGlobWhy(cl *call, w, home, cwd string) string {
	pats, whole := expandBraces(w)
	if !whole {
		return braceLimitWhy
	}
	for _, pat := range pats {
		for _, p := range guardPathsAt(cl, pat, home, cwd) {
			if why := guardSelfWhy(p); why != "" {
				return why // a brace list leaves plain names
			}
			if filepath.IsAbs(p) {
				if m, err := filepath.Glob(p); err == nil {
					for i, f := range m {
						if i == 500 {
							break
						}
						if !shellGlobMatches(p, f) {
							continue
						}
						if why := guardSelfWhy(f); why != "" {
							return why
						}
					}
				}
			}
			if why := guardNameGlob(p); why != "" {
				return why
			}
		}
	}
	return ""
}

// shellGlobMatches says whether the shell's glob p matches the path f that
// filepath.Glob gave: not where a part of f starts with a dot that the same
// part of p does not start with.
func shellGlobMatches(p, f string) bool {
	pc := strings.Split(filepath.ToSlash(p), "/")
	fc := strings.Split(filepath.ToSlash(f), "/")
	if len(pc) != len(fc) {
		return true
	}
	for i := range pc {
		if strings.HasPrefix(fc[i], ".") && !strings.HasPrefix(pc[i], ".") {
			return false
		}
	}
	return true
}

// checkTreeChange refuses rm -r, mv and chmod, chown or chgrp -R of a
// folder that is or holds a protected path or a guard file, the rule
// find -delete follows (touchesProtected): the change reaches everything
// under the folder. A glob counts as the names it matches now. bases are
// the names the program may have; each word is checked once, however many
// argument lists and names give it.
func checkTreeChange(cl *call, bases, args []string, globs []bool, vars lineVars, home, cwd string) guardDecision {
	lines, flat, whole := treeLines(cl, args, globs, vars, home, cwd)
	if !whole {
		return deny("the line has %s; name the folders plainly", braceLimitWhy)
	}
	if flat {
		// one list of every value: an option from one value says nothing of
		// the words after it, so a program that removes, moves or changes
		// folders may take any of them as an operand
		bases = slices.Clone(bases)
		for i, b := range bases {
			if treePrograms[b] {
				bases[i] = anyProgram
			}
		}
	}
	checked, shaped := map[treeWord]bool{}, map[int]bool{}
	for _, base := range bases {
		for _, line := range lines {
			words := make([]string, len(line))
			for i, w := range line {
				words[i] = w.w
			}
			for _, i := range treeOperands(base, words) {
				if a := line[i].arg; !shaped[a] {
					shaped[a] = true
					for _, s := range unknownShapes(cl, args[a], globs[a], vars, home, cwd) {
						if unknownFolderReaches(cl, s, home, vars) {
							return deny("%s %s %s and everything under it, a folder komando's guard cannot know before the line runs that may be or hold komando's data, private keys or guard files; name the folder on the line", base, treeVerb(base), strings.ReplaceAll(args[a], unknownOutput, "$(...)"))
						}
					}
				}
				if words[i] == "" || checked[line[i]] {
					continue // an empty value names no folder: the word goes, or rm "" fails
				}
				checked[line[i]] = true
				for _, p := range treeTargets(cl, words[i], line[i].glob, home, cwd) {
					if filepath.IsAbs(p) && touchesProtected(cl, p, home, vars) {
						return deny("%s %s %s and everything under it, which is or holds komando's data, private keys or guard files; name the files inside instead", base, treeVerb(base), p)
					}
				}
			}
		}
	}
	return allow()
}

// treeVerb is what the program base does to a folder checkTreeChange
// refuses.
func treeVerb(base string) string {
	switch base {
	case "rm":
		return "removes"
	case "mv", "trash":
		return "moves"
	case anyProgram:
		return "may remove or move"
	}
	return "changes"
}

// treePrograms remove, move or change folders with everything under them
// (treeOperands).
var treePrograms = map[string]bool{"rm": true, "mv": true, "trash": true, "chmod": true, "chown": true, "chgrp": true}

// anyProgram stands for a program the guard cannot name before the line
// runs (a value, command output, an alias): it may remove or move any of
// its operands.
const anyProgram = "a program komando's guard cannot name"

// treeOperands are the indexes of the arguments base removes, moves or
// changes with everything under them: rm -r's operands, mv's sources,
// trash's operands (macOS moves them to the Trash), every operand of
// anyProgram, and the operands of chmod, chown or chgrp -R (the mode or
// owner among them names nothing that matters).
func treeOperands(base string, args []string) []int {
	var ops []int
	recursive, target, opts := false, false, true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !opts || a == "-" || !strings.HasPrefix(a, "-"):
			ops = append(ops, i)
		case a == "--":
			opts = false
		case strings.HasPrefix(a, "--"):
			name, _, valued := strings.Cut(a, "=")
			recursive = recursive || longOption(name, "--recursive")
			if base == "mv" && longOption(name, "--target-directory") {
				target = true
				if !valued {
					i++
				}
			}
		default:
			letters := a[1:]
			recursive = recursive || strings.Contains(letters, "R") || base == "rm" && strings.Contains(letters, "r")
			if k := strings.IndexAny(letters, "tS"); base == "mv" && k >= 0 {
				target = target || letters[k] == 't'
				if k == len(letters)-1 {
					i++ // the folder or the suffix is the next word
				}
			}
		}
	}
	switch {
	case recursive && (base == "rm" || base == "chmod" || base == "chown" || base == "chgrp"), base == "mv" && target, base == "trash", base == anyProgram:
		return ops
	case base == "mv" && len(ops) > 1:
		return ops[:len(ops)-1]
	}
	return nil
}

// longOption says whether name is the long option opt or a short form of
// it GNU tools accept (--rec for --recursive, --t for --target-directory).
func longOption(name, opt string) bool {
	return len(name) > 2 && strings.HasPrefix(opt, name)
}

// guardNameGlob says why a name the glob p could match is a guard file by
// its name alone (guardSelfWhy): an AI agent's settings folder, its hook
// file, or a program named komando. For komando the glob must hold a
// plain letter: a bare * matches every name, and the files it matches now
// are checked one by one.
func guardNameGlob(p string) string {
	parts := strings.Split(strings.TrimRight(filepath.ToSlash(p), "/"), "/")
	base, parent := parts[len(parts)-1], ""
	if len(parts) > 1 {
		parent = parts[len(parts)-2]
	}
	for dir, files := range hookSettingFiles {
		if globName(base, dir) {
			return agentFolderWhy
		}
		if globName(parent, dir) {
			for _, f := range files {
				if globName(base, f) {
					return hookFileWhy
				}
			}
		}
	}
	plain := strings.ContainsFunc(base, func(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' })
	if plain && (globName(base, "komando") || runtime.GOOS == "windows" && globName(base, "komando.exe")) {
		return komandoNamedWhy
	}
	return ""
}

// globName says whether the glob part pat matches name as the shell does:
// * and ? not a leading dot, and names folded where the file system folds
// them.
func globName(pat, name string) bool {
	if pat == "" || strings.HasPrefix(name, ".") && !strings.HasPrefix(pat, ".") {
		return false
	}
	if caseFoldFS {
		pat, name = foldCase(pat), foldCase(name)
	}
	ok, err := filepath.Match(pat, name)
	return err == nil && ok
}
