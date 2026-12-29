package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/gatehere"
)

// Reading and writing are two questions. The guard lets an AI agent read a
// few files in a folder it keeps (an ssh config, known_hosts, a public
// key, docker's settings): secretPath answers whether an agent may read a
// path, with those exceptions. homeWriteWhy answers whether it may write
// one, without any: an agent writes nothing in those folders, so a read
// exception never opens a write. What ssh, docker or komando trust there
// runs later as the person, without the agent's marker.

// homeWriteWhy says why an AI agent may not write w, a path or glob as a
// line names it (read from cwd), or "": at a place it names (guardPathsAt:
// an agent's Write tool opens the cleaned path, the system the one past
// the links) it is in a folder secretPath guards (protectedDirs), as named
// or where the folder really is, or it is where one of linkedFiles really
// is.
func homeWriteWhy(cl *call, w, home, cwd string, glob bool) string {
	if w == "" {
		return ""
	}
	pats := []string{w}
	if glob {
		var whole bool
		if pats, whole = expandBraces(w); !whole {
			return braceLimitWhy
		}
	}
	for _, pat := range pats {
		for _, p := range guardPathsAt(cl, pat, home, cwd) {
			if why := homeWritePlaceWhy(cl, p, home, glob); why != "" {
				return why
			}
		}
	}
	return ""
}

// homeWritePlaceWhy is homeWriteWhy for p, one place a pattern names.
func homeWritePlaceWhy(cl *call, p, home string, glob bool) string {
	if !filepath.IsAbs(p) {
		return ""
	}
	cands := withReal(nil, p)
	if glob {
		m, _ := filepath.Glob(p)
		cands = withReal(cands, m[:min(len(m), 500)]...)
	}
	forms := homeWriteForms(cl, home)
	for _, q := range cands {
		for _, c := range []string{q, underHome(q, home)} {
			// c in f.d, with names folded where the file system folds
			// them: c is folded once for every form, each form once per
			// check (homeWriteForms)
			fc := c
			if caseFoldFS {
				fc = foldCase(c)
			}
			for _, f := range forms {
				if pathIn(c, f.d) || caseFoldFS && pathIn(fc, f.folded) {
					return f.why()
				}
				// globUnder's answer counts only for a glob, and it
				// changes nothing (it only reads), so it runs only then
				if glob {
					if _, ok := globUnder(c, f.d, home); ok {
						return f.why()
					}
				}
			}
		}
	}
	return ""
}

// homeWriteForm is a form d of a place homeWriteWhy checks (homePlace.forms),
// with d folded by foldCase where the file system folds names
// (caseFoldFS), else d itself.
type homeWriteForm struct {
	pl        homePlace
	d, folded string
	later     bool // pl is one of runLaterPlaces
}

// why is homeWriteWhy's answer for a path at f: where it is, after
// runLaterMark for runLaterPlaces.
func (f homeWriteForm) why() string {
	if f.later {
		return runLaterMark + f.pl.in(f.d)
	}
	return f.pl.in(f.d)
}

// homeWriteForms are the forms of protectedDirPlaces, linkedPlaces and
// runLaterPlaces, in their order, each folded once per check: kept
// (keptFor) on the same inputs as those places, the home folder,
// KOMANDO_HOME and runLaterKey.
func homeWriteForms(cl *call, home string) []homeWriteForm {
	key := keptKey{"home write forms", home, cl.getenv("KOMANDO_HOME"), runLaterKey(cl)}
	return slices.Clip(keptFor(key, func() []homeWriteForm {
		var l []homeWriteForm
		kept := append(protectedDirPlaces(cl, home), linkedPlaces(home)...)
		for i, pl := range append(kept, runLaterPlaces(cl, home)...) {
			for _, d := range pl.forms() {
				f := homeWriteForm{pl: pl, d: d, folded: d, later: i >= len(kept)}
				if caseFoldFS {
					f.folded = foldCase(d)
				}
				l = append(l, f)
			}
		}
		return l
	}))
}

// homeFolderItself says whether w (read from cwd) names a folder
// homeWriteWhy guards itself, as named or where it really is, not a path
// in it: mkdir -p ~/.ssh or ~/Library/LaunchAgents makes the folder and
// writes nothing in it. Each place w names (guardPathsAt) is such a folder
// or one homeWriteWhy lets through.
func homeFolderItself(cl *call, w, home, cwd string) bool {
	folders := append(protectedDirPlaces(cl, home), runLaterPlaces(cl, home)...)
	for _, p := range guardPathsAt(cl, w, home, cwd) {
		itself := slices.ContainsFunc(folders, func(pl homePlace) bool {
			return slices.ContainsFunc(pl.forms(), func(d string) bool { return p == d || caseFoldFS && foldCase(p) == foldCase(d) })
		})
		if !itself && homeWritePlaceWhy(cl, p, home, false) != "" {
			return false
		}
	}
	return true
}

func refuseHomeWrite(w, why string) guardDecision {
	if where, ok := strings.CutPrefix(why, runLaterMark); ok {
		return refuseRunLaterWrite(w, where)
	}
	return deny("%s is %s, where an AI agent writes nothing: it holds keys, credentials or settings that ssh, docker, cloud tools or komando trust; ask the user to do it", w, why)
}

// plainMkdir says whether a mkdir's options are only -p and -v: -m 777
// would make a new folder that others can write to.
func plainMkdir(words []string) bool {
	for _, w := range words {
		switch w {
		case "-p", "-v", "-pv", "-vp", "--parents", "--verbose", "--":
		default:
			if strings.HasPrefix(w, "-") {
				return false
			}
		}
	}
	return true
}

// Some files of a home folder hold code that runs later as the person:
// the shell's start files, git's and gh's settings, the fish shell's,
// LaunchAgents, systemd user units, autostart entries and the session's
// variables. It runs without the agent's variables, where komando's guard
// never looks: a PATH line in front of the others can start another
// komando, an alias can run anything. An AI agent writes nothing there
// (homeWriteWhy), and sets only plain git and gh settings
// (checkRunLaterSettings). It may read them all. komando's own writers keep
// the same entries (writeProtectedDirs).

// runLaterEntries are those files and folders, under the home folder: the
// start files and folders ssh-gate's server mode keeps (gatehere), git's
// and gh's settings and LaunchAgents.
var runLaterEntries = slices.Concat(gatehere.StartFiles, gatehere.StartDirs,
	[]string{".gitconfig", ".config/git", ".config/gh", "Library/LaunchAgents"})

// zshStartFiles are the start files zsh reads from ZDOTDIR.
var zshStartFiles = []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout"}

// runLaterMark starts homeWriteWhy's answer for a runLaterPlaces match.
const runLaterMark = "run later: "

// runLaterPlaces are runLaterEntries of home as homePlaces, and where this
// process's ZDOTDIR, XDG_CONFIG_HOME and GH_CONFIG_DIR move some of them.
// A value only an agent's line sets is refused before (checkStartFiles).
func runLaterPlaces(cl *call, home string) []homePlace {
	var named []string
	for _, r := range runLaterEntries {
		named = append(named, filepath.Join(home, filepath.FromSlash(r)))
	}
	if d := cl.getenv("ZDOTDIR"); filepath.IsAbs(d) {
		for _, f := range zshStartFiles {
			named = append(named, filepath.Join(d, f))
		}
	}
	if d := cl.getenv("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
		for _, r := range runLaterEntries {
			if f, ok := strings.CutPrefix(r, ".config/"); ok {
				named = append(named, filepath.Join(d, filepath.FromSlash(f)))
			}
		}
	}
	if d := cl.getenv("GH_CONFIG_DIR"); filepath.IsAbs(d) {
		named = append(named, filepath.Clean(d))
	}
	return placesOf(home, named...)
}

// runLaterKey is the part of a kept lookup's key that runLaterPlaces
// reads from this process.
func runLaterKey(cl *call) string {
	return cl.getenv("ZDOTDIR") + "\x00" + cl.getenv("XDG_CONFIG_HOME") + "\x00" + cl.getenv("GH_CONFIG_DIR")
}

// refuseRunLaterWrite is the guard's answer to an agent's write w to where
// (in a runLaterPlaces entry).
func refuseRunLaterWrite(w, where string) guardDecision {
	return deny("%s is %s: what it holds runs later as the user, outside this agent, where komando's guard does not see it. An AI agent writes nothing there: give the user the exact line to add, and they add it", w, where)
}

// checkRunLaterSettings refuses a line that sets one of git's or gh's own
// settings to a program they run later: git config for the user's or the
// system's settings (or a file of runLaterPlaces) with a key not in
// gitPlainKeys, its --edit and --rename-section; gh config set with a key
// not in ghPlainKeys; a gh alias that runs a shell, and gh alias import.
// A key the guard cannot read before the line runs counts as such a key.
// A project's own git settings (no --global) are the project's.
func checkRunLaterSettings(cl *call, base string, args []string, vars lineVars, home, cwd string) guardDecision {
	switch base {
	case "git":
		if d := checkGitLineSettings(args); d.Deny {
			return d
		}
		return checkGitConfig(cl, args, vars, home, cwd)
	case "gh":
		return checkGhSettings(cl, args, vars, home, cwd)
	}
	return allow()
}

// gitSubcommand is the index in args of git's command, after its own
// options, or len(args).
func gitSubcommand(args []string) int {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		if gitValuedOptions[args[i]] {
			i++
		}
	}
	return min(i, len(args)) // an option with its value missing is the last word
}

// gitValuedOptions are git's own options, before its command, that take
// the next word as their value: the one list every reader of git's words
// uses. --shallow-file is not in git's usage text but git takes it, and
// --super-prefix is an option of older gits.
var gitValuedOptions = map[string]bool{"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true,
	"--config-env": true, "--attr-source": true, "--shallow-file": true, "--super-prefix": true}

// gitConfigValued are git config's options that take the next word.
var gitConfigValued = map[string]bool{"-f": true, "--file": true, "--blob": true, "--type": true, "--default": true, "--comment": true, "--value": true, "--url": true, "-t": true}

// gitConfigSubs are git config's commands in the form `git config set`.
var gitConfigSubs = map[string]bool{"list": true, "get": true, "set": true, "unset": true, "rename-section": true, "remove-section": true, "edit": true}

func checkGitConfig(cl *call, args []string, vars lineVars, home, cwd string) guardDecision {
	i := gitSubcommand(args)
	if i == len(args) || args[i] != "config" {
		return allow()
	}
	args = args[i+1:]
	var sub string
	if len(args) > 0 && gitConfigSubs[args[0]] {
		sub, args = args[0], args[1:]
	}
	user, write, edit, rename, read := false, sub == "set", sub == "edit", sub == "rename-section", sub != "" && sub != "set" && sub != "edit" && sub != "rename-section"
	var kept, keptWhy string // a --file in a folder the guard keeps from writes
	file := func(f string) {
		why := configFileWhy(cl, f, vars, home, cwd)
		switch {
		case why == "":
		case strings.HasPrefix(why, runLaterMark):
			user = true
		default:
			kept, keptWhy = f, why
		}
	}
	var ops []string
	for j := 0; j < len(args); j++ {
		a := args[j]
		name, val, eq := strings.Cut(a, "=")
		switch {
		case a == "--global" || a == "--system":
			user = true
		case name == "-f" || name == "--file":
			f := val
			if !eq && j+1 < len(args) {
				j++
				f = args[j]
			}
			file(f)
		case strings.HasPrefix(a, "-f") && len(a) > 2:
			file(a[2:])
		case a == "-e" || a == "--edit":
			edit = true
		case a == "--rename-section":
			rename = true
		case a == "--add" || a == "--replace-all" || a == "--append" || a == "--all" && sub == "set":
			write = true
		case a == "--get" || a == "--get-all" || a == "--get-regexp" || a == "--get-urlmatch" || a == "--get-color" || a == "--get-colorbool" ||
			a == "-l" || a == "--list" || a == "--unset" || a == "--unset-all" || a == "--remove-section" || a == "--blob":
			read = true // --unset and --remove-section take a setting away
		case !eq && gitConfigValued[a]:
			j++
		case strings.HasPrefix(a, "-"):
		default:
			ops = append(ops, a)
		}
	}
	if kept != "" && (write || edit || rename || !read && len(ops) > 1) {
		return refuseHomeWrite(kept, keptWhy)
	}
	if !user {
		return allow()
	}
	switch {
	case edit:
		return deny("git config --edit opens the user's git settings in an editor; %s", runLaterSettingWay)
	case rename:
		return deny("git config --rename-section renames a section of the user's git settings, which may make it one that runs a program; %s", runLaterSettingWay)
	case read && !write:
		return allow()
	case len(ops) < 2 && !write:
		return allow() // a key alone reads it
	case len(ops) == 0:
		return allow()
	}
	keys, known := vars.expand(cl, ops[0], home, cwd)
	if !known || strings.Contains(ops[0], unknownOutput) {
		return deny("git config names the setting with a value komando's guard cannot read before the line runs; name the setting on the line")
	}
	for _, k := range keys {
		if !gitPlainKey(k) {
			return deny("the git setting %s may name a program, which runs later as the user, outside this agent, where komando's guard does not see it; %s", k, runLaterSettingWay)
		}
	}
	return allow()
}

// runLaterSettingWay is what an agent does instead of setting a program.
const runLaterSettingWay = "an AI agent sets only plain settings there: give the user the exact line to run, and they run it"

// configFileWhy is homeWriteWhy for the file f a line names (read from
// cwd): runLaterMark too when the guard cannot read f before the line
// runs.
func configFileWhy(cl *call, f string, vars lineVars, home, cwd string) string {
	vals, known := vars.expand(cl, f, home, cwd)
	if !known || strings.Contains(f, unknownOutput) {
		return runLaterMark + f
	}
	for _, v := range vals {
		if why := homeWriteWhy(cl, v, home, cwd, false); why != "" {
			return why
		}
	}
	return ""
}

// gitPlainSections are git's sections whose every two-part key is plain
// data; gitPlainKeys are more such keys. git reads keys without regard to
// case.
var (
	gitPlainSections = map[string]bool{"user": true, "pull": true, "push": true, "fetch": true, "rebase": true, "log": true, "status": true, "advice": true, "column": true}
	gitPlainKeys     = map[string]bool{
		"init.defaultbranch": true, "merge.conflictstyle": true, "merge.ff": true,
		"diff.algorithm": true, "diff.colormoved": true, "diff.renames": true, "diff.mnemonicprefix": true,
		"core.autocrlf": true, "core.eol": true, "core.ignorecase": true, "core.excludesfile": true, "core.quotepath": true,
		"core.filemode": true, "core.whitespace": true, "core.longpaths": true, "core.symlinks": true,
		"core.precomposeunicode": true, "core.safecrlf": true,
		"commit.gpgsign": true, "commit.verbose": true, "commit.template": true, "tag.gpgsign": true, "tag.sort": true,
		"gpg.format": true, "branch.sort": true, "branch.autosetuprebase": true, "branch.autosetupmerge": true,
		"help.autocorrect": true, "rerere.enabled": true, "safe.directory": true,
	}
)

// gitPlainKey says whether the git key k holds plain data: a two-part key
// of gitPlainSections or gitPlainKeys, or a color.
func gitPlainKey(k string) bool {
	parts := strings.Split(k, ".")
	if len(parts) < 2 || slices.Contains(parts, "") {
		return false
	}
	sec := strings.ToLower(parts[0])
	if sec == "color" {
		return true
	}
	if len(parts) != 2 {
		return false
	}
	return gitPlainSections[sec] || gitPlainKeys[sec+"."+strings.ToLower(parts[1])]
}

// ghPlainKeys are gh's settings that hold plain data; editor, pager,
// browser and http_unix_socket name a program or where gh sends its
// login.
var ghPlainKeys = map[string]bool{"git_protocol": true, "prompt": true, "prefer_editor_prompt": true, "spinner": true,
	"color_labels": true, "accessible_colors": true, "accessible_prompter": true}

func checkGhSettings(cl *call, args []string, vars lineVars, home, cwd string) guardDecision {
	if len(args) < 2 {
		return allow()
	}
	var ops []string
	shell := false
	for j := 2; j < len(args); j++ {
		switch a := args[j]; {
		case a == "-h" || a == "--host":
			j++
		case a == "-s" || a == "--shell":
			shell = true
		case strings.HasPrefix(a, "--shell="):
			shell = !strings.EqualFold(strings.TrimPrefix(a, "--shell="), "false")
		case strings.HasPrefix(a, "-"):
		default:
			ops = append(ops, a)
		}
	}
	switch args[0] + " " + args[1] {
	case "config set":
		if len(ops) == 0 {
			return allow()
		}
		keys, known := vars.expand(cl, ops[0], home, cwd)
		if !known || strings.Contains(ops[0], unknownOutput) {
			return deny("gh config set names the setting with a value komando's guard cannot read before the line runs; name the setting on the line")
		}
		for _, k := range keys {
			if !ghPlainKeys[k] {
				return deny("the gh setting %s may name a program, which runs later as the user, outside this agent, where komando's guard does not see it; %s", k, runLaterSettingWay)
			}
		}
	case "alias import":
		return deny("gh alias import may add aliases that run a shell, which runs later as the user, outside this agent, where komando's guard does not see it; %s", runLaterSettingWay)
	case "alias set":
		if shell || len(ops) > 1 && strings.HasPrefix(strings.TrimLeft(ops[1], `"'`), "!") {
			return deny("a gh alias that runs a shell runs later as the user, outside this agent, where komando's guard does not see it; %s", runLaterSettingWay)
		}
	}
	return allow()
}

// copyArgs are the operands of cp, mv, install, rsync, ln or link: the
// sources (ops, with their globs and their indexes in args) and the
// destination, a folder when intoDir (-t DIR); recursive for -r, -a and
// mv.
type copyArgs struct {
	ops                []string
	oglobs             []bool
	opIdx              []int
	dest               string
	intoDir, recursive bool
}

// copyArgsOf reads ARGS of base (one of copyPrograms) as copyArgs. With no
// -t, the last of two or more operands is the destination.
func copyArgsOf(base string, args []string, globs []bool) copyArgs {
	ca := copyArgs{recursive: base == "mv"}
	op := func(i int) {
		ca.ops, ca.oglobs, ca.opIdx = append(ca.ops, args[i]), append(ca.oglobs, globs[i]), append(ca.opIdx, i)
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			for k := i + 1; k < len(args); k++ {
				op(k)
			}
			i = len(args)
		case a == "--target-directory":
			if i+1 < len(args) {
				i++
				ca.dest, ca.intoDir = args[i], true
			}
		case strings.HasPrefix(a, "--target-directory="):
			ca.dest, ca.intoDir = strings.TrimPrefix(a, "--target-directory="), true
		case a == "--recursive" || a == "--archive":
			ca.recursive = true
		case base == "rsync" && len(a) > 1 && a[0] == '-' && a[1] != '-':
			ca.recursive = ca.recursive || strings.ContainsAny(a[1:], "ra")
		case len(a) > 1 && a[0] == '-' && a[1] != '-':
			// a cluster of short options: -a, -rf, -t DIR, -atDIR, install's -m MODE
			for k := 1; k < len(a); k++ {
				c := a[k]
				ca.recursive = ca.recursive || base == "cp" && strings.IndexByte("rRa", c) >= 0
				if c != 't' && !(c == 'S' || base == "install" && strings.IndexByte("mog", c) >= 0) {
					continue
				}
				val := a[k+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				if c == 't' {
					ca.dest, ca.intoDir = val, true
				}
				break
			}
		case strings.HasPrefix(a, "-"):
		default:
			op(i)
		}
	}
	if n := len(ca.ops); ca.dest == "" && n > 1 {
		ca.dest = ca.ops[n-1]
		ca.ops, ca.oglobs, ca.opIdx = ca.ops[:n-1], ca.oglobs[:n-1], ca.opIdx[:n-1]
	}
	return ca
}

// runLaterSources are the indexes in args of what cp or install (the only
// writer) copy FROM when each value is a runLaterPlaces file: a read of
// it, not a write. Every other source keeps the write rule (main's answer
// for the folders the guard keeps), and so does what mv moves and what a
// hard link names again.
func runLaterSources(cl *call, writers, args []string, globs []bool, vars lineVars, home, cwd string) map[int]bool {
	src := map[int]bool{}
	if len(writers) != 1 || writers[0] != "cp" && writers[0] != "install" {
		return src
	}
	ca := copyArgsOf(writers[0], args, globs)
	if ca.dest == "" {
		return src
	}
	for k, i := range ca.opIdx {
		vals, known := vars.expand(cl, ca.ops[k], home, cwd)
		src[i] = known && !ca.oglobs[k] && len(vals) > 0 && !slices.ContainsFunc(vals, func(v string) bool {
			return !strings.HasPrefix(homeWriteWhy(cl, v, home, cwd, false), runLaterMark)
		})
	}
	return src
}

// plutilReads says whether plutil with args only prints or checks its
// files (-p, -lint, -help).
func plutilReads(base string, args []string) bool {
	return base == "plutil" && len(args) > 0 && (args[0] == "-p" || args[0] == "-lint" || args[0] == "-help")
}

// checkLinkPaths refuses ln or link OPS when the link it makes in a folder
// (DEST/NAME, or NAME in cwd for ln with one operand) is a place
// homeWriteWhy keeps.
func checkLinkPaths(cl *call, base string, args, ops []string, dest string, intoDir bool, vars lineVars, home, cwd string) guardDecision {
	dirs := []string{cwd}
	if dest != "" {
		dirs = nil
		dvals, _ := vars.expand(cl, dest, home, cwd)
		for _, d := range dvals {
			for _, dp := range guardPathsAt(cl, d, home, cwd) {
				if fi, err := os.Stat(dp); filepath.IsAbs(dp) && (intoDir || err == nil && fi.IsDir() || strings.HasSuffix(d, "/")) {
					dirs = append(dirs, dp)
				}
			}
		}
	}
	for _, s := range ops {
		svals, _ := vars.expand(cl, s, home, cwd)
		for _, v := range svals {
			for _, d := range dirs {
				t := filepath.Join(d, filepath.Base(v))
				if why := homeWriteWhy(cl, t, home, cwd, false); why != "" && filepath.IsAbs(d) {
					return refuseCopyInto(base, args, t, why, cwd)
				}
			}
		}
	}
	return allow()
}

// refuseCopyInto is the guard's answer to base ARGS that writes t in its
// destination folder, where homeWriteWhy gave why: for a place whose code
// runs later, with the command for the person to run.
func refuseCopyInto(base string, args []string, t, why, cwd string) guardDecision {
	where, later := strings.CutPrefix(why, runLaterMark)
	if !later {
		return refuseHomeWrite(t, why)
	}
	return deny("%s writes %s, %s: what it holds runs later as the user, outside this agent, where komando's guard does not see it. An AI agent writes nothing there: give the user this command to run in their own terminal: %s", base, t, where, personCommand(base, args, cwd))
}

// personCommand is base ARGS as a line a person can paste: each word as
// one shell word, a ~ or $NAME word as typed so their shell expands it,
// and a cd to cwd first when a word is a relative name.
func personCommand(base string, args []string, cwd string) string {
	words := []string{base}
	relative := false
	for _, a := range args {
		if typedWord.MatchString(a) {
			words = append(words, a)
		} else {
			words = append(words, shellQuote(a))
		}
		relative = relative || !strings.HasPrefix(a, "-") && !filepath.IsAbs(a) && !strings.HasPrefix(a, "~") && !strings.HasPrefix(a, "$")
	}
	line := strings.Join(words, " ")
	if relative && filepath.IsAbs(cwd) {
		line = "cd " + shellQuote(cwd) + " && " + line
	}
	return line
}

// typedWord is a word personCommand keeps as typed: ~ or $NAME in front of
// plain characters.
var typedWord = regexp.MustCompile(`^(~|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})[A-Za-z0-9_./:=@%+,-]*$`)

// gitDotGitOnly are the git commands besides gitReadOnlyCommands that
// write no file outside .git: their own output options are checked as any
// program's (checkOutputOptions). Every other command, an alias among them,
// may change the files of the worktree.
var gitDotGitOnly = map[string]bool{"fetch": true, "push": true, "add": true, "commit": true, "gc": true, "prune": true,
	"repack": true, "pack-refs": true, "notes": true, "update-ref": true, "symbolic-ref": true, "maintenance": true,
	"fsck": true, "count-objects": true, "hash-object": true, "update-index": true, "check-ignore": true, "check-attr": true,
	"merge-tree": true, "cherry": true, "name-rev": true, "var": true, "range-diff": true, "whatchanged": true,
	"show-branch": true, "verify-commit": true, "verify-tag": true, "archive": true, "format-patch": true, "config": true}

// gitWrites is partWrites for git, its relative names read from the -C
// folder (gitFolder): the worktree (-1 for the -C folder, or --work-tree)
// of a command that may change its files, --git-dir for any command that
// is not only a reader, the path worktree add, move and remove write, the
// repository clone makes, and the file config --file and bundle create
// write. Without -C or --work-tree the working folder's worktree is not
// counted.
func gitWrites(args []string) (files, dirs []int) {
	var tree []int
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		switch a := args[i]; {
		case strings.HasPrefix(a, "--git-dir="):
			dirs = append(dirs, i)
		case strings.HasPrefix(a, "--work-tree="):
			tree = append(tree, i)
		case !gitValuedOptions[a] || i+1 == len(args): // a flag, or a value missing
		case a == "-C":
			i++
			if len(tree) == 0 {
				tree = append(tree, -1)
			}
		case a == "--git-dir":
			i++
			dirs = append(dirs, i)
		case a == "--work-tree":
			i++
			tree = append(tree, i)
		default:
			i++
		}
	}
	if i == len(args) || gitReadOnlyCommands[args[i]] {
		return nil, nil
	}
	sub, rest, at := args[i], args[i+1:], i+1
	ops := func(values string) (idx []int) { // operands, skipping the values of the options in values
		for j := 0; j < len(rest); j++ {
			switch a := rest[j]; {
			case strings.Contains(" "+values+" ", " "+a+" "):
				j++
			case !strings.HasPrefix(a, "-"):
				idx = append(idx, at+j)
			}
		}
		return idx
	}
	for j, a := range rest { // the git folder clone and init make elsewhere
		if (sub == "clone" || sub == "init") && a == "--separate-git-dir" && j+1 < len(rest) {
			dirs = append(dirs, at+j+1)
		} else if (sub == "clone" || sub == "init") && strings.HasPrefix(a, "--separate-git-dir=") {
			dirs = append(dirs, at+j)
		}
	}
	switch {
	case sub == "clone":
		// git takes clone's options after the folder too, and every word
		// after the address may be the folder: the value of an option
		// this list misses is read as one more
		if o := ops(gitCloneValued); len(o) > 1 {
			dirs = append(dirs, o[1:]...)
		} else if len(o) == 1 {
			dirs = append(dirs, o[0]) // the folder named after the address (gitCloneName)
		}
	case sub == "init": // the -C folder, or the folder named after it
		dirs = append(append(dirs, tree...), ops("--template --separate-git-dir -b --initial-branch --object-format --ref-format")...)
	case sub == "worktree" && len(rest) > 0 && (rest[0] == "add" || rest[0] == "move" || rest[0] == "remove"):
		o := ops("-b -B --reason")
		if rest[0] == "add" && len(o) > 2 {
			o = o[:2] // add PATH COMMIT: the commit is no path
		}
		dirs = append(dirs, o[1:]...)
	case sub == "config":
		for j, a := range rest {
			if (a == "-f" || a == "--file") && j+1 < len(rest) {
				files = append(files, at+j+1)
			} else if strings.HasPrefix(a, "--file=") {
				files = append(files, at+j)
			}
		}
	case sub == "bundle":
		if o := ops(""); len(o) > 1 && args[o[0]] == "create" {
			files = append(files, o[1])
		}
	case sub == "reset" && !slices.ContainsFunc(rest, func(a string) bool { return a == "--hard" || a == "--merge" || a == "--keep" }):
	case sub == "stash" && len(rest) > 0 && slices.Contains([]string{"list", "show", "drop", "clear", "create", "store"}, rest[0]):
	case gitDotGitOnly[sub], sub == "worktree", sub == "bundle":
	default:
		dirs = append(dirs, tree...)
	}
	return files, dirs
}

// gitCloneValued are git clone's options that take the next word (git
// 2.56).
const gitCloneValued = "-o --origin -b --branch -u --upload-pack --reference --reference-if-able --separate-git-dir --depth " +
	"--shallow-since --shallow-exclude -c --config --template -j --jobs --filter --server-option --bundle-uri --ref-format --revision"

// gitCloneAddress is the index in args of git clone's address when it is
// the only operand, so that git names the folder after it; -1 otherwise.
func gitCloneAddress(args []string) int {
	i := gitSubcommand(args)
	if i == len(args) || args[i] != "clone" {
		return -1
	}
	var o []int
	for j := i + 1; j < len(args); j++ {
		switch a := args[j]; {
		case strings.Contains(" "+gitCloneValued+" ", " "+a+" "):
			j++
		case !strings.HasPrefix(a, "-"):
			o = append(o, j)
		}
	}
	if len(o) != 1 {
		return -1
	}
	return o[0]
}

// gitCloneName is the folder git clone makes for the address addr when no
// folder is given: the last part of it, without a .git or .bundle end.
func gitCloneName(addr string) string {
	s := strings.TrimSuffix(strings.TrimRight(addr, "/"), "/.git")
	s = strings.TrimRight(s, "/")
	if k := strings.LastIndexAny(s, "/:"); k >= 0 {
		s = s[k+1:]
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, ".git"), ".bundle")
}

// gitFolders are the folders git's -C words lead to from cwd, one for each
// value they may have (git -C "$repo" in a loop) and each place a value
// names (guardPathsAt): lostDir when one is not known.
func gitFolders(cl *call, args []string, vars lineVars, home, cwd string) []string {
	dirs := []string{cwd}
	for i := 0; i+1 < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		switch args[i] {
		case "-C":
			vals, known := vars.expand(cl, args[i+1], home, cwd)
			var next []string
			for _, d := range dirs {
				for _, v := range vals {
					if !known || wordHasGlob(v) || d == lostDir && !filepath.IsAbs(guardPath(cl, v, home)) {
						return []string{lostDir}
					}
					next = append(next, guardPathsAt(cl, v, home, d)...)
				}
			}
			if len(next) == 0 || len(next) > maxValues {
				return []string{lostDir}
			}
			dirs = next
			i++
		default:
			if gitValuedOptions[args[i]] {
				i++
			}
		}
	}
	return dirs
}
