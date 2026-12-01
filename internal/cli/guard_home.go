package cli

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/spf13/cobra"
)

// An AI agent's komando keeps the person's data folder, ~/.komando
// (docs/features/safety.md). KOMANDO_HOME moves it: pointed at a new,
// empty folder, komando would know none of the person's protected servers,
// deny rules or pinned host keys, and would write its audit log there,
// while SSH still logs in with the person's ssh-agent and keys. So for an
// agent a KOMANDO_HOME that is another folder stops every command, a dry
// run too, and no flag or window lets it through (homeStop). A person who
// keeps komando's data elsewhere can make ~/.komando a link to it: a link
// to the same folder counts as ~/.komando. HOME does not move it for an agent: komando takes
// an agent's home folder from the system's user database (store.UserHome),
// so HOME=/x with KOMANDO_HOME=/x/.komando is another folder too.

// defaultHome is ~/.komando, where komando keeps an agent's data without
// KOMANDO_HOME, in the account's home folder from the user database
// (tests, which keep theirs in a fresh folder each, replace it).
var defaultHome = func() string {
	d, err := accountHome()
	if err != nil {
		return ".komando"
	}
	return filepath.Join(d, ".komando")
}

// accountHome is the account's home folder from the system's user
// database, else $HOME when the database has no entry for it.
func accountHome() (string, error) {
	if d, err := store.AccountHome(); err == nil {
		return d, nil
	}
	return os.UserHomeDir()
}

// guardHomes are the home folders the agent guard protects: $HOME, and
// the account's home from the user database when that is another folder.
// An agent's HOME=/tmp/x moves the one, never the other, and komando
// keeps an agent's data in the account's (store.UserHome).
func guardHomes() []string {
	var homes []string
	if d, err := os.UserHomeDir(); err == nil && d != "" {
		homes = append(homes, d)
	}
	if d, err := store.AccountHome(); err == nil && !slices.ContainsFunc(homes, func(h string) bool { return sameDir(h, d) }) {
		homes = append(homes, d)
	}
	return homes
}

// otherHome is $KOMANDO_HOME when it names another folder than the
// account's ~/.komando, or "". $HOME has no say: an agent sets it.
func otherHome(cl *call) string {
	h := cl.getenv("KOMANDO_HOME")
	if h == "" || sameDir(h, defaultHome()) {
		return ""
	}
	return h
}

// sameDir reports whether a and b are one folder: the same path, or, when
// both exist, the same folder through a link (or other upper and lower
// case on macOS).
func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	fa, fb := statOf(a), statOf(b)
	return fa != nil && fb != nil && os.SameFile(fa, fb)
}

// homeFree are the commands that never read komando's data, so they run in
// any folder: version and the playbooks.
var homeFree = map[string]bool{"komando": true, "completion": true, "version": true, "schema": true, "guide": true}

// homeFreeOne are single commands of a noun that is not free as a whole:
// the playbook install reads no data; agent skill uninstall takes the agent
// guard out, and the rest of the agent noun (agent mcp) is no playbook.
var homeFreeOne = map[string]bool{"agent.skill.install": true}

// homeFreeCommand says whether the command with this ID runs in any folder.
func homeFreeCommand(name string) bool {
	top, _, _ := strings.Cut(name, ".")
	return homeFree[top] || homeFreeOne[name]
}

// guardHome stops an AI agent's command that would use another data folder
// than ~/.komando. The stop is final (homeStop). Only the commands that
// read no data go on (homeFree); hidden background commands are checked
// like any other.
func guardHome(cmd *cobra.Command) error {
	cl := callOf(cmd)
	if !cl.isAgent() || homeFreeCommand(commandName(cmd)) {
		return nil
	}
	// first: with no account in the user database either, a KOMANDO_HOME
	// that is not ~/.komando of $HOME is still another folder
	if h := otherHome(cl); h != "" {
		return homeStop(cl, "KOMANDO_HOME points komando at "+h+", not at "+defaultHome()+
			": its servers, protection, deny rules, host keys and audit log are not the usual ones, so an AI agent cannot use it",
			"take KOMANDO_HOME out of the command's environment and run it again: komando then uses the user's own data folder. No flag lets an AI agent use another one")
	}
	if _, err := store.AccountHome(); err != nil {
		what := "HOME=" + cl.getenv("HOME") + ": komando's data from " + store.Home() + ", unchecked"
		msg := "komando cannot find this account's home folder in the user database (" + err.Error() +
			"), so it cannot tell whether HOME was moved to another folder: an AI agent needs a person's yes to use " + store.Home()
		if cl.dryRun() {
			// a dry run opens no window, and reads servers all the same
			return homeStop(cl, msg, "a dry run cannot ask the user: run it without --dry-run and with --yes (komando then asks them in a window on their screen), or ask them to run it in their own terminal")
		}
		return agentYes(cl, "SAFETY_SETTING", msg,
			what, "if HOME was moved, that folder's servers, protection, deny rules, pinned host keys and audit log are not the usual ones")
	}
	// KOMANDO_HOME that names the usual folder another way (a link, other
	// case) is replaced by the folder's own path, for this komando and the
	// ones it starts: a link repointed after this check must not move the
	// data. Only the process's own variable is replaced, never one that a
	// call brought along for itself (RunCall).
	if k := cl.getenv("KOMANDO_HOME"); k != "" && k == os.Getenv("KOMANDO_HOME") && filepath.Clean(k) != filepath.Clean(defaultHome()) {
		if err := os.Setenv("KOMANDO_HOME", defaultHome()); err != nil {
			return homeStop(cl, "komando cannot keep its data folder at "+defaultHome()+": "+err.Error(), "ask the user to run it in their own terminal")
		}
	}
	return nil
}

// homeStop refuses an AI agent's command in another data folder. It is
// final: no flag and no window lets it through, and a dry run stops too.
// The approval code a person switched on is kept in the usual folder, not
// in the one KOMANDO_HOME names, so a window here would be a plain click;
// and a dry run in a folder without the person's pinned host keys,
// protection and deny rules still connects, and previews nothing real.
// The stop is not written to an audit log: the only one at hand is the
// other folder's, and komando makes nothing there.
func homeStop(cl *call, msg, hint string) error {
	cl.blockAudited = true
	return out.Errf(out.ExitPolicy, "NEEDS_PERSON", hint, "%s", msg).NoFlag()
}

// checkAgentVars stops a command that changes the variables komando knows
// an AI agent by (agentVars), or KOMANDO_HOME (homeVar): `CLAUDECODE=0
// komando ...`, `KOMANDO_HOME=/tmp/x komando ...`, `unset`, `export`,
// `read`, `env -u`, `env -i` and `exec -c` would make komando treat the
// agent as a script and skip the person's window, masking and the
// secret-file stops. So would komando under sudo or doas, which start the
// program with a fresh environment (sudoResets). A name komando cannot read
// (`unset $V`, `${!CLAUDE*}`) or a pattern (`CLAUDE*`,
// `CLAUDE{CODE,_CODE_ENTRYPOINT}`) that could be one counts as that name.
func checkAgentVars(words []string, depth int) guardDecision {
	return checkVarChanges(words, depth, agentWatch)
}

// varWatch is what checkVarChanges refuses: a change to a variable in reports
// (and which), why one is refused, and why clearing them all is.
type varWatch struct {
	in      func(string) (string, bool)
	why     func(string) guardDecision
	cleared func(string) guardDecision
}

// agentWatch is checkAgentVars': the agent variables and homeVar.
var agentWatch = varWatch{agentVarIn, varChangeDenied, func(how string) guardDecision {
	return deny("%s clears the variables komando knows an AI agent by, which would switch off komando's safety stops for agents", how)
}}

// checkVarChanges is checkAgentVars for the variables watch names.
func checkVarChanges(words []string, depth int, watch varWatch) guardDecision {
	why, cleared, agentVarIn := watch.why, watch.cleared, watch.in
	// the words up to the program: shell keywords, NAME=value words and
	// wrappers (sudo, env, ...) with their flags; and the arguments of the
	// shell's own commands that set or remove variables
	wrapper, pos := "", 0
	var su sudoChain
	for i := 0; i < len(words); i++ {
		w := words[i]
		base := filepath.Base(w)
		switch {
		case wrapper == "" && shellKeyword[w]:
			if w == "function" {
				i++
			}
		case envAssign.MatchString(w):
			if name, ok := agentVarIn(assignName(w)); ok {
				return why(name)
			}
		case w == "unset" || w == "export" || w == "declare" || w == "typeset" || w == "local" || w == "readonly" || w == "integer" || w == "float":
			for _, a := range words[i+1:] {
				if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
					continue // -n, -x, +x, -m: the names are what count
				}
				if name, ok := agentVarIn(assignName(a)); ok {
					return why(name)
				}
			}
			return allow()
		case w == "read" || w == "mapfile" || w == "readarray" || w == "printf" || w == "print" || w == "getopts" || w == "for" || w == "select":
			for _, n := range setNames(w, words[i+1:]) {
				if name, ok := agentVarIn(n); ok {
					return why(name)
				}
			}
			return allow()
		case wrapper == "env" && strings.HasPrefix(w, "--") && w != "--":
			opt, val, hasVal := envLongOption(w)
			switch opt {
			case "--ignore-environment":
				return cleared("`env " + w + "`")
			case "--unset", "--chdir", "--split-string", "--argv0":
				if !hasVal && i+1 < len(words) {
					i++
					val = words[i]
				}
			}
			switch opt {
			case "--unset":
				if name, ok := agentVarIn(val); ok {
					return why(name)
				}
			case "--split-string":
				return checkEnvSplit(val, words[i+1:], depth, watch)
			}
		case wrapper == "env" && w == "-":
			return cleared("`env -`")
		case wrapper == "env" && len(w) > 1 && w[0] == '-' && w[1] != '-':
			var d guardDecision
			var done bool
			if i, d, done = envShortFlags(words, i, depth, watch); done {
				return d
			}
		case wrapper == "exec" && len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.ContainsRune(w, 'c'):
			return cleared("`exec -c`")
		case isWrapper(base):
			su.start(base)
			wrapper, pos = base, 0
		case strings.HasPrefix(w, "-") && wrapper != "":
			if wrapper == "sudo" {
				su.option(w)
			}
			// a value option, also at the end of a cluster (sudo -nu root):
			// its value is not the program
			if _, _, next, _ := wrapperOption(wrapper, w); next {
				i++
			}
		case pos < wrapperPositional[wrapper]:
			pos++ // timeout 10, taskset 0x1
		default:
			// the program: its arguments are its own
			if by := su.start(""); by != "" {
				return sudoResets(by, w, words[i+1:])
			}
			return allow()
		}
	}
	return allow()
}

// envShortFlags reads env's cluster of short flags words[i] (-i, -vu NAME,
// -uNAME, -S 'words') for checkVarChanges: the index of its last word, and
// the decision when the cluster decides the line.
func envShortFlags(words []string, i, depth int, watch varWatch) (int, guardDecision, bool) {
	w := words[i]
	for j := 1; j < len(w); j++ {
		c := w[j]
		if c == 'i' {
			return i, watch.cleared("`env " + w + "`"), true
		}
		if !wrapperValue["env"]["-"+string(c)] {
			continue
		}
		val := w[j+1:]
		if val == "" && i+1 < len(words) {
			i++
			val = words[i]
		}
		if c == 'u' {
			if name, ok := watch.in(val); ok {
				return i, watch.why(name), true
			}
		}
		if c == 'S' {
			return i, checkEnvSplit(val, words[i+1:], depth, watch), true
		}
		break
	}
	return i, allow(), false
}

// sudoChain reads the sudo and doas words in front of a program: prog is
// the one whose options are being read, keeps and resets what they say of
// the environment (sudoEnv), resetBy the first one that does not keep it.
// After that no later -E brings the agent variables back.
type sudoChain struct {
	prog, resetBy string
	keeps, resets bool
}

// start ends the options of the sudo or doas before, and begins the next
// wrapper (base), or the program (""). It gives resetBy.
func (s *sudoChain) start(base string) string {
	if s.resetBy == "" && (s.prog == "doas" || s.prog == "sudo" && (!s.keeps || s.resets)) {
		s.resetBy = s.prog
	}
	s.prog, s.keeps, s.resets = "", false, false
	if base == "sudo" || base == "doas" {
		s.prog = base
	}
	return s.resetBy
}

// option reads the option word w of sudo.
func (s *sudoChain) option(w string) {
	k, r := sudoEnv(w)
	s.keeps, s.resets = s.keeps || k, s.resets || r
}

// sudoEnv reads one option word of sudo: whether it asks sudo to keep the
// caller's whole environment (-E, or --preserve-env with no list), and
// whether it makes sudo set up a fresh one all the same (-i, --login). Only
// those prove the agent variables are kept: sudo then keeps them, or
// refuses to run when its policy does not allow it; a sudoers env_delete
// list is the machine owner's, not the line's. --preserve-env=LIST keeps
// only LIST, and an E inside an option's value (-pE: the prompt "E",
// -uEve: the user "Eve") or after an option sudo does not know is no -E.
func sudoEnv(w string) (keep, reset bool) {
	if strings.HasPrefix(w, "--") {
		n, _, list := strings.Cut(w, "=")
		return n == "--preserve-env" && !list, len(n) > 2 && strings.HasPrefix("--login", n)
	}
	for k := 1; k < len(w); k++ {
		o := "-" + w[k:k+1]
		switch {
		case wrapperValue["sudo"][o]:
			return keep, reset // the rest of w is that option's value
		case !wrapperFlag["sudo"][o]:
			return false, reset
		case o == "-E":
			keep = true
		case o == "-i":
			reset = true
		}
	}
	return keep, reset
}

// sudoFileUse are programs that only handle the files they are given: under
// sudo they may name komando's program file (to fetch, install, inspect or
// remove it), which does not run it.
var sudoFileUse = map[string]bool{"cp": true, "mv": true, "install": true, "rm": true, "ln": true, "chmod": true, "chown": true,
	"chgrp": true, "xattr": true, "codesign": true, "ls": true, "stat": true, "file": true, "cat": true, "head": true, "tail": true,
	"grep": true, "shasum": true, "sha256sum": true, "touch": true, "mkdir": true, "which": true, "curl": true, "wget": true,
	"tee": true, "dd": true}

// komandoCommand finds komando as a command inside a word: a word of its own
// (find -exec komando, watch komando), a path to it, or a command of a
// shell's script or python -c's code. A name in quotes, such as a file
// name in code (open('/tmp/komando')), is not a command.
var komandoCommand = regexp.MustCompile("(^|[\\s;&|(){}<>'\"`=/])komando([\\s;&|(){}<>`]|$)")

// sudoResets refuses komando run through by, a sudo or doas that starts
// prog with a fresh environment: komando as prog, komando named in prog's
// words (sh -c 'komando ...', find -exec komando, python -c), or a prog
// the guard cannot name ($K). Without the agent variables komando would
// take the agent for a person at the keyboard. The guard refuses by
// default: what proves the variables kept is in sudoEnv. A line that needs
// sudo asks for a password, so a person is there, or runs where sudo needs
// none, where the machine is already open; this keeps honest lines honest.
func sudoResets(by, prog string, args []string) guardDecision {
	base := filepath.Base(prog)
	switch {
	case base == "komando":
		return deny("%s starts komando with a clean environment, so komando would not know that an AI agent runs it; run komando without %s (it does not need root on this computer)", by, by)
	case strings.ContainsAny(prog, "$`") || strings.Contains(prog, unknownOutput):
		return deny("%s starts a program the guard cannot name with a clean environment; if it is komando, komando would not know that an AI agent runs it. Name the program, and run komando without %s (it does not need root on this computer)", by, by)
	case !sudoFileUse[base] && slices.ContainsFunc(args, komandoCommand.MatchString):
		return deny("%s starts %s with a clean environment, and komando run through it would not know that an AI agent runs it; run komando without %s (it does not need root on this computer)", by, base, by)
	}
	return allow()
}

// checkEnvSplit is checkVarChanges for env -S WORDS REST: env runs WORDS as its
// own words.
func checkEnvSplit(words string, rest []string, depth int, watch varWatch) guardDecision {
	if depth >= guardDepth {
		return tooDeep()
	}
	return checkVarChanges(append(append([]string{"env"}, shellWords(words)...), rest...), depth+1, watch)
}

// homeVar moves komando's data folder. An agent's shell line must not
// change it either: komando would then use another inventory, without the
// person's protected servers, deny rules, host keys and audit log
// (guardHome stops the command when it happens anyway).
const homeVar = "KOMANDO_HOME"

// placeVars move where komando and the agents keep their files: the home
// folder, komando's run folder (rundir) and an agent's settings folder
// (agentFolderVars). A line that runs komando may not set, clear or unset
// one; elsewhere they are the agent's own business (a test run with its
// own HOME).
func placeVars() []string {
	l := []string{"HOME", "USERPROFILE", "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"}
	for _, dir := range slices.Sorted(maps.Keys(agentFolderVars)) {
		l = append(l, agentFolderVars[dir].env)
	}
	return l
}

// placeWatch is checkVarChanges' watch for placeVars.
var placeWatch = varWatch{
	in: func(w string) (string, bool) {
		return varIn(w, placeVars(), "a variable that moves komando's or an agent's folders")
	},
	why: func(name string) guardDecision {
		if name == "HOME" || name == "USERPROFILE" {
			return deny("%s=... in front of komando would move its data folder away from the user's protected servers, deny rules, host keys and audit log (komando keeps an agent's data in the account's own home folder all the same). Run komando without it", name)
		}
		return deny("%s changed on a line that runs komando moves komando's run folder or an AI agent's settings folder away from where komando's guard keeps it. Run komando without changing it", name)
	},
	cleared: func(how string) guardDecision {
		return deny("%s clears the variables that say where komando and the AI agents keep their files. Run komando without it", how)
	},
}

// shellVarBuiltins change the shell's own variables, which a later komando
// on the line inherits.
var shellVarBuiltins = map[string]bool{"unset": true, "export": true, "declare": true, "typeset": true, "local": true, "readonly": true,
	"integer": true, "float": true, "read": true, "mapfile": true, "readarray": true, "printf": true, "print": true, "getopts": true, "for": true, "select": true}

// checkShellVars is checkAgentVars, and on a line rline that runs komando
// checkVarChanges for placeVars: the words in front of komando (NAME=value,
// env -u, env -i), and a segment that only sets variables or is a shell
// builtin that changes them (unset, export).
func checkShellVars(words []string, rline string, depth int) guardDecision {
	if d := checkAgentVars(words, depth); d.Deny {
		return d
	}
	prog, args := program(words)
	switch base := filepath.Base(prog); {
	case base == "komando":
		return checkVarChanges(words[:len(words)-len(args)], depth, placeWatch)
	case (prog == "" || shellVarBuiltins[base]) && komandoInLine(rline):
		return checkVarChanges(words, depth, placeWatch)
	case runsKomandoItself(rline, prog, args):
		// komando run by this program (sh -c 'komando ...', eval, a function
		// of the line): the variables in front of it are komando's
		return checkVarChanges(words[:len(words)-len(args)], depth, placeWatch)
	}
	return allow()
}

// runsKomandoItself says whether the program prog, called with args on the
// line rline, runs komando: komando is a word of its arguments, or prog is
// a function the line defines.
func runsKomandoItself(rline, prog string, args []string) bool {
	if slices.ContainsFunc(args, komandoRunWord.MatchString) {
		return true
	}
	return prog != "" && (strings.Contains(rline, prog+"()") || strings.Contains(rline, "function "+prog)) && komandoWordInLine(rline)
}

// komandoWordInLine says whether the line has komando as a word of its own
// (komandoRunWord). Every command of a line asks it of the whole line, so
// it is read once per check, and not at all for a line without the name:
// the regular expression read the whole line for each command, which took
// seconds for a long line of short commands.
func komandoWordInLine(line string) bool {
	if !strings.Contains(line, "komando") {
		return false
	}
	return keptFor(keptKey{name: "komando word in line", a: line}, func() bool { countScan(); return komandoRunWord.MatchString(line) })
}

// komandoInLine says whether the line runs komando or has it as a word of
// its own (lineRunsKomando, komandoWordInLine), read once per check.
func komandoInLine(line string) bool {
	if !strings.Contains(line, "komando") {
		return false
	}
	return keptFor(keptKey{name: "komando in line", a: line}, func() bool { countScan(); return lineRunsKomando(line) || komandoWordInLine(line) })
}

// komandoRunWord finds komando as a word of its own in a line, also inside
// the quotes of sh -c or in a function: the line may run it there. A path
// that ends in komando (./cmd/komando) and a name that goes on
// (komando-dev) are no such word.
var komandoRunWord = regexp.MustCompile("(^|[\\s;&|(){}'\"`])komando([\\s;&|(){}'\"`]|$)")

// lineRunsKomando says whether a segment of line runs komando.
func lineRunsKomando(line string) bool {
	if !strings.Contains(line, "komando") {
		return false
	}
	for _, seg := range splitShell(line) {
		if prog, _ := program(shellWords(dropRedirects(seg))); filepath.Base(prog) == "komando" {
			return true
		}
	}
	return false
}

// watchedVars are the variables the guard keeps an agent's shell lines
// from changing: the agent variables, homeVar and startFileVars.
func watchedVars() []string {
	names := append([]string{homeVar}, startFileVars...)
	for _, a := range agentVars {
		names = append(names, a.env)
	}
	return names
}

// varChangeDenied is the guard's answer to a line that changes name.
func varChangeDenied(name string) guardDecision {
	if slices.Contains(startFileVars, name) {
		return startFileVarDenied(name)
	}
	if name == homeVar {
		return deny("%s moves komando's data folder: komando would use another list of servers, without the user's protected servers, deny rules, host keys and audit log. Leave it as it is; ask the user if komando should use another folder", name)
	}
	return deny("%s tells komando that an AI agent is running it; changing or clearing it would switch off komando's safety stops for agents. Leave it as it is", name)
}

// assignName is the variable name of NAME=value or NAME+=value.
func assignName(w string) string {
	n, _, _ := strings.Cut(w, "=")
	return strings.TrimSuffix(n, "+")
}

// agentVarIn reports the watched variable (watchedVars) a name word sets
// or removes: the name itself, one of a {a,b} list, one a pattern matches
// (zsh `unset -m`), or any when the name is not known until the shell runs
// ($V, ${!P*}, `...`).
func agentVarIn(w string) (string, bool) {
	return varIn(w, watchedVars(), agentVars[0].env+" (or another agent variable)")
}

// varIn is agentVarIn for the names names; unknown names a name the guard
// cannot read before the line runs.
func varIn(w string, names []string, unknown string) (string, bool) {
	if strings.ContainsAny(w, "$`") {
		for _, env := range names {
			if strings.Contains(w, env) {
				return env, true
			}
		}
		return unknown, true
	}
	xs, whole := expandBraces(w)
	if !whole {
		return unknown, true
	}
	for _, x := range xs {
		elem := x
		if i := strings.IndexByte(x, '['); i > 0 && strings.HasSuffix(x, "]") {
			elem = x[:i] // NAME[i]: an element of the variable NAME
		}
		for _, env := range names {
			if x == env || elem == env {
				return env, true
			}
			if strings.ContainsAny(x, "*?[") {
				if ok, _ := filepath.Match(x, env); ok {
					return env, true
				}
			}
		}
	}
	return "", false
}

// setNames are the variable names a shell builtin that sets variables is
// given: read's and mapfile's names (not their flags' values), printf -v
// NAME and zsh's print -v NAME, getopts' NAME, and for's and select's loop
// variable.
func setNames(builtin string, args []string) []string {
	var names []string
	switch builtin {
	case "for", "select":
		if len(args) > 0 {
			names = append(names, args[0])
		}
	case "getopts":
		if len(args) > 1 {
			names = append(names, args[1])
		}
	case "printf", "print": // -v NAME, also in a cluster (-rv NAME)
		for i := 0; i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "--"; i++ {
			if k := strings.IndexByte(args[i], 'v'); k > 0 {
				if n := args[i][k+1:]; n != "" {
					names = append(names, n)
				} else if i+1 < len(args) {
					names = append(names, args[i+1])
				}
				break
			}
		}
	case "read", "mapfile", "readarray":
		values := "dnOsuCc" // flags whose value is not a name
		if builtin == "read" {
			values = "dinNptu"
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				names = append(names, args[i+1:]...)
				break
			}
			if len(a) < 2 || a[0] != '-' {
				n, _, _ := strings.Cut(a, "?") // zsh: read NAME?prompt
				names = append(names, n)
				continue
			}
			for j := 1; j < len(a); j++ {
				if c := a[j]; strings.IndexByte(values, c) >= 0 || c == 'a' || c == 'A' {
					v := a[j+1:]
					if v == "" && i+1 < len(args) {
						i++
						v = args[i]
					}
					if c == 'a' || c == 'A' {
						names = append(names, v) // read -a NAME: an array
					}
					break
				}
			}
		}
	}
	return names
}

// envLongOption is the GNU env option w names: GNU takes any unambiguous
// start of a long option (--uns, --ignore-env). An ambiguous start that
// could clear or remove variables is taken as that, to be safe.
func envLongOption(w string) (opt, val string, hasVal bool) {
	name, val, hasVal := strings.Cut(w, "=")
	var match []string
	for _, o := range []string{"--ignore-environment", "--null", "--unset", "--chdir", "--split-string", "--block-signal",
		"--default-signal", "--ignore-signal", "--list-signal-handling", "--debug", "--argv0", "--help", "--version"} {
		if o == name {
			return o, val, hasVal
		}
		if len(name) > 2 && strings.HasPrefix(o, name) {
			match = append(match, o)
		}
	}
	for _, o := range match {
		if o == "--ignore-environment" || o == "--unset" || o == "--split-string" {
			return o, val, hasVal
		}
	}
	if len(match) == 1 {
		return match[0], val, hasVal
	}
	return name, val, hasVal
}

// startFileVars move the start files a shell reads before its first
// command: zsh reads all of its own from ZDOTDIR, and bash -c runs the
// file BASH_ENV names. The guard never sees what such a file runs, so an
// agent's line may not set them at all (checkAgentVars reads every way a
// line sets one). ENV, the file an interactive sh, dash or ksh runs, is
// a common name for other things (ENV=production): it counts only for an
// interactive shell the line starts (checkStartFiles).
var startFileVars = []string{"ZDOTDIR", "BASH_ENV"}

// startFilesHint is what an agent does instead.
const startFilesHint = "start the shell without changing where it reads its start files"

// startFileVarDenied is the guard's answer to a line that sets name, one
// of startFileVars.
func startFileVarDenied(name string) guardDecision {
	return deny("%s changes where a shell reads its start files, which run code komando's guard does not see; %s", name, startFilesHint)
}

// checkStartFiles refuses a shell that reads its start files from HOME
// (readsHomeStartFiles: zsh's .zshenv even for zsh -c, bash's
// .bash_profile for bash -l) started with HOME moved, and an interactive
// shell started with ENV set (sh, dash and ksh run the file it names). Either may be set in front of the shell
// (HOME=DIR zsh, env HOME=DIR zsh, HOME=DIR sudo -E zsh, env -S '...') or
// earlier on the line (export HOME=DIR; zsh), which vars holds. HOME set
// to the real home as written ($HOME, ~, the home's own path) is no move.
func checkStartFiles(cl *call, words []string, vars lineVars, home, cwd string) guardDecision {
	words = envSplitWords(words)
	at := readWrappers(words, nil).at
	if at < 0 || !isShell(filepath.Base(words[at])) {
		return allow()
	}
	shell := filepath.Base(words[at])
	if _, set := vars["ENV"]; (set || slices.ContainsFunc(words[:at], func(w string) bool { return envAssign.MatchString(w) && assignName(w) == "ENV" })) && interactiveShell(words[at+1:]) {
		return deny("ENV names a file %s runs when it starts, code komando's guard does not see; %s", shell, startFilesHint)
	}
	// HOME as the line set it; code the guard does not read (source, eval)
	// is outside it, as its limits say
	vals, moved := vars["HOME"]
	known := vals != nil
	for _, w := range words[:at] {
		if envAssign.MatchString(w) && assignName(w) == "HOME" {
			_, val, _ := strings.Cut(w, "=")
			vals, known = vars.expand(cl, val, home, cwd)
			moved = true
		}
	}
	if moved && readsHomeStartFiles(shell, words[at+1:]) && (!known || slices.ContainsFunc(vals, func(v string) bool { return !realHome(tildeHome(v, home), home) })) {
		return deny("HOME moved to another folder makes %s read its start files there, which run code komando's guard does not see; %s", shell, startFilesHint)
	}
	return allow()
}

// envSplitWords is words with env's -S WORDS (--split-string) split into
// the words env runs.
func envSplitWords(words []string) []string {
	for i, w := range words {
		if filepath.Base(w) != "env" {
			continue
		}
		for j := i + 1; j < len(words); j++ {
			a := words[j]
			val, ok := strings.CutPrefix(a, "--split-string=")
			if !ok && (a == "-S" || a == "--split-string") && j+1 < len(words) {
				val, ok = words[j+1], true
				j++
			}
			if ok {
				return slices.Concat(words[:i+1], shellWords(val), words[j+1:])
			}
			if !strings.HasPrefix(a, "-") {
				break
			}
		}
	}
	return words
}

// realHome says whether v is the home folder by its full path: the
// guard's home or one of guardHomes.
func realHome(v, home string) bool {
	if !filepath.IsAbs(v) {
		return false
	}
	return sameDir(v, home) || slices.ContainsFunc(guardHomes(), func(h string) bool { return sameDir(v, h) })
}

// tildeHome is v with a leading ~ or ~/ as home: the shell expands it in
// an assignment's value.
func tildeHome(v, home string) string {
	if v == "~" {
		return home
	}
	if rest, ok := strings.CutPrefix(v, "~/"); ok {
		return filepath.Join(home, filepath.FromSlash(rest))
	}
	return v
}

// interactiveShell says whether a shell started with args may be
// interactive, the only kind that runs the file ENV names: -i (alone or
// in a cluster) or --interactive, or no -c and no script file (it reads
// its commands from its input, a terminal when there is one).
func interactiveShell(args []string) bool {
	for _, a := range args {
		switch {
		case a == "--interactive":
			return true
		case a == "-":
			return true // the end of the options; it reads its input
		case strings.HasPrefix(a, "--"): // -- ends the options: a word after it is a script file
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if a[0] == '-' && strings.ContainsRune(a[1:], 'i') {
				return true
			}
			if strings.ContainsRune(a[1:], 'c') {
				return false
			}
		default:
			return false // a script file
		}
	}
	return true
}

// readsHomeStartFiles says whether shell, started with args, reads start
// files from HOME: zsh (.zshenv, for -c too) and fish always, another
// shell as a login shell (-l, --login) or an interactive one (bash's
// .bashrc). bash, sh, dash and ksh with -c or a script read none.
func readsHomeStartFiles(shell string, args []string) bool {
	if base := strings.TrimSuffix(shell, ".exe"); base == "zsh" || base == "fish" {
		return true
	}
	for _, a := range args {
		if a == "--login" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'l') {
			return true
		}
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			break // a script file or -c's text: the options are over
		}
	}
	return interactiveShell(args)
}
