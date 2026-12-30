package cli

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/store"
)

// GuardConns is Guard for conns. The driver classifies the operation first;
// destructive needs --allow-dangerous, and any change to a protected conn
// needs --yes. Exit code and codes match Guard so agents handle both alike.
func GuardConns(cl *call, st *store.State, conns []*store.Conn, v driver.Verdict) error {
	names := make([]string, len(conns))
	for i, c := range conns {
		names[i] = c.Name
	}
	var prot []string
	if v.Risk >= driver.RiskWrite {
		for _, c := range conns {
			if protectedConn(st, c) {
				prot = append(prot, c.Name)
			}
		}
	}
	if v.Risk >= driver.RiskDestructive && !cl.dangerAndYesOK(connProtWhy(prot), fmt.Sprintf("[%s] %s", strings.Join(v.RuleIDs, ","), strings.Join(v.Reasons, "; ")), connsWhy(names)) && !confirmDangerousOn(cl, names, prot, strings.Join(v.Reasons, "; ")) {
		if err := cl.policyStop(approvalErr(cl, "POLICY_BLOCKED",
			fmt.Sprintf("the operation matches destructive rules [%s]: %s", strings.Join(v.RuleIDs, ","), strings.Join(v.Reasons, "; ")), protNeed(prot)...).Say(dangerSay(v.Reasons), dangerHint)); err != nil {
			return err
		}
	}
	if len(prot) > 0 && !cl.yesOK(connProtWhy(prot)) && !confirmProtected(cl, prot) {
		return cl.policyStop(approvalErr(cl, "PROTECTED_TARGET",
			fmt.Sprintf("a %s action on protected %s: %s", v.Risk, nouns(len(prot), "conn"), strings.Join(prot, ", "))).Say(protectedSay(prot, connWord(conns, prot)), protectedHint))
	}
	return nil
}

// protectedHost is true when h is marked protected, or when a protected
// inventory host has the same address and port: otherwise an ad-hoc
// user@address or a second name for the same server would get around
// protection. Addresses are compared as sameServer does: by name, and by
// the IP addresses they lead to (each IP in its one canonical form, so
// ::ffff:10.0.0.5 is 10.0.0.5). A name this computer cannot look up (one
// only a jump host knows) is compared by its text only: failing closed on
// it would put every change behind --yes and teach people to say yes.
func protectedHost(st *store.State, h *store.Host) bool {
	if h.Protected {
		return true
	}
	hosts, conns := hostProtectors(st, h, true)
	return len(hosts)+len(conns) > 0
}

// hostProtectors names what makes h protected besides its own mark, by
// protectedHost's rule: the protected servers at the same address and
// port, and the protected sftp:// conns that are that server (protectedConn
// reads the link the other way). With first it stops at the first one; the
// edit that takes a mark off lists them all, so its warning names exactly
// what the guard counts.
func hostProtectors(st *store.State, h *store.Host, first bool) (hosts, conns []string) {
	for _, o := range st.SortedHosts() {
		if o.Protected && o.EffectivePort() == h.EffectivePort() && sameServer(o.Address, h.Address) {
			if hosts = append(hosts, o.Name); first {
				return hosts, nil
			}
		}
	}
	for _, c := range st.SortedConns() {
		if !c.Protected {
			continue
		}
		if o := sftpHost(c); o != nil && o.EffectivePort() == h.EffectivePort() && sameServer(o.Address, h.Address) {
			if conns = append(conns, c.Name); first {
				return hosts, conns
			}
		}
	}
	return hosts, conns
}

// protectedMark follows a protected target in targetsWhy, and
// protChangePrefix starts protWhy; the approval window reads both
// (newApprovalView) to show the protected fact once.
const (
	protectedMark    = " (protected)"
	protChangePrefix = "a change on protected "
)

// protWhy is the approval window's line for the protected servers a
// command changes, or "" for none.
func protWhy(prot []string) string {
	if len(prot) == 0 {
		return ""
	}
	return protChangePrefix + nouns(len(prot), "host") + " " + strings.Join(prot, ", ")
}

// connProtWhy is protWhy for conns.
func connProtWhy(prot []string) string {
	if len(prot) == 0 {
		return ""
	}
	return protChangePrefix + nouns(len(prot), "conn") + " " + strings.Join(prot, ", ")
}

// Deletes that leave no copy behind are T3 (S-7.2, OD-7): a secret, the
// key files komando made, a file on a server. An AI agent or a script
// needs --allow-dangerous (an agent then gets the person's window); a
// person at the terminal types the name of what goes (S-7.3). cron rm and
// pkg rm stay T1: what they remove is easy to put back.

// guardLocalDelete stops a delete of komando's own things on this computer
// (secrets, key files) until it is allowed. Under --dry-run it records the
// stop and goes on. Call it before the state is locked: it may ask.
func guardLocalDelete(cl *call, items []string, of, reason string) error {
	askTypes(cl, items, of)
	if cl.dangerOK(reason) || confirmDangerous(cl, items, reason) {
		return nil
	}
	return cl.policyStop(approvalErr(cl, "POLICY_BLOCKED", reason).Say(dangerSay([]string{reason}), dangerHint))
}

// guardFolder says whether dir is the folder of the program that runs the
// guard.
func guardFolder(dir string) bool {
	exe, err := os.Executable()
	return err == nil && sameDir(filepath.Dir(exe), dir)
}

// installFolder is where a package install of base with args puts its
// programs, when that is the folder of the program that runs the guard:
// go install into GOBIN, or GOPATH/bin; a global npm, pnpm or yarn into
// its prefix's bin (npm_config_prefix); pip install --user into
// ~/.local/bin. "" otherwise: a default install elsewhere stays allowed.
func installFolder(cl *call, base string, args []string, vars lineVars, home, cwd string) string {
	env := func(name string) string {
		if vals, ok := vars[name]; ok && len(vals) == 1 {
			return vals[0]
		}
		return cl.getenv(name)
	}
	var dir string
	switch {
	case base == "go" && len(args) > 0 && args[0] == "install":
		dir = env("GOBIN")
		if dir == "" {
			dir = filepath.Join(cmp.Or(env("GOPATH"), filepath.Join(home, "go")), "bin")
		}
	case (base == "npm" || base == "pnpm" || base == "yarn") && slices.ContainsFunc(args, func(a string) bool { return a == "-g" || a == "--global" || a == "global" }):
		if p := cmp.Or(env("npm_config_prefix"), env("NPM_CONFIG_PREFIX")); p != "" {
			dir = filepath.Join(p, "bin")
		}
	case (base == "pip" || base == "pip3") && slices.Contains(args, "--user"):
		dir = filepath.Join(home, ".local", "bin")
	}
	if dir != "" && guardFolder(guardPath(cl, dir, home)) {
		return dir
	}
	return ""
}

// checkFrontInstall is installFolder for an install whose folder is set
// in front of the command only (GOBIN=DIR go install, npm_config_prefix=DIR
// npm i -g): the words before args, read as the shell reads them there.
func checkFrontInstall(cl *call, base string, words, args []string, vars lineVars, home, cwd string) guardDecision {
	if base != "go" && base != "npm" && base != "pnpm" && base != "yarn" && base != "pip" && base != "pip3" {
		return allow() // only an install reads its folder from its front
	}
	front := maps.Clone(vars)
	if front == nil {
		front = lineVars{}
	}
	set := false
	for _, w := range words[:max(len(words)-len(args)-1, 0)] {
		name, val, ok := strings.Cut(w, "=")
		if !ok || !varName.MatchString(name) {
			continue
		}
		vals, known := vars.expand(cl, val, home, cwd)
		if !known || len(vals) != 1 {
			vals = []string{val}
		}
		front[name], set = vals, true
	}
	if !set {
		return allow()
	}
	if d := installFolder(cl, base, args, front, home, cwd); d != "" {
		return deny("%s installs programs into %s, the folder of the program komando's guard runs; install them somewhere else", base, d)
	}
	return allow()
}

// shortGroup says whether a word of args is a group of short options (or
// tar's first word, its letters without a dash) that holds the letter c.
func shortGroup(args []string, c byte, tarFirst bool) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a[1:], c) >= 0
	}) || tarFirst && len(args) > 0 && !strings.HasPrefix(args[0], "-") && strings.IndexByte(args[0], c) >= 0
}

// archiveLeavesFolder says whether an extract keeps the absolute or parent
// paths its archive names: tar -P or --absolute-names, unzip -:, cpio -i
// without --no-absolute-filenames, 7z -spf.
func archiveLeavesFolder(base string, args []string) bool {
	switch base {
	case "tar", "bsdtar", "gtar":
		return shortGroup(args, 'P', true) || slices.Contains(args, "--absolute-names")
	case "unzip":
		return shortGroup(args, ':', false)
	case "cpio":
		return (shortGroup(args, 'i', false) || slices.Contains(args, "--extract")) && !slices.Contains(args, "--no-absolute-filenames")
	case "7z", "7za", "7zz":
		return slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-spf") })
	}
	return false
}

// unpackTarget is the folder an extract or a clone of base with args
// fills with names and links its content chooses, and whether it is one.
func unpackTarget(base string, args []string) (string, bool) {
	after := func(names ...string) string {
		for k, a := range args {
			name, val, eq := strings.Cut(a, "=")
			switch {
			case !slices.Contains(names, name):
			case eq:
				return val
			case k+1 < len(args):
				return args[k+1]
			}
		}
		return "."
	}
	switch base {
	case "tar", "bsdtar", "gtar":
		if shortGroup(args, 'x', true) || slices.Contains(args, "--extract") || slices.Contains(args, "--get") {
			return after("-C", "--directory"), true
		}
	case "unzip":
		return after("-d"), true
	case "cpio":
		if shortGroup(args, 'i', false) || slices.Contains(args, "--extract") {
			return after("-D", "--directory"), true
		}
	case "7z", "7za", "7zz":
		if len(args) > 0 && (args[0] == "x" || args[0] == "e") {
			for _, a := range args {
				if o, ok := strings.CutPrefix(a, "-o"); ok {
					return o, true
				}
			}
			return ".", true
		}
	case "pax":
		if shortGroup(args, 'r', false) {
			if ops := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") }); shortGroup(args, 'w', false) && len(ops) > 0 {
				return ops[len(ops)-1], true // pax -rw copies into its last word
			}
			return ".", true
		}
	case "jar":
		if shortGroup(args, 'x', true) || slices.Contains(args, "--extract") {
			return after("-C", "--dir"), true
		}
	case "wget":
		if shortGroup(args, 'r', false) || shortGroup(args, 'm', false) || slices.Contains(args, "--recursive") || slices.Contains(args, "--mirror") {
			return after("-P", "--directory-prefix"), true
		}
	case "git":
		i := gitSubcommand(args)
		ops := slices.DeleteFunc(slices.Clone(args[min(i+1, len(args)):]), func(a string) bool { return strings.HasPrefix(a, "-") })
		if i < len(args) && args[i] == "clone" && len(ops) > 0 {
			if len(ops) > 1 {
				return ops[len(ops)-1], true
			}
			return strings.TrimSuffix(filepath.Base(ops[0]), ".git"), true
		}
		if i >= len(args) || !gitTreeWriters[args[i]] {
			return "", false
		}
		switch sub, rest := args[i], args[i+1:]; {
		case sub == "reset" && !slices.ContainsFunc(rest, func(a string) bool { return a == "--hard" || a == "--merge" || a == "--keep" }),
			sub == "stash" && !slices.ContainsFunc(rest, func(a string) bool { return a == "pop" || a == "apply" || a == "branch" }):
			return "", false
		case sub == "worktree" && len(ops) > 1 && ops[0] == "add":
			return ops[1], true
		}
		return after("-C"), true // the working folder, or the one -C names
	}
	return "", false
}

// unpackState follows, along one line, the folders an extract or a clone
// fills (targets) and whether a cd moved the shell into one (in): a link
// they make is not on disk when the guard reads the line.
type unpackState struct {
	targets  []string
	in       bool
	vars     lineVars // the line's own plain assignments so far
	assigned bool     // an assignment or export earlier on the line
	vcsHere  bool     // a version-control writer filled the working folder
}

// check refuses a word of the command base with args that reads, copies,
// mounts or links a place in or below a filled folder (opened words, <
// files, ln's sources), its variables expanded; after a cd into one, any
// relative word a reader opens or that names a path. A listing (ls) and a
// program that opens no named file pass. Then it notes what base fills.
func (u *unpackState) check(cl *call, base string, words, args []string, opened map[int]bool, files []string, vars lineVars, home, cwd string) guardDecision {
	front := u.learnValues(cl, base, words, args, vars, home, cwd)
	// a working folder a version-control writer filled is read whole for
	// the programs that open a named file (readers, copies, links,
	// mounts); for another program (git push origin x, go test ./...) only
	// a word that names a file there already counts
	targets := u.targets
	_, spec := readerSpecs[base]
	opener := readOnlyPrograms[base] || spec || copyPrograms[base] || containerPrograms[base] || base == "ln" || base == "link" || u.in
	if u.vcsHere && opener {
		targets = append(slices.Clone(targets), ".")
	}
	below := func(w string, orAt bool) bool {
		vals, known := u.vars.expand(cl, w, home, cwd)
		if !known {
			vals = []string{w}
		}
		return slices.ContainsFunc(vals, func(v string) bool {
			c := []string{v}
			if h, _, ok := strings.Cut(v, ":"); ok { // a mount's host side
				c = append(c, h)
			}
			for _, f := range strings.Split(v, ",") { // --mount source=DIR
				if k, val, ok := strings.Cut(f, "="); ok && (k == "src" || k == "source" || k == "--from-file") {
					c = append(c, val)
				}
			}
			return slices.ContainsFunc(c, func(p string) bool {
				if u.in && standsFree(base, args, front) {
					return false // a build or a listing that names no file
				}
				if numberOption.MatchString(p) {
					return false // -30, -5: a count, not a file
				}
				if _, val, eq := strings.Cut(p, "="); eq && strings.HasPrefix(p, "--") {
					p = val // --opt=VALUE
				} else if len(p) > 2 && p[0] == '-' && p[1] != '-' {
					p = p[2:] // -oVALUE, read as a value
				}
				if p == "" || strings.HasPrefix(p, "-") {
					return false
				}
				rel := !filepath.IsAbs(guardPath(cl, p, home))
				if u.vcsHere && !opener && rel {
					if _, err := os.Lstat(filepath.Join(cwd, guardPath(cl, p, home))); err == nil {
						return true // a file the working folder holds
					}
				}
				return belowUnpacked(cl, p, targets, home, cwd, orAt) || u.in && rel
			})
		})
	}
	if len(u.targets) > 0 || u.vcsHere {
		if u.in && len(args)+1 <= len(words) && (isShell(base) || base == "eval" || base == "source" || words[len(words)-len(args)-1] == ".") {
			return deny("%s runs text in a folder this line fills from an archive or a repository before it runs; run it on a later line", base)
		}
		linker := base == "ln" || base == "link" || base == "cp" && shortGroup(args, 's', false)
		for k, a := range args {
			source := linker && k < len(args)-1 && !strings.HasPrefix(a, "-")
			if (opened[k] && base != "ls" || source || containerPrograms[base] || u.in) && below(a, true) {
				return outputPlaceDeny(a)
			}
		}
		for _, w := range words[:len(words)-len(args)] { // NAME=value in front, in a filled folder
			if _, val, ok := strings.Cut(w, "="); ok && u.in && len(args) < len(words) && below(val, true) {
				return outputPlaceDeny(w)
			}
		}
		for _, f := range files {
			if u.in || below(f, true) {
				return outputPlaceDeny(f)
			}
		}
		if shellDirCommands[base] && slices.ContainsFunc(args, func(a string) bool { return below(a, true) }) {
			u.in = true // the shell now stands in a filled folder
		}
	}
	if t, ok := unpackTarget(base, args); ok && base == "git" && t == "." && !slices.Contains(args, "clone") {
		u.vcsHere = true
	} else if ok {
		u.targets = append(u.targets, t)
	}
	return allow()
}

// learnValues notes the values the command base with words and args
// sets for the line (u.vars), and says whether an assignment stands in
// front of it or earlier on the line (front).
func (u *unpackState) learnValues(cl *call, base string, words, args []string, vars lineVars, home, cwd string) bool {
	if u.vars == nil {
		u.vars = maps.Clone(vars)
		if u.vars == nil {
			u.vars = lineVars{}
		}
	}
	if base == "export" || base == "declare" || base == "typeset" || base == "set" {
		u.assigned = true // the commands after it may have values of the line
	}
	front := u.assigned
	for _, w := range words[:len(words)-len(args)] { // NAME=value: read later words with it
		if name, val, ok := strings.Cut(w, "="); ok && varName.MatchString(name) {
			front, u.assigned = true, u.assigned || len(args) == 0
			vals, known := u.vars.expand(cl, val, home, cwd)
			if !known {
				vals = []string{val}
			}
			u.vars[name] = vals
		}
	}
	return front
}

// standsFree says whether base with args, run in a filled folder, opens
// no file its words name: a listing or a cd, or a build or install from a
// closed set. That set: no assignment in front of it or earlier on the
// line (front), and every word after the program in safeBuildWords, but
// the script name of npm run (the clone's own scripts are its known
// limit). Any other word, option or NAME=value makes it read like any
// program.
func standsFree(base string, args []string, front bool) bool {
	switch base {
	case "ls", "cd":
		return true
	case "make", "cmake", "configure", "npm", "pnpm", "yarn", "go", "cargo":
	default:
		return base == "git" && len(args) == 1 && (args[0] == "status" || args[0] == "log")
	}
	if front {
		return false
	}
	for i, a := range args {
		script := i == 1 && args[0] == "run" && (base == "npm" || base == "pnpm" || base == "yarn") && plainScript.MatchString(a)
		if !safeBuildWords[a] && !jobsFlag.MatchString(a) && !script {
			return false
		}
	}
	return true
}

// safeBuildWords are the subcommands, targets, package pattern and
// value-free flags a build in a filled folder may name.
var (
	safeBuildWords = map[string]bool{"build": true, "test": true, "vet": true, "run": true, "install": true, "i": true, "ci": true,
		"check": true, "clean": true, "all": true, "./...": true, "--release": true, "-v": true, "-j": true, "-race": true,
		"--locked": true, "--offline": true}
	jobsFlag    = regexp.MustCompile(`^-j[0-9]+$`)
	plainScript = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_-]*$`)
)

// numberOption is a short option that is a count (tail -30).
var numberOption = regexp.MustCompile(`^-[0-9]+$`)

// belowUnpacked says whether the word w names a place below one of
// targets (or the target itself, with orAt: a cd into it), read from cwd:
// a link the extract or clone made there is not on disk yet when the guard
// reads the line.
func belowUnpacked(cl *call, w string, targets []string, home, cwd string, orAt bool) bool {
	abs := func(p string) string {
		p = guardPath(cl, p, home)
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		return filepath.Clean(p)
	}
	p := abs(w)
	return slices.ContainsFunc(targets, func(t string) bool {
		t = abs(t)
		return orAt && p == t || strings.HasPrefix(p, t+string(filepath.Separator))
	})
}
