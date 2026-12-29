package cli

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/tmpclean"
)

// An AI agent's command that saves a file on this computer (download, cp,
// sync, storage download, database KIND backup --to, export --to, cluster cp) never
// writes into komando's own folder, ssh's folder or the cloud and cluster
// tools' credentials: a download over ~/.komando/store.db destroys the
// vault, inventory and audit log; one into ~/.ssh adds an authorized key.
// Every writer checks its destination with guardLocalWrite, through links,
// first and again just before the file is put in place.

// dotDotThroughLink is localWriteProtected's reason for a path whose ..
// comes after a link: the system goes up from where the link leads, while
// the text reads as another folder.
const dotDotThroughLink = "a path with .. after a link, which leads elsewhere than it reads; give the folder's real path"

// localWriteProtected says why p, a file or folder on this computer, is no
// place for an agent's command to write, or "". p is read as the system
// reads it (localRaws: from the working folder when relative, ~/ as home
// and as a folder named ~ there), each link followed before the next part
// (a .. after a link is refused), with case folded
// as macOS and Windows fold it, and by identity (os.SameFile) for every
// folder on the way that exists.
func localWriteProtected(cl *call, p string) string {
	raws, err := localRaws(p)
	if err != nil {
		return "a path komando cannot place (" + err.Error() + ")"
	}
	var cands, kernels []string
	for _, raw := range raws {
		if len(pathForms(raw)) > 1 {
			return dotDotThroughLink
		}
		k := kernelPath(raw)
		cands, kernels = withReal(cands, filepath.Clean(raw), k), append(kernels, k)
	}
	var komandoDirs, otherDirs, idDirs []string
	komandoDirs = withReal(komandoDirs, store.Home(), cl.getenv("KOMANDO_HOME"))
	entryOf := map[string]string{} // a place a protected entry really is, and the entry
	for _, home := range guardHomes() {
		komandoDirs = withReal(komandoDirs, filepath.Join(home, ".komando"))
		linked := linkedPlaces(home)
		entries := keptPlaces(keptKey{"write protected entries", home, "", ""}, func() []homePlace { return homePlaces(home, writeProtectedEntries()...) })
		for _, pl := range entries {
			// a linked file (ssh's authorized_keys) is matched by name and
			// where it leads, not by identity: a writer puts a new file in
			// place, so a hard link to it at the destination is replaced
			byID := !slices.Contains(linked, pl)
			for _, d := range pl.forms() {
				otherDirs = append(otherDirs, d)
				if byID {
					idDirs = append(idDirs, d)
				}
				if d != pl.named {
					entryOf[d] = pl.named
				}
			}
		}
	}
	otherDirs, idDirs = withMovedAgentFolders(otherDirs, idDirs, entryOf)
	otherWhy := func(d string) string {
		if named, ok := entryOf[d]; ok {
			return "in " + d + " (where " + named + " leads), which holds keys, credentials, what runs at login or an AI agent's settings"
		}
		return "in " + d + ", which holds keys, credentials, what runs at login or an AI agent's settings"
	}
	in := func(p, d string) bool {
		return pathIn(p, d) || caseFoldFS && pathIn(foldCase(p), foldCase(d))
	}
	for _, c := range cands {
		if why := environOrRunWhy(c); why != "" {
			return why
		}
		for _, d := range komandoDirs {
			if in(c, d) {
				return komandoData
			}
		}
		for _, d := range otherDirs {
			if in(c, d) {
				return otherWhy(d)
			}
		}
	}
	// by identity: another spelling of a protected folder (another case or
	// Unicode form, a hard link to a file) that names the same one
	ids := func(dirs []string) []os.FileInfo {
		var l []os.FileInfo
		for _, d := range dirs {
			if fi, err := os.Stat(d); err == nil {
				l = append(l, fi)
			}
		}
		return l
	}
	kIDs, oIDs := ids(komandoDirs), ids(idDirs)
	for _, kernel := range kernels {
		for dir := kernel; ; dir = filepath.Dir(dir) {
			if fi, err := os.Stat(dir); err == nil {
				for _, k := range kIDs {
					if os.SameFile(fi, k) {
						return komandoData
					}
				}
				for _, o := range oIDs {
					if os.SameFile(fi, o) {
						return otherWhy(dir)
					}
				}
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	return ""
}

// guardLocalWrite stops an AI agent's command from writing p on this
// computer when p is in a protected folder (localWriteProtected). No flag
// clears it: a person runs such a command in their own terminal.
func guardLocalWrite(cl *call, p string) error {
	if p == "" || p == "-" || !cl.isAgent() {
		return nil
	}
	why := localWriteProtected(cl, p)
	if why == "" {
		return nil
	}
	return out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
		"save it in another folder (the project folder, /tmp), or ask the user to run the command in their own terminal",
		"%s is %s; komando does not write there for an AI agent", p, why).NoFlag()
}

// mkdirLocal makes the folder dir on this computer, with the folders
// above it, after guardLocalWrite.
func mkdirLocal(cl *call, dir string) error {
	if err := guardLocalWrite(cl, dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o755)
}

// guardDownload stops an AI agent's download of a file that is secret by
// its name (guardSensitiveCopy) or to a protected place here
// (guardLocalWrite), before anything is fetched.
func guardDownload(cl *call, remote, local string) error {
	if err := guardSensitiveCopy(cl, remote); err != nil {
		return err
	}
	return guardLocalWrite(cl, local)
}

// writeAtomic lets fill write a temp file inside a private (0700) folder
// next to path, then links it into place, so path appears complete or not
// at all, and an existing file is never overwritten. For an AI agent the
// destination is checked first and again before the link (guardLocalWrite).
func writeAtomic(cl *call, path string, fill func(tmp string) error) error {
	if err := guardLocalWrite(cl, path); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".komando-*")
	if err != nil {
		return out.Errf(out.ExitError, "FILE_ERROR", "check that the folder exists and is writable", "%v", err)
	}
	defer os.RemoveAll(dir)
	defer tmpclean.Add(dir)()
	tmp := filepath.Join(dir, "data")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := fill(tmp); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := guardLocalWrite(cl, path); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return out.Errf(out.ExitConflict, "FILE_EXISTS", "pick a new file name; existing files are never overwritten", "%s already exists", path)
		}
		return out.Errf(out.ExitError, "FILE_ERROR", "check that the folder is writable and has free space", "%v", err)
	}
	return nil
}

// cp, mv, install and rsync write in their destination folder a file the
// line does not name: DEST/NAME for each source, or, for a source that
// names a folder's contents (src/., ., rsync's src/, or a glob copied
// whole), any name in DEST. ln -s makes a path that leads where its target
// does.

// checkCopyInto refuses cp, mv, install, rsync, ln or link ARGS (values of
// a line with vars, read from cwd) when what they write in their
// destination is, or holds, a protected file or a guard file
// (touchesProtected), or when ln links to a folder that holds one.
func checkCopyInto(cl *call, base string, args []string, globs []bool, vars lineVars, home, cwd string) guardDecision {
	ca := copyArgsOf(base, args, globs)
	ops, oglobs, dest, intoDir, recursive := ca.ops, ca.oglobs, ca.dest, ca.intoDir, ca.recursive
	dvals, _ := vars.expand(cl, dest, home, cwd)
	// a destination after a .. komando's guard cannot know: what lands there
	if slices.ContainsFunc(dvals, func(d string) bool { _, up := vars.unknownUpRaw(cl, d, home, cwd, false); return up }) {
		if d := checkCopyIntoUnknown(cl, base, ops, oglobs, recursive, dest, vars, home, cwd); d.Deny {
			return d
		}
	}
	if base == "ln" || base == "link" {
		if d := checkLinkPaths(cl, base, args, ops, dest, intoDir, vars, home, cwd); d.Deny {
			return d
		}
		return checkLinkTargets(cl, ops, dvals, vars, home, cwd)
	}
	if dest == "" {
		return allow()
	}
	if _, known := vars.expand(cl, dest, home, cwd); !known {
		return checkCopyIntoUnknown(cl, base, ops, oglobs, recursive, dest, vars, home, cwd)
	}
	for _, d := range dvals {
		for _, dp := range guardPathsAt(cl, d, home, cwd) {
			var dd guardDecision
			if dd, intoDir = checkCopyIntoDir(cl, base, args, ops, oglobs, recursive, intoDir, d, dp, vars, home, cwd); dd.Deny {
				return dd
			}
		}
	}
	return allow()
}

// checkCopyIntoDir is checkCopyInto for dp, a place the destination value d
// names (guardPathsAt); it gives intoDir as it is after dp.
func checkCopyIntoDir(cl *call, base string, args, ops []string, oglobs []bool, recursive, intoDir bool, d, dp string, vars lineVars, home, cwd string) (guardDecision, bool) {
	if !filepath.IsAbs(dp) {
		return allow(), intoDir // checkWritten refuses a relative name after a lost cd
	}
	if fi, err := os.Stat(dp); err == nil && fi.IsDir() || strings.HasSuffix(d, "/") {
		intoDir = true
	}
	for k, s := range ops {
		svals, _ := vars.expand(cl, s, home, cwd)
		for _, v := range svals {
			t := filepath.Join(dp, filepath.Base(v))
			whole := wholeCopy(base, v, recursive, oglobs[k])
			if !intoDir || whole {
				t = dp // the source becomes dest, or its names land in dest
			}
			if why := secretWord(cl, t, home, cwd, oglobs[k] && !whole); why != "" {
				return deny("%s writes %s, which is %s. komando keeps it away from AI agents; ask the user if you need something from it%s", base, t, why, viaKomando(why)), intoDir
			}
			if intoDir && !whole {
				if why := homeWriteWhy(cl, t, home, cwd, false); why != "" {
					return refuseCopyInto(base, args, t, why, cwd), intoDir
				}
			}
			if (recursive || whole) && touchesProtected(cl, t, home, vars) || guardSelfWhy(t) != "" {
				return deny("%s writes into %s, which is or holds komando's data, private keys or guard files; copy into a project folder instead", base, t), intoDir
			}
		}
	}
	return allow(), intoDir
}

// wholeCopy says whether base copies what the source v holds rather than
// v itself: ditto always, a folder's contents (src/., ., .., rsync's src/),
// or a glob copied recursively.
func wholeCopy(base, v string, recursive, glob bool) bool {
	return base == "ditto" || v == "." || v == ".." || strings.HasSuffix(v, "/.") || base == "rsync" && strings.HasSuffix(v, "/") ||
		recursive && (glob || wordHasGlob(v))
}

// checkCopyIntoUnknown is checkCopyInto for a destination the guard cannot
// know, whose fixed last name checkWritten let through. If it is a folder,
// what lands in it is each source's own name, or for a whole copy every
// name the source holds: refused when that is not on the line or is a
// protected name.
func checkCopyIntoUnknown(cl *call, base string, ops []string, oglobs []bool, recursive bool, dest string, vars lineVars, home, cwd string) guardDecision {
	for k, s := range ops {
		svals, _ := vars.expand(cl, s, home, cwd)
		for _, v := range svals {
			if wholeCopy(base, v, recursive, oglobs[k]) || writtenProtected(cl, filepath.Base(v), home) {
				return deny("%s copies %s into %s, a folder komando's guard cannot know before the line runs, and the names that land there are not all on the line or are komando's, a key's, an agent's or run at login; copy into a full path", base, s, dest)
			}
		}
	}
	return allow()
}

// touchesProtected says whether the path p is or holds a folder secretPath
// guards, a file it guards, an AI agent's own settings folder (vars knows
// the project in use) or a komando program the guard hook runs, seen as
// named and through its links.
func touchesProtected(cl *call, p, home string, vars lineVars) bool {
	for _, q := range []string{filepath.Clean(p), realPath(p)} {
		if secretPath(cl, q, home) != "" || holdsProtected(cl, q, home) || holdsGuardFiles(q, home, vars) || guardSelfWhy(q) != "" {
			return true
		}
		for _, d := range protectedPlaces(cl, home) {
			if q == d || caseFoldFS && foldCase(q) == foldCase(d) {
				return true
			}
		}
	}
	return false
}

// holdsGuardFiles says whether the folder p is an AI agent's settings
// folder or the worktrees folder in it (Claude Code's .claude/worktrees,
// whose worktrees hold their own), holds the agent's own (the home
// folder's, the one its variable names, or one of the project in use:
// agentFoldersInUse), or holds a
// komando program the guard hook runs. Another clone or worktree that
// holds its own is a project like any other; where the project in use is
// not known, every folder that holds one right in it counts. A folder
// deeper in a project's agent folder (.claude/skills/x, a worktree's
// files) holds none of its hook settings.
func holdsGuardFiles(p, home string, vars lineVars) bool {
	fold := func(s string) string {
		if caseFoldFS {
			return foldCase(s)
		}
		return s
	}
	parts := strings.Split(strings.TrimRight(filepath.ToSlash(p), "/"), "/")
	last := parts[len(parts)-1]
	if fold(last) == "worktrees" && len(parts) > 1 {
		last = parts[len(parts)-2]
	}
	for dir := range hookSettingFiles {
		if fold(last) == fold(dir) {
			return true
		}
	}
	inUse, known := vars.agentFolders()
	for dir, files := range hookSettingFiles {
		rels := []string{dir}
		for _, f := range files {
			rels = append(rels, dir+"/"+f)
		}
		for _, pl := range homePlaces(home, rels...) {
			for _, d := range pl.forms() {
				if pathIn(fold(d), fold(p)) {
					return true // the agent's folder or hook file, where it really is too
				}
			}
		}
		// read once per check (linkTextOf): a check asks it of the same
		// folders for every word, and a folder under an automount point
		// (/home on macOS) takes long to read
		if !known && linkTextOf(filepath.Join(p, dir)).exists {
			return true
		}
	}
	for _, m := range movedAgentPlaces() {
		inUse = append(slices.Clip(inUse), m.place.forms()...)
	}
	for _, d := range inUse {
		if pathIn(fold(d), fold(p)) {
			return true
		}
	}
	for _, prog := range guardPrograms() {
		if pathIn(fold(prog), fold(p)) {
			return true
		}
	}
	return false
}

// agentFoldersInUse are the agent settings folders of the project an agent
// works in: those in its working folder cwd and in each folder above it,
// as named and as their links lead; nil when cwd is not known.
func agentFoldersInUse(cwd string) []string {
	if !filepath.IsAbs(cwd) {
		return nil
	}
	dirs := []string{}
	for d := filepath.Clean(cwd); ; d = filepath.Dir(d) {
		for name := range hookSettingFiles {
			if _, err := os.Lstat(filepath.Join(d, name)); err == nil {
				dirs = withReal(dirs, filepath.Join(d, name))
			}
		}
		if d == filepath.Dir(d) {
			return dirs
		}
	}
}

// checkPartWriters checks the programs that write only some of their
// arguments, or names the line does not write out into a folder: perl and
// ruby -i the files after the script, sqlite3 its database, tar (create,
// append) its archive, and tar, unzip and cpio (extract) and git (-C,
// clone) any name in their folder. A folder that receives names the line
// does not write out may not be, or hold, a protected file or a guard file.
func checkPartWriters(cl *call, base string, args []string, globs []bool, vars lineVars, home, cwd string) guardDecision {
	files, dirs := partWrites(base, args)
	if slices.Contains(files, -2) || slices.Contains(dirs, -2) {
		return deny("%s takes its file or folder in a cluster of options here, which komando's guard does not read; give it as its own word (tar -f FILE -C DIR)", base)
	}
	cwds, here := []string{cwd}, "the working folder"
	if base == "git" && slices.Contains(args, "-C") {
		cwds, here = gitFolders(cl, args, vars, home, cwd), "the -C folder"
	}
	address := -1 // git clone's address, whose last part names the folder
	if base == "git" {
		address = gitCloneAddress(args)
	}
	value := func(i int) string { // --file=X and --directory=X give X
		if _, v, ok := strings.Cut(args[i], "="); ok && strings.HasPrefix(args[i], "--") {
			return v
		}
		return args[i]
	}
	// checkDir checks the folder dir (-1: none named, the working folder)
	checkDir := func(dir string, glob, named bool, shown, cwd string) guardDecision {
		if named {
			if d := checkWritten(cl, dir, glob, true, vars, home, cwd); d.Deny {
				return d
			}
		}
		vals, known := vars.expand(cl, dir, home, cwd)
		for _, v := range vals {
			_, up := vars.unknownUpRaw(cl, v, home, cwd, glob)
			for _, p := range guardPathsAt(cl, v, home, cwd) {
				if !known || glob || up || !filepath.IsAbs(p) {
					return deny("%s writes names it reads from elsewhere into %s, a folder komando's guard cannot know before the line runs; name the folder on the line", base, shown)
				}
				if touchesProtected(cl, p, home, vars) || programFolder(cl, p) {
					return deny("%s writes names it reads from elsewhere into %s, which is or holds komando's data, private keys or guard files; use a project folder instead", base, p)
				}
			}
		}
		return allow()
	}
	at := func(cwd string) guardDecision {
		for _, i := range files {
			if d := checkWritten(cl, value(i), globs[i], true, vars, home, cwd); d.Deny {
				return d
			}
		}
		for _, i := range dirs {
			switch {
			case i < 0:
				if d := checkDir(".", false, false, here, cwd); d.Deny {
					return d
				}
			case i == address:
				// git clone with only its address makes the folder git
				// names after it; an address the guard cannot read names
				// none it can check, and git makes one beside the others
				vals, known := vars.expand(cl, args[i], home, cwd)
				for _, v := range vals {
					if name := gitCloneName(v); known && name != "" {
						if d := checkDir(name, false, true, name, cwd); d.Deny {
							return d
						}
					}
				}
			default:
				if d := checkDir(value(i), globs[i], true, value(i), cwd); d.Deny {
					return d
				}
			}
		}
		return allow()
	}
	for _, c := range cwds {
		if d := at(c); d.Deny {
			return d
		}
	}
	return allow()
}

// gitMovedPlaces are the variables that move a folder or file git writes,
// with the option that moves it too; GIT_INDEX_FILE, a file, has none.
var gitMovedPlaces = map[string]string{"GIT_DIR": "--git-dir", "GIT_COMMON_DIR": "--git-dir", "GIT_OBJECT_DIRECTORY": "--git-dir",
	"GIT_WORK_TREE": "--work-tree", "GIT_INDEX_FILE": ""}

// checkGitPlaces checks git run with args, with the variables of prefix
// in front (its assignWords): the git folder, work folder, object folder and index
// the GIT_ variables move are written as the options that move them, and
// the template init and clone copy into the new repository (-c
// init.templateDir, --config-env, GIT_TEMPLATE_DIR, GIT_CONFIG_KEY_n) is
// read as a whole folder. A variable set earlier on the line counts too.
func checkGitPlaces(cl *call, prefix, args []string, vars lineVars, home, cwd string) guardDecision {
	value := func(name string) (string, bool) {
		v, ok := "", false
		for _, w := range prefix {
			if envAssign.MatchString(w) && assignName(w) == name {
				_, v, _ = strings.Cut(w, "=")
				ok = true
			}
		}
		if _, set := vars[name]; set && !ok {
			return "$" + name, true
		}
		return v, ok
	}
	ref := func(name string) string { // the value of name as a word
		if v, ok := value(name); ok {
			return v
		}
		return "$" + name
	}
	i := gitSubcommand(args)
	sub := ""
	if i < len(args) {
		sub = args[i]
	}
	var moved []string
	for _, name := range slices.Sorted(maps.Keys(gitMovedPlaces)) {
		v, ok := value(name)
		switch opt := gitMovedPlaces[name]; {
		case !ok:
		case opt != "":
			moved = append(moved, opt, v)
		case !gitReadOnlyCommands[sub]:
			if d := checkWritten(cl, v, false, true, vars, home, cwd); d.Deny {
				return d
			}
		}
	}
	if moved != nil {
		all := append(moved, args...)
		if d := checkPartWriters(cl, "git", all, make([]bool, len(all)), vars, home, cwd); d.Deny {
			return d
		}
	}
	if sub != "init" && sub != "clone" {
		return allow()
	}
	var sources []string
	if v, ok := value("GIT_TEMPLATE_DIR"); ok {
		sources = append(sources, v)
	}
	for j := 0; j < i; j++ {
		kv, env := "", false
		switch a := args[j]; {
		case a == "-c" && j+1 < i:
			kv, j = args[j+1], j+1
		case a == "--config-env" && j+1 < i:
			kv, env, j = args[j+1], true, j+1
		case strings.HasPrefix(a, "--config-env="):
			kv, env = strings.TrimPrefix(a, "--config-env="), true
		}
		if key, v, _ := strings.Cut(kv, "="); strings.EqualFold(key, "init.templateDir") {
			if env {
				v = ref(v)
			}
			sources = append(sources, v)
		}
	}
	for k := 0; ; k++ {
		key, ok := value("GIT_CONFIG_KEY_" + strconv.Itoa(k))
		if !ok || k > 64 {
			break
		}
		if strings.EqualFold(key, "init.templateDir") || strings.ContainsAny(key, "$`") {
			sources = append(sources, ref("GIT_CONFIG_VALUE_"+strconv.Itoa(k)))
		}
	}
	if p, ok := value("GIT_CONFIG_PARAMETERS"); ok && strings.Contains(strings.ToLower(p), "templatedir") {
		return deny("GIT_CONFIG_PARAMETERS sets the template folder git copies into the new repository, in a form komando's guard does not read; use -c init.templateDir=DIR with a project folder")
	}
	for _, src := range sources {
		vals, known := vars.expand(cl, src, home, cwd)
		if !known {
			return deny("git copies the template folder %s names into the new repository, a value komando's guard cannot read before the line runs; name the folder on the line", src)
		}
		for _, v := range vals {
			for _, p := range guardPathsAt(cl, v, home, cwd) {
				switch {
				case wordHasGlob(v) && readsProtectedGlob(cl, v, home, cwd):
					return keptReadDeny(src, "git", true)
				case isProtectedPlace(cl, p, home) || secretPath(cl, p, home) != "":
					return keptReadDeny(src, "git", false)
				case holdsProtected(cl, p, home):
					return heldDeny(cl, src, p, home, "git copies all of it into the new repository", "use a project folder as the template")
				}
			}
		}
	}
	return allow()
}

// partWrites gives, for base ARGS, the indexes of the arguments it writes
// as files, and of the folders it writes other names into (-1 for the
// working folder).
func partWrites(base string, args []string) (files, dirs []int) {
	switch base {
	case "perl", "ruby":
		return inPlaceFiles(base, args), nil
	case "sqlite3":
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-cmd" || a == "-init" || a == "-separator" || a == "-newline" || a == "-nullvalue" || a == "-mmap" || a == "-vfs" || a == "-maxsize":
				i++
			case !strings.HasPrefix(a, "-"):
				return []int{i}, nil
			}
		}
	case "tar", "bsdtar", "gtar":
		return tarWrites(args)
	case "unzip":
		dir := -1
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-l" || a == "-v" || a == "-t" || a == "-Z" || a == "-p" || a == "-z":
				return nil, nil // lists, tests or prints
			case a == "-d" && i+1 < len(args):
				i++
				dir = i
			}
		}
		return nil, []int{dir}
	case "cpio":
		dir, extract := -1, false
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-D" || a == "--directory":
				if i+1 < len(args) {
					i++
					dir = i
				}
			case a == "-p" || a == "--pass-through":
				extract = true
				if j := len(args) - 1; j > i && !strings.HasPrefix(args[j], "-") {
					dir = j
				}
			case a == "--extract" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'i'):
				extract = true
			}
		}
		if extract {
			return nil, []int{dir}
		}
	case "git":
		return gitWrites(args)
	}
	return files, dirs
}

// inPlaceFiles are the indexes of the files perl or ruby -i ARGS edit in
// place: the arguments after the script; none without -i.
func inPlaceFiles(base string, args []string) (files []int) {
	// letters whose value is the rest of the cluster or the next word
	values, scripts := "MmIx0lCdD", "eE"
	if base == "ruby" {
		values, scripts = "IrCEFKTWx0l", "e"
	}
	inPlace, script := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' && a[1] != '-' {
			for k := 1; k < len(a); k++ {
				if a[k] == 'i' {
					inPlace = true
					break // the rest is the backup suffix
				}
				if strings.IndexByte(values, a[k]) >= 0 {
					if k == len(a)-1 && strings.IndexByte("MmIrx", a[k]) >= 0 {
						i++
					}
					break
				}
				if strings.IndexByte(scripts, a[k]) >= 0 {
					script = true
					if k == len(a)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		if !script {
			script = true // the script file
			continue
		}
		files = append(files, i)
	}
	if !inPlace {
		return nil
	}
	return files
}

// tarWrites is partWrites for tar: the archive it creates, appends to or
// updates (-f), and the folder it extracts into (-C, --directory, or the
// working folder). Options come bundled (xzf), in clusters (-xzf) or long.
func tarWrites(args []string) (files, dirs []int) {
	mode := ""
	file, dir := []int{-1}, []int{-1} // where the value may be: more than one when a letter only one tar reads with a value comes before
	next := 0                         // the next argument a value letter takes
	for i := 0; i < len(args); i++ {
		if i < next {
			continue
		}
		a := args[i]
		name, _, eq := strings.Cut(a, "=")
		switch {
		case a == "--extract" || a == "--get":
			mode += "x"
		case a == "--create" || a == "--append" || a == "--update":
			mode += "c"
		case name == "--file" || name == "--directory":
			v := i
			if !eq && i+1 < len(args) {
				v, next = i+1, i+2
			}
			if name == "--file" {
				file = []int{v}
			} else {
				dir = []int{v}
			}
		case strings.HasPrefix(a, "--"):
		case i == 0 && !strings.HasPrefix(a, "-") || len(a) > 1 && a[0] == '-':
			// letters; those of tarValued and C take the next arguments in
			// turn, or the rest of a -cluster. A letter of tarOneValued
			// takes one in one tar only: each later value may be one
			// argument further on, and the guard reads every such place.
			letters, n, extra := strings.TrimPrefix(a, "-"), max(i+1, next), 0
			for k := 0; k < len(letters); k++ {
				c := letters[k]
				switch c {
				case 'x':
					mode += "x"
				case 'c', 'r', 'u':
					mode += "c"
				}
				if strings.IndexByte(tarOneValued, c) >= 0 {
					extra++
					continue
				}
				if strings.IndexByte(tarValued+"C", c) < 0 {
					continue
				}
				at := []int{-2} // the value is the rest of the cluster
				if a[0] != '-' || k+1 == len(letters) {
					at = nil
					for v := n; v <= n+extra; v++ {
						at = append(at, v)
					}
					n++
				}
				if c == 'f' {
					file = at
				}
				if c == 'C' {
					dir = at
				}
				if at[0] == -2 {
					break
				}
			}
			next = n
		}
	}
	if strings.Contains(mode, "c") {
		for _, f := range file {
			if f == -2 || f >= 0 && f < len(args) && args[f] != "-" {
				files = append(files, f)
			}
		}
	}
	if strings.Contains(mode, "x") {
		for _, d := range dir {
			if d < len(args) {
				dirs = append(dirs, d)
			}
		}
		if len(dirs) == 0 {
			dirs = []int{-1}
		}
	}
	return files, dirs
}
