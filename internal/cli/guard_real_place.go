package cli

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/rundir"
)

// The guard checks a protected folder or file of a home folder by where it
// really is, not only by its name: a dotfiles manager makes ~/.aws a link
// to ~/dotfiles/aws, and a write there changes the credential store as
// much as a write to ~/.aws does. realPath follows each link, one whose
// target is not made yet too, so the protected entries and the written
// path are both read where they really are.

// homePlace is a protected entry of a home folder, as named and where it
// really is: real is realPath of the entry, and home is the entry's path
// written from home again (underHome), "" for each that is the named path.
// A dotfiles manager makes ~/.aws a link to ~/dotfiles/aws, and a link to
// a place not made yet leads there too: the guard checks the entry at each.
type homePlace struct {
	named, real, home string
}

// homePlaces are the entries rels (with /, under home) as homePlaces; a
// running check resolves each set once (realPlaces).
func homePlaces(home string, rels ...string) []homePlace {
	named := make([]string, len(rels))
	for i, r := range rels {
		named[i] = filepath.Join(home, filepath.FromSlash(r))
	}
	return placesOf(home, named...)
}

// placesOf are the paths named (absolute) as homePlaces of home; a running
// check resolves each set once (realPlaces).
func placesOf(home string, named ...string) []homePlace {
	reals := realPlaces(named)
	places := make([]homePlace, len(named))
	for i, n := range named {
		pl := homePlace{named: n}
		// an entry is a link when it leads elsewhere than its name; a home
		// that is a link on its own (/var is /private/var on macOS) is not
		if r, h := reals[i], underHome(reals[i], home); r != n && h != n {
			pl.real = r
			if h != r {
				pl.home = h
			}
		}
		places[i] = pl
	}
	return places
}

// forms are the paths the entry is checked at: named, and where it really
// is.
func (pl homePlace) forms() []string {
	f := []string{pl.named}
	for _, r := range []string{pl.real, pl.home} {
		if r != "" {
			f = append(f, r)
		}
	}
	return f
}

// in says where a path matched at the form d of the entry is: in the
// entry, or in where it leads, named.
func (pl homePlace) in(d string) string {
	if d == pl.named {
		return "in " + d
	}
	return "in " + d + " (where " + pl.named + " leads)"
}

// why is the reason what for a path matched at the form d of the entry:
// at the entry's name the reason alone, else with where the named entry
// leads, so the refusal names the protected entry.
func (pl homePlace) why(what, d string) string {
	if d == pl.named || caseFoldFS && foldCase(d) == foldCase(pl.named) {
		return what
	}
	return what + ": " + pl.named + " leads to " + d
}

// secretHomeFile is a file of a home folder that holds secrets, and the
// kind of reason secretPath gives for it.
type secretHomeFile struct {
	place homePlace
	what  string
}

// secretHomeFiles are the files of home that hold secrets, besides the
// folders secretPath keeps whole: the GitHub CLI's hosts file (its login
// token, when no keychain keeps it), the dot files sensitiveName counts
// and linkedFiles that may not be read (docker's config.json among them), each as named and where it really is. The
// GitHub CLI's folder moves with GH_CONFIG_DIR or XDG_CONFIG_HOME of this
// process; a value only an agent's line sets is not seen.
func secretHomeFiles(cl *call, home string) []secretHomeFile {
	key := keptKey{"secret home files", home, cl.getenv("GH_CONFIG_DIR"), cl.getenv("XDG_CONFIG_HOME")}
	return slices.Clip(keptFor(key, func() []secretHomeFile { return buildSecretHomeFiles(cl, home) }))
}

func buildSecretHomeFiles(cl *call, home string) []secretHomeFile {
	var l []secretHomeFile // docker's config.json is one of linkedFiles
	gh := []string{filepath.Join(home, ".config", "gh", "hosts.yml")}
	if d := cl.getenv("GH_CONFIG_DIR"); filepath.IsAbs(d) {
		gh = append(gh, filepath.Join(d, "hosts.yml"))
	}
	if d := cl.getenv("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
		gh = append(gh, filepath.Join(d, "gh", "hosts.yml"))
	}
	for _, pl := range placesOf(home, gh...) {
		l = append(l, secretHomeFile{pl, credentialStoreWhy})
	}
	for _, pl := range homePlaces(home, dotSecretNames...) {
		l = append(l, secretHomeFile{pl, secretFileWhy}) // by name too (sensitiveName), and where a link leads
	}
	places := linkedPlaces(home)
	for i, f := range linkedFiles {
		if f.readWhy != "" {
			l = append(l, secretHomeFile{places[i], f.readWhy})
		}
	}
	return l
}

// linkedFiles are the files ssh, kubectl, gpg, docker and the cloud tools
// read in a protected folder of a home folder (gpg-agent.conf names a
// program gpg runs, docker's config.json its credential helpers). A dotfiles repo often links one of
// them on its own (~/.ssh a plain folder, ~/.ssh/config a link into
// ~/dotfiles): the guard checks each where it really is too, for writes
// always and for reads with readWhy, the reason secretPath gives for a read
// by its name, or "" when an agent may read it where it leads: a settings
// file that holds no secret (gpg.conf, the aws config, as ssh's config).
var linkedFiles = []struct{ rel, readWhy string }{
	{".ssh/config", ""}, {".ssh/known_hosts", ""}, {".ssh/authorized_keys", ""},
	{".ssh/authorized_keys2", privateKeyWhy}, {".ssh/rc", privateKeyWhy}, {".ssh/environment", privateKeyWhy},
	{".kube/config", credentialStoreWhy}, {".aws/config", ""}, {".aws/credentials", credentialStoreWhy},
	{".gnupg/gpg-agent.conf", ""}, {".gnupg/gpg.conf", ""}, {".gnupg/dirmngr.conf", ""},
	{".gnupg/scdaemon.conf", ""}, {".docker/config.json", credentialStoreWhy},
}

// linkedSecretPlaces are where the linkedFiles that hold credentials (the
// kube config, the aws credentials, docker's config.json) really are, when
// that is elsewhere than their names (a link to ~/clusters/prod.yaml): a
// folder that holds one holds a secret (holdsProtected). A dotfiles repo
// that holds only settings files stays open to recursive reads.
func linkedSecretPlaces(home string) []string {
	return slices.Clip(keptFor(keptKey{"linked secret places", home, "", ""}, func() []string { return buildLinkedSecretPlaces(home) }))
}

func buildLinkedSecretPlaces(home string) []string {
	var out []string
	for i, pl := range linkedPlaces(home) {
		if linkedFiles[i].readWhy == credentialStoreWhy {
			out = append(out, pl.forms()[1:]...)
		}
	}
	return out
}

// linkedPlaces are linkedFiles of home as homePlaces, in their order.
func linkedPlaces(home string) []homePlace {
	return keptPlaces(keptKey{"linked files", home, "", ""}, func() []homePlace { return homePlaces(home, linkedFileRels()...) })
}

// protectedDirPlaces are protectedDirs as homePlaces.
func protectedDirPlaces(cl *call, home string) []homePlace {
	return keptPlaces(keptKey{"protected dirs", home, cl.getenv("KOMANDO_HOME"), ""}, func() []homePlace {
		return placesOf(home, protectedDirs(cl, home)...)
	})
}

// storePlaces are credentialStores of home as homePlaces.
func storePlaces(home string) []homePlace {
	return keptPlaces(keptKey{"credential stores", home, "", ""}, func() []homePlace { return homePlaces(home, credentialStores...) })
}

// sshPlace is ssh's folder of home as a homePlace.
func sshPlace(home string) homePlace {
	return keptPlaces(keptKey{"ssh", home, "", ""}, func() []homePlace { return homePlaces(home, ".ssh") })[0]
}

// linkedFileRels are the rels of linkedFiles.
func linkedFileRels() []string {
	rels := make([]string, len(linkedFiles))
	for i, f := range linkedFiles {
		rels[i] = f.rel
	}
	return rels
}

// The kinds of secretPath's reasons that readers act on. A reason for an
// entry matched where it really is adds where it leads (homePlace.why):
// whyIs reads the kind of either.
const (
	credentialStoreWhy = "a credential store"
	privateKeyWhy      = "a private key"
	secretFileWhy      = "a file that holds secrets"
)

// whyIs says whether the reason why is of the kind kind, at the entry's
// name or where it really is.
func whyIs(why, kind string) bool {
	return why == kind || strings.HasPrefix(why, kind+": ")
}

// protectedPlaces are protectedDirs and komando's run folders (runDirs),
// each as named and where it really is
// (realPath, and that written from home again): a folder that holds where
// ~/.aws leads holds the credential store. A running check resolves them
// once (realPlaces).
func protectedPlaces(cl *call, home string) []string {
	return slices.Clip(keptFor(keptKey{"protected places", home, cl.getenv("KOMANDO_HOME"), ""}, func() []string {
		return buildProtectedPlaces(cl, home)
	}))
}

func buildProtectedPlaces(cl *call, home string) []string {
	var out []string
	for _, pl := range append(protectedDirPlaces(cl, home), placesOf(home, runDirs(home)...)...) {
		for _, f := range pl.forms() {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// agentFolderWhy and hookFileWhy are guardSelfWhy's reasons for an AI
// agent's settings folder and for a file that holds its hooks.
const (
	agentFolderWhy = "an AI agent's settings folder, which holds komando's guard hook"
	hookFileWhy    = "an AI agent's hook settings, which run komando's guard"
	hookScriptWhy  = "an AI agent's hook script, which its hook settings run"
)

// inAgentHooks says whether the path name (folded where the file system
// folds names) is an AI agent's hooks folder in its settings folder, or in
// it: .claude/hooks/x.sh, the home's or a project's.
func inAgentHooks(name string) bool {
	parts := strings.Split(filepath.ToSlash(name), "/")
	for i := 0; i+1 < len(parts); i++ {
		if _, ok := hookSettingFiles[parts[i]]; ok && parts[i+1] == "hooks" {
			return true
		}
	}
	return false
}

// hookPlaceWhy says why c is an AI agent's settings folder of a home
// folder, or a file that holds its hooks, where that folder or file really
// is (homePlace): ~/dotfiles/claude when the agent's folder in the home
// is a link to it, made yet or not. "" for any other path.
func hookPlaceWhy(c string) string {
	same := func(a, b string) bool {
		return a == b || caseFoldFS && foldCase(a) == foldCase(b)
	}
	for _, home := range guardHomes() {
		for _, dir := range slices.Sorted(maps.Keys(hookSettingFiles)) {
			files := hookSettingFiles[dir]
			folder := keptPlaces(keptKey{"agent folder", home, dir, ""}, func() []homePlace { return homePlaces(home, dir) })[0]
			for _, d := range folder.forms()[1:] {
				if same(c, d) {
					return folder.why(agentFolderWhy, d)
				}
				if h := filepath.Join(d, "hooks"); same(c, h) || pathIn(c, h) || caseFoldFS && pathIn(foldCase(c), foldCase(h)) {
					return folder.why(hookScriptWhy, d)
				}
				if same(filepath.Dir(c), d) && slices.ContainsFunc(files, func(f string) bool { return same(filepath.Base(c), f) }) {
					return folder.why(hookFileWhy, d)
				}
			}
			hookFiles := keptPlaces(keptKey{"agent hook files", home, dir, ""}, func() []homePlace {
				rels := make([]string, len(files))
				for i, f := range files {
					rels[i] = dir + "/" + f
				}
				return homePlaces(home, rels...)
			})
			for _, file := range hookFiles {
				for _, d := range file.forms()[1:] {
					if same(c, d) {
						return file.why(hookFileWhy, d)
					}
				}
			}
		}
	}
	return ""
}

// writeProtectedDirs are the folders and files in a home folder an
// agent's command writes nothing into, besides komando's own: ssh's (keys,
// authorized_keys, config); the credential stores and settings of the
// cloud, cluster, git and secret tools; what runs later as the person
// (runLaterEntries: one that runs komando without the agent's variables
// would pass every stop for agents); and the
// AI agents' own folders, where komando's guard hooks live.
var writeProtectedDirs = slices.Concat([]string{
	".ssh", ".aws", ".config/gcloud", ".azure", ".kube", ".docker", ".gnupg", ".password-store", "Library/Keychains",
	".netrc", ".git-credentials",
}, runLaterEntries, []string{
	".claude", ".codex", ".gemini", ".cursor", ".agents",
})

// writeProtectedEntries are writeProtectedDirs, the home's secret dot files
// (~/.npmrc holds a registry token), linkedFiles and the AI agents' hook
// settings files: a file that is a link on its own (a dotfiles repo) leads
// out of its protected folder.
func writeProtectedEntries() []string {
	entries := append(slices.Clone(writeProtectedDirs), dotSecretNames...)
	entries = append(entries, linkedFileRels()...)
	for _, dir := range slices.Sorted(maps.Keys(hookSettingFiles)) {
		for _, f := range hookSettingFiles[dir] {
			entries = append(entries, dir+"/"+f)
		}
	}
	return entries
}

// withReal adds each non-empty path to l, and the path its links lead to
// when that is another one.
func withReal(l []string, paths ...string) []string {
	for _, p := range paths {
		if p == "" {
			continue
		}
		l = append(l, p)
		if r := realPath(p); r != p {
			l = append(l, r)
		}
	}
	return l
}

// runFolderWhy is secretPath's reason for komando's run folder: an agent
// that rewrites a restore's checked copy or an approval window's text
// there gets past the check.
const runFolderWhy = "komando's run folder (approval windows, a restore's checked copy)"

// runDirs are komando's run folders (rundir) for home: the usual one of
// each system in that home, and where this process's XDG_RUNTIME_DIR,
// XDG_STATE_HOME or LOCALAPPDATA move it (a variable in front of komando
// does).
func runDirs(home string) []string {
	l := []string{filepath.Join(home, ".local", "state", "komando", "run")}
	switch runtime.GOOS {
	case "darwin":
		l = []string{filepath.Join(home, "Library", "Application Support", "komando", "run")}
	case "windows":
		l = []string{filepath.Join(home, "AppData", "Local", "komando", "run")}
		if d := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(d) {
			l = append(l, filepath.Join(d, "komando", "run"))
		}
	default:
		if d := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(d) {
			l = append(l, filepath.Join(d, "komando"))
		}
		if d := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
			l = append(l, filepath.Join(d, "komando", "run"))
		}
	}
	if d, err := rundir.Base(); err == nil && !slices.Contains(l, d) {
		l = append(l, d)
	}
	return l
}

// environOrRunWhy is localWriteProtected's reason for c, a path an
// agent's command would save to, when it is a process's environment or in
// komando's run folder of a home the guard keeps, or "".
func environOrRunWhy(c string) string {
	if isProcEnviron(c) {
		return procEnv
	}
	for _, home := range guardHomes() {
		for _, d := range runPlaces(home) {
			if pathIn(c, d) || caseFoldFS && pathIn(foldCase(c), foldCase(d)) {
				return runFolderWhy
			}
		}
	}
	return ""
}

// runPlaces are runDirs as named and where their links lead; a running
// check builds them once.
func runPlaces(home string) []string {
	return slices.Clip(keptFor(keptKey{"run folders", home, "", ""}, func() []string {
		var l []string
		for _, pl := range placesOf(home, runDirs(home)...) {
			l = append(l, pl.forms()...)
		}
		return l
	}))
}

// wordIsPath is looksLikePath, and for a word with a space that is not a
// path from its first letter (quoted, or with an escaped space): whether,
// read from the known working folder cwd, it lies in or holds a place the
// guard keeps. Text never lies there; a file name does
// ("Application Support/komando/run/x" from ~/Library).
func wordIsPath(cl *call, w, home, cwd string) bool {
	if looksLikePath(w) {
		return true
	}
	if !strings.ContainsAny(w, " \t") || strings.ContainsAny(w, "\n\r") || cwd == "" || cwd == lostDir {
		return false
	}
	ps := guardPathsAt(cl, w, home, cwd) // all absolute, or one relative path
	if !filepath.IsAbs(ps[0]) {
		return false
	}
	places := append(protectedPlaces(cl, home), runPlaces(home)...)
	for _, pl := range append(linkedPlaces(home), homePlaces(home, slices.Sorted(maps.Keys(hookSettingFiles))...)...) {
		places = append(places, pl.forms()...)
	}
	for _, f := range secretHomeFiles(cl, home) {
		places = append(places, f.place.forms()...)
	}
	return slices.ContainsFunc(ps, func(p string) bool {
		return holdsProtected(cl, p, home) || guardSelfWhy(p) != "" ||
			slices.ContainsFunc(places, func(d string) bool { return pathIn(p, d) || caseFoldFS && pathIn(foldCase(p), foldCase(d)) })
	})
}

// holdsWhat says what a recursive read of the folder p reads that the guard
// keeps, and what to do instead: komando's data and private keys, and
// generic (the caller's advice); when p holds komando's run folder and no
// other place it keeps, the run folder alone and a folder inside p.
func holdsWhat(cl *call, p, home, generic string) (what, instead string) {
	what, instead = "komando's data and private keys", generic
	runs := runPlaces(home)
	var others []string
	for _, d := range append(protectedPlaces(cl, home), linkedSecretPlaces(home)...) {
		if !slices.Contains(runs, d) {
			others = append(others, d)
		}
	}
	for _, q := range []string{filepath.Clean(p), realPath(p)} {
		for _, d := range others {
			if q != d && (pathIn(d, q) || caseFoldFS && pathIn(foldCase(d), foldCase(q))) {
				return what, instead
			}
		}
	}
	return "komando's run folder (approval windows, a restore's checked copy)", "search a folder inside it instead"
}

// heldDeny is the refusal of a read of the folder p (name as written) that
// holds what holdsWhat says; reads says what the read does, generic is the
// advice for the usual case.
func heldDeny(cl *call, name, p, home, reads, generic string) guardDecision {
	what, instead := holdsWhat(cl, p, home, generic)
	return deny("%s holds %s, and %s; %s", name, what, reads, instead)
}

// writtenProtected is protectedName for a name a command writes in a folder
// the guard cannot know. It also counts a file that runs at the next login
// or ssh session: the one-part entries of writeProtectedDirs (the shell
// start files, .gitconfig) and ssh's rc and environment, which ~/.ssh may
// be. Reading them stays open.
func writtenProtected(cl *call, name, home string) bool {
	if protectedName(cl, name, home) {
		return true
	}
	names := []string{"rc", "environment"}
	for _, e := range writeProtectedDirs {
		if !strings.Contains(e, "/") {
			names = append(names, e)
		}
	}
	fold := func(s string) string {
		if caseFoldFS {
			return foldCase(s)
		}
		return s
	}
	pats, _ := expandBraces(name) // protectedName refused a list past the limit
	for _, pat := range pats {
		for _, n := range names {
			if ok, _ := filepath.Match(fold(pat), fold(n)); fold(pat) == fold(n) || wordHasGlob(pat) && ok {
				return true
			}
		}
	}
	return false
}

// A part of a written name the guard cannot know before the line runs may
// hold / and .., so the folder before it does not say where the file is:
// what the guard knows is the end of the name after the last unknown part.
// Refused are a name that ends in the unknown part (a wholly unknown
// target, /tmp/$name too), a fixed part after it that is komando's, a key's
// or an agent's ("$dir/settings.json"), and an ending after it in the last
// part that such a name has ("/tmp/$name.json"). Allowed is the rest
// ("$dir/out.txt", "/tmp/out-$name.log"). A relative name after a cd the
// guard cannot follow reads the same way. unknownName and
// protectedInUnknown are unknownWhy's reasons.
const (
	unknownName        = "names the file this line writes with a value komando's guard cannot read before the line runs; write to a file named on the line"
	protectedInUnknown = "names a file of komando, a key, an AI agent's guard or one that runs at login in a folder komando's guard cannot know before the line runs; write to a full path"
)

// unknownWhy says why the written name s, its unknown parts written as
// unknownOutput, is refused, or "".
func unknownWhy(cl *call, s, home string) string {
	first := strings.Index(s, unknownOutput)
	if first < 0 {
		return ""
	}
	parts := strings.Split(s[first:], "/")
	for _, p := range parts[1:] {
		if !strings.Contains(p, unknownOutput) && writtenProtected(cl, p, home) {
			return protectedInUnknown
		}
	}
	last := parts[len(parts)-1]
	k := strings.LastIndex(last, unknownOutput)
	if k < 0 {
		if last == "" || last == "." || last == ".." {
			return unknownName // the unknown folder itself
		}
		return ""
	}
	end := last[k+len(unknownOutput):]
	if end == "" {
		return unknownName
	}
	if writtenProtected(cl, "*"+end, home) {
		return protectedInUnknown
	}
	return ""
}

// komandoDataNames are the files and folders komando keeps in its data
// folder (store.Path).
var komandoDataNames = []string{"state.json", "store.db", "store.key", "vault.key", "vault.json", "audit.jsonl", "keys",
	"known_hosts", "runtime.json", "runtime.pids", "login", "spawn", "tunnels", "vpn", "bitwarden-device"}

// sensitiveSamples are names sensitiveName counts, one of each form, that
// a glob is tried against.
var sensitiveSamples = []string{".env", ".env.local", "a.env", ".pgpass", ".my.cnf", ".netrc", ".git-credentials",
	".htpasswd", ".npmrc", ".pypirc", "credentials", "credentials.json", "master.key", "shadow", "id_rsa", "id_ed25519",
	"secrets.json", "secret.yml", "vault.key", "wp-config.php", "a.pem", "a.key", "a.p12", "a.pfx", "a.jks", "a.keystore",
	"a.kdbx", "a.ovpn"}

// protectedName says whether name, written in a folder the guard cannot
// know, may be a file or folder of komando, a key or an agent's guard: one
// of komandoDataNames, the komando program, an agent's folder or hook
// settings, a folder secretPath guards or one that holds it (.config,
// Library), a credential store's config, the keys files sshd reads, a name
// sensitiveName counts, or a glob that can match one of them.
func protectedName(cl *call, name, home string) bool {
	names := append(slices.Clone(komandoDataNames), "komando", "komando.exe", "config", "config.json", "authorized_keys", "authorized_keys2")
	for dir, files := range hookSettingFiles {
		names = append(append(names, dir), files...)
	}
	for _, d := range protectedDirs(cl, home) {
		if rel, err := filepath.Rel(home, d); err == nil && !strings.HasPrefix(rel, "..") {
			names = append(names, strings.Split(filepath.ToSlash(rel), "/")...)
		} else {
			names = append(names, filepath.Base(d))
		}
	}
	fold := func(s string) string {
		if caseFoldFS {
			return foldCase(s)
		}
		return s
	}
	pats, whole := expandBraces(name)
	if !whole {
		return true // the names past the limit are not read
	}
	for _, pat := range pats {
		glob := wordHasGlob(pat)
		if !glob && sensitiveName(pat) {
			return true
		}
		for _, n := range append(names, sensitiveSamples...) {
			if fold(pat) == fold(n) {
				return true
			}
			if ok, _ := filepath.Match(fold(pat), fold(n)); glob && ok {
				return true
			}
		}
	}
	return false
}

// A .. goes up from where the part before it leads when the program opens
// the path. komando's guard checks the whole line before any of it runs, so
// it cannot know where that part leads when a command can make or change
// it first: a part that is not there yet (ln -s ~/plain k; cat k/../x), a
// part a glob names, and a part, or a folder above it, that a command
// before it on the line (or one that runs alongside it) moves, removes,
// copies or links over (mv d d2 && ln -s ~/plain d), or a line on which a
// command changes paths no word names (a shell's script; an archive it
// unpacks and a git command that writes the work tree, which move no
// folder above the one the line started in). The name after such a .. is
// read as one in a folder the guard cannot know.

// changedVar holds the paths the commands of a line change for the ones
// after them (noteChanges), as written and where they really are;
// anyChangeVar says a command may have changed paths the guard cannot
// name, treeChangeVar that one may have made or replaced entries it cannot
// name (an archive, git) but moved no folder: the folder the line started
// in (startVar) and the ones above it stay where they are.
const (
	changedVar    = "\x00changed"
	anyChangeVar  = "\x00any-change"
	treeChangeVar = "\x00tree-change"
	startVar      = "\x00start"
)

// changingPrograms move, remove, copy or link over the paths their words
// name; unnamedChangers run code that can change any path (anyChangeVar),
// treeChangers make or replace entries no word names (treeChangeVar).
var (
	changingPrograms = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "trash": true, "srm": true, "shred": true,
		"mv": true, "rename": true, "cp": true, "install": true, "rsync": true, "ditto": true, "ln": true, "link": true}
	unnamedChangers = map[string]bool{"eval": true, "source": true, ".": true, "trap": true, "alias": true, "watch": true}
	treeChangers    = map[string]bool{"tar": true, "bsdtar": true, "gtar": true, "unzip": true, "cpio": true, "pax": true, "7z": true, "7za": true, "patch": true}
	// gitTreeWriters are the git commands that write the work tree
	gitTreeWriters = map[string]bool{"checkout": true, "switch": true, "restore": true, "reset": true, "clone": true, "pull": true,
		"merge": true, "rebase": true, "stash": true, "apply": true, "am": true, "cherry-pick": true, "revert": true,
		"worktree": true, "mv": true, "rm": true, "submodule": true, "read-tree": true, "checkout-index": true,
		"sparse-checkout": true, "bisect": true}
)

// noteChanges notes what the command with the words words, run in cwd,
// changes for the commands after it (changedVar, anyChangeVar,
// treeChangeVar).
func (v lineVars) noteChanges(cl *call, words []string, home, cwd string) {
	prog, args := program(words)
	if prog == "" {
		return
	}
	base := filepath.Base(prog)
	r := readWrappers(words, nil)
	if strings.ContainsAny(prog, "$`"+unknownOutput) || hasNote(v, aliasVar) || unnamedChangers[base] ||
		isShell(base) || scriptOption[base] || base == "find" && slices.ContainsFunc(args, isFindAction) ||
		changingPrograms[base] && (cwd == lostDir || r.chdir || slices.ContainsFunc(words[:len(words)-len(args)], isXargs)) {
		v[anyChangeVar] = nil
		return
	}
	if treeChangers[base] || base == "git" && gitTreeWriters[strings.Join(args[gitSubcommand(args):min(gitSubcommand(args)+1, len(args))], "")] {
		v[treeChangeVar] = nil
		return
	}
	if !changingPrograms[base] {
		return
	}
	for _, a := range args {
		if _, val, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			a = val
		} else if strings.HasPrefix(a, "-") {
			continue
		}
		vals, known := v.expand(cl, a, home, cwd)
		if !known {
			v[anyChangeVar] = nil
			return
		}
		for _, x := range vals {
			// a glob names what is in the folder before it (dist/* in dist);
			// ln -s TARGET alone makes a link named as TARGET in cwd
			if i := strings.IndexAny(x, "*?[{"); i >= 0 {
				x = x[:strings.LastIndex(x[:i], "/")+1] + "*"
			}
			for _, n := range []string{x, filepath.Base(x)} {
				for _, p := range guardPathsAt(cl, n, home, cwd) {
					if filepath.IsAbs(p) && (n == x || base == "ln" || base == "link") {
						v[changedVar] = append(v[changedVar], p, filepath.Join(realPath(filepath.Dir(p)), filepath.Base(p)))
					}
				}
			}
		}
	}
}

// isFindAction says whether w is a find action that changes or runs
// something: -delete, -exec and its kin.
func isFindAction(w string) bool {
	return w == "-delete" || strings.HasPrefix(w, "-exec") || strings.HasPrefix(w, "-ok")
}

// changedAt says whether p is a path, or in a folder, that a command of
// the line changes before the one being checked (changedVar); for a glob's
// folder/* what is in the folder, not the folder.
func (v lineVars) changedAt(p string) bool {
	return slices.ContainsFunc(v[changedVar], func(c string) bool {
		if dir, ok := strings.CutSuffix(c, string(filepath.Separator)+"*"); ok {
			return p != dir && pathIn(p, dir)
		}
		return pathIn(p, c)
	})
}

// aboveStart says whether p is the folder the line started in or one above
// it (startVar).
func (v lineVars) aboveStart(p string) bool {
	return slices.ContainsFunc(v[startVar], func(s string) bool { return pathIn(s, p) })
}

// afterUnknownUp is the part of raw, an absolute path not cleaned, after
// its first .. that goes up from a folder komando's guard cannot know
// before the line runs (see above), and whether it has one; glob says the
// shell reads raw as a glob.
func (v lineVars) afterUnknownUp(raw string, glob bool) (string, bool) {
	if !filepath.IsAbs(raw) || !hasDotDot(raw) {
		return "", false
	}
	vol := filepath.VolumeName(raw)
	cur := vol + string(filepath.Separator)
	lex, missing, unsure, hops := cur, false, false, maxLinkHops
	parts := strings.FieldsFunc(raw[len(vol):], func(r rune) bool { return r == '/' || r == filepath.Separator })
	for i, e := range parts {
		switch {
		case e == ".":
			continue
		case e == ".." && (missing || unsure || hasNote(v, anyChangeVar) || hasNote(v, treeChangeVar) && !v.aboveStart(cur) || v.changedAt(cur) || v.changedAt(lex)):
			return strings.Join(parts[i+1:], "/"), true
		case e == "..":
			cur, lex = filepath.Dir(cur), filepath.Dir(lex)
			continue
		}
		unsure = unsure || glob && wordHasGlob(e)
		next := filepath.Join(cur, e)
		lex = filepath.Join(lex, e)
		if !missing && !unsure {
			if r, err := evalLinks(next); err == nil {
				cur = r
				continue
			}
			if r := realPathHops(next, &hops); r != next {
				cur = r
				continue
			}
			missing = true
		}
		cur = next
	}
	return "", false
}

// unknownUpRaw is afterUnknownUp for the word w, read from cwd as
// guardPathsAt reads it.
func (v lineVars) unknownUpRaw(cl *call, w, home, cwd string, glob bool) (string, bool) {
	p := guardRawOn(cl, w, home, cwd)
	if !filepath.IsAbs(p) {
		if cwd == "" || cwd == lostDir {
			return "", false
		}
		p = cwd + string(filepath.Separator) + p
	}
	return v.afterUnknownUp(p, glob)
}

// unknownFolderRead says why a reader is refused the value val of its word
// w (recursive: it reads all of a folder), or "": a .. in val goes up from
// a folder komando's guard cannot know (afterUnknownUp), or val starts in one
// (unreadName: ~-, ~N, a zsh named folder), and the name after it is or
// holds a protected file or folder (lostRead).
func (v lineVars) unknownFolderRead(cl *call, w, val, home, cwd string, glob, recursive bool) string {
	rest, ok := v.unknownUpRaw(cl, val, home, cwd, glob)
	if t, after, _ := strings.Cut(val, "/"); !ok && unreadName(cl, val, v, home) && t != "~+" && t != "~0" && t != "~+0" {
		rest, ok = after, true
	}
	if ok && lostRead(cl, rest, home, recursive) {
		return unmark(w) + " names a file in a folder komando's guard cannot know before the line runs (after a .. that follows a part the line can make or change, or a folder of the shell's folder stack or one zsh names), and it may be komando's data, a key or a login folder; read it by its full path"
	}
	return ""
}
