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
// cloud, cluster, git and secret tools; what runs at the next login (shell
// start files, LaunchAgents, systemd user units: one that runs komando
// without the agent's variables would pass every stop for agents); and the
// AI agents' own folders, where komando's guard hooks live.
var writeProtectedDirs = []string{
	".ssh", ".aws", ".config/gcloud", ".azure", ".kube", ".docker", ".gnupg", ".password-store", "Library/Keychains",
	".gitconfig", ".config/git", ".netrc", ".config/gh", ".git-credentials",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile",
	"Library/LaunchAgents", ".config/systemd/user", ".config/autostart",
	".claude", ".codex", ".gemini", ".cursor", ".agents",
}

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
	p := guardPathAt(cl, w, home, cwd)
	if !filepath.IsAbs(p) {
		return false
	}
	if holdsProtected(cl, p, home) || guardSelfWhy(p) != "" {
		return true
	}
	places := append(protectedPlaces(cl, home), runPlaces(home)...)
	for _, pl := range append(linkedPlaces(home), homePlaces(home, slices.Sorted(maps.Keys(hookSettingFiles))...)...) {
		places = append(places, pl.forms()...)
	}
	for _, f := range secretHomeFiles(cl, home) {
		places = append(places, f.place.forms()...)
	}
	for _, d := range places {
		if pathIn(p, d) || caseFoldFS && pathIn(foldCase(p), foldCase(d)) {
			return true
		}
	}
	return false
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
