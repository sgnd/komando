package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/vault"
)

// Secrets komando never shows an AI agent, though it can use them
// (docs/features/safety.md):
//   - output shows [hidden] or [credential:NAME] instead of the value;
//   - text holding those markers is refused by copy and by exec --script and
//     --stdin-file; exec does not read the words typed after -- (the row that
//     would stop a printf or sed that writes one is still open);
//   - files that are secrets by name (.env, private keys, ...) are not
//     copied to this computer for an agent without a person's yes.

func hiddenValueErr() error {
	return out.Errf(out.ExitUsage, "HIDDEN_VALUE",
		"change only the lines you need on the server with `komando host ssh exec`, and never send [hidden] back; a person puts a secret into a file",
		"the text holds a value komando hid ([hidden] or [credential:NAME]); writing it would destroy the real value")
}

// hiddenScanMax: larger files (archives, images) are not read for markers.
const hiddenScanMax = 16 << 20

// hiddenInLocal refuses to upload a local file, or a folder's files, that
// holds a value komando hid: it is a masked copy (saved from a read), and
// sending it would put [hidden] where the real value is.
func hiddenInLocal(p string) error {
	return filepath.WalkDir(p, func(f string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil // the upload itself reports what it cannot read
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > hiddenScanMax {
			return nil
		}
		b, err := os.ReadFile(f)
		if err == nil && out.HasHidden(string(b)) {
			return out.Errf(out.ExitUsage, "HIDDEN_VALUE",
				"change only the lines you need on the server with `komando host ssh exec`, and never send [hidden] back; a person puts a secret into a file",
				"%s holds a value komando hid ([hidden] or [credential:NAME]); uploading it would destroy the real value", f)
		}
		return nil
	})
}

// hiddenInInput refuses input that holds a value komando hid (exec
// --stdin-file, a script): it is a masked copy, and a command that writes
// it out (cat > /etc/redis.conf) would put [hidden] where the real value is.
func hiddenInInput(cl *call, what string, b []byte) error {
	secretInBody(cl, what, b)
	if len(b) > hiddenScanMax || !out.HasHidden(string(b)) {
		return nil
	}
	return out.Errf(out.ExitUsage, "HIDDEN_VALUE",
		"change only the lines you need on the server with `komando host ssh exec`, and never send [hidden] back; a person puts a secret into a file",
		"%s holds a value komando hid ([hidden] or [credential:NAME]); sending it would put that marker where the real value is", what)
}

// hiddenPattern turns text with [hidden] in it into a regexp in which each
// [hidden] matches one value, as out.MaskSecrets cut it.
func hiddenPattern(s string) string {
	parts := strings.Split(s, out.Hidden)
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return strings.Join(parts, `[^\s"'\\,;&}]+`)
}

// dotSecretNames are the dot files sensitiveName counts by name; a home
// folder's own (~/.netrc) are checked where they really are too
// (secretPath).
var dotSecretNames = []string{".env", ".pgpass", ".my.cnf", ".netrc", ".git-credentials", ".htpasswd", ".npmrc", ".pypirc"}

// sensitiveName reports whether a file is a secret by its name: env files,
// private keys, certificates' keys, password and credential stores.
func sensitiveName(p string) bool {
	b := foldCase(path.Base(strings.ReplaceAll(p, `\`, "/")))
	if slices.Contains(dotSecretNames, b) {
		return true
	}
	switch b {
	case "credentials", "credentials.json", "credentials.yml", "credentials.yaml", "master.key",
		"shadow", "gshadow", "shadow-", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
		"secrets.yml", "secrets.yaml", "secrets.json", "secret.yml", "secret.yaml", "vault.key", "vault.json", "wp-config.php":
		return true
	}
	if strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".env") {
		for _, safe := range []string{".example", ".sample", ".template", ".dist", ".defaults"} {
			if strings.HasSuffix(b, safe) {
				return false
			}
		}
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn"} {
		if strings.HasSuffix(b, ext) && len(b) > len(ext) { // "site.key", not a bare ".key" (a jq filter)
			return true
		}
	}
	return false
}

// sensitiveGlobs are the sensitiveName files as sync --exclude patterns.
var sensitiveGlobs = []string{".env", ".env.*", "*.env", ".pgpass", ".my.cnf", ".netrc", ".git-credentials", ".htpasswd", ".npmrc", ".pypirc",
	"credentials", "credentials.*", "master.key", "shadow", "gshadow", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_*_sk",
	"secrets.*", "secret.y*ml", "wp-config.php", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", "*.ovpn"}

// guardSensitiveCopy stops an AI agent from copying a file that is a secret
// by name to this computer, where it could read it in full. --reveal, which
// a person allows on the screen, lets it through.
func guardSensitiveCopy(cl *call, remotePath string) error {
	if !cl.isAgent() || !sensitiveName(remotePath) || cl.revealOK() {
		return nil
	}
	return out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
		revealHint(cl, "read it with `komando host ssh exec TARGET --read-only -- cat PATH` instead (passwords, keys and tokens show as [hidden]); if the user wants the real file on this computer, run it again with --reveal"),
		"%s holds secrets; komando does not copy it to this computer for an AI agent", remotePath)
}

// komandoData is secretPath's reason for komando's own folder.
const komandoData = "komando's own data (vault, keys, inventory, audit log)"

// localSecret says why a file on this computer is off limits to an AI
// agent, as the agent guard sees it (guard.go), or "". The path is read at
// every place a command can reach by it (localPlaces: a .. after a link
// goes up from where the link leads), and its links are followed, so a
// link to ~/.komando counts too. Of several reasons the one fewest flags
// clear counts (worseWhy): notes.env is a secret by its name, and komando's
// own data when it leads to ~/.komando.
func localSecret(cl *call, p string) string {
	if p == "" {
		return ""
	}
	why := ""
	for _, q := range localPlaces(p) {
		for _, home := range guardHomes() {
			why = worseWhy(why, secretPath(cl, q, home))
			if real := realPath(q); real != q {
				why = worseWhy(why, secretPath(cl, real, home))
			}
			why = worseWhy(why, hardLinkSecret(cl, q, home))
		}
	}
	return why
}

// worseWhy is the reason of a and b that fewer flags clear: komando's own
// data, a process's environment and a file komando cannot compare, which
// none clears; then any other; then a file secret only by its name, which
// --reveal and a file: reference let through. "" is no reason.
func worseWhy(a, b string) string {
	rank := func(w string) int {
		switch {
		case w == "":
			return 5
		case w == komandoData:
			return 0
		case w == procEnv:
			return 1
		case whyIs(w, linkUnknown):
			return 2
		case whyIs(w, secretFileWhy):
			return 4
		}
		return 3
	}
	if rank(b) < rank(a) {
		return b
	}
	return a
}

// procEnv is secretPath's reason for /proc/PID/environ.
const procEnv = "the environment of a process (it holds tokens and passwords)"

// hardLinkSecret says why a file with more than one name is off limits
// when one of its other names is a protected file (`ln ~/.komando/state.json
// notes.txt` makes notes.txt the same file), or "". Following links does
// not see a hard link, so the files in the protected folders are compared;
// only files with more than one name are looked up. When komando cannot
// read how many names the file has or which file it is, or the walk could
// not see every protected file, it cannot say the file is not one of
// them: linkUnknown, with what stopped it.
func hardLinkSecret(cl *call, p, home string) string {
	fi := statOf(p)
	if fi == nil || !fi.Mode().IsRegular() {
		return ""
	}
	n, err := namesOf(p, fi)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ""
	case err != nil:
		return linkUnknownWhy(err)
	case n < 2:
		return ""
	}
	id, err := identityOf(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ""
	case err != nil:
		return linkUnknownWhy(err)
	}
	var unknown error
	for _, f := range protectedFilesOf(cl, home) {
		if f.err != nil {
			// a hard link cannot cross devices: only a file on the
			// device of what the walk did not see may be one of those
			if unknown == nil && (f.anyDevice || f.id.vol == id.vol) {
				unknown = f.err
			}
			continue
		}
		if f.id != id {
			continue
		}
		if why := secretPath(cl, f.path, home); why != "" {
			return why
		}
	}
	if unknown != nil {
		return linkUnknownWhy(unknown)
	}
	return ""
}

// linkUnknown is hardLinkSecret's reason for a file with more than one
// name that komando cannot compare with the files it protects. It may be
// komando's own data, so no flag clears it.
const linkUnknown = "a file with more than one name that komando cannot compare with the files it protects"

// linkUnknownWhy is linkUnknown with what stopped the comparison; whyIs
// reads it as linkUnknown.
func linkUnknownWhy(err error) string { return linkUnknown + ": " + err.Error() }

// fileKey is a file's identity (fileIdentity): two paths with the same
// key are one file.
type fileKey struct {
	vol uint64
	id  [16]byte
}

// namesOf and identityOf are fileLinks and fileIdentity, each counted as
// a read of the system; a test puts a failing one in their place.
var (
	namesOf    = fileLinks
	identityOf = func(p string) (fileKey, error) { countRead(); return fileIdentity(p) }
)

// folderClosed is closedToThisUser; a test puts another answer in its
// place, as no test can make a folder of another user.
var folderClosed = closedToThisUser

// protectedWalkLimit is how many entries the walk of the protected
// folders reads at most.
var protectedWalkLimit = 20000

// protectedFile is a file in a protected folder with its identity, or the
// error that kept it from being read; secretPath decides only for the one
// that is the file asked about, as it is slow for thousands.
type protectedFile struct {
	path string
	id   fileKey
	err  error
	// anyDevice: with an error, the device of what was not seen is not
	// known (id.vol holds it otherwise)
	anyDevice bool
}

// walkSkipped are caches in the protected folders that grow without
// bound and hold no secret: the walk does not compare their files (a hard
// link to one is no secret), so they neither fill the walk's limit nor
// cost an open each. They stay protected by path. Exact names under the
// home, never a pattern; each reason is the tool's own source. Not here on
// purpose: ~/.kube/cache itself (kubelogin keeps OIDC tokens in
// cache/oidc-login, Azure kubelogin in cache/kubelogin), ~/.kube/cache/http
// (httpcache stores each response with its headers, and the request's
// value of every header the response names in Vary: a server or proxy
// that varies on Authorization or Cookie puts the token there), ~/.azure/cliextensions
// (each extension is third-party code that pip installs there with
// --target; nothing shows none keeps a token in its folder),
// ~/.config/gcloud/virtenv (gcloud documents nothing about it), the AWS SSO
// and CLI caches (tokens), gcloud's logs (--log-http writes tokens) and
// ~/.docker/contexts (TLS keys).
var walkSkipped = []string{
	// docker/buildx localstate/localstate.go: one JSON State per build,
	// {Target, LocalPath, DockerfilePath, GroupRef}, and StateGroup
	// {Targets, Refs}: names and paths, no registry auth
	".docker/buildx/refs",
	// docker/buildx store/store.go UpdateLastActivity: one file per
	// builder holding the time it was last used (RFC 3339)
	".docker/buildx/activity",
	// kubernetes/cli-runtime genericclioptions/config_flags.go and client-go
	// discovery/cached/disk: the API groups and resources of each server
	".kube/cache/discovery",
}

// protectedFiles keeps the files of the protected folders for
// hardLinkSecret, for each home and its folders, for the process: a folder
// upload can ask for many files, and the homes of guardHomes take turns.
// Each file's identity is read once (on Windows it opens the file).
var protectedFiles struct {
	sync.Mutex
	byKey map[string][]protectedFile
}

// clearProtectedFiles forgets the kept files.
func clearProtectedFiles() {
	protectedFiles.Lock()
	protectedFiles.byKey = nil
	protectedFiles.Unlock()
}

func protectedFilesOf(cl *call, home string) []protectedFile {
	dirs := protectedPlaces(cl, home)
	key := home + "\x00" + strings.Join(dirs, "\x00")
	protectedFiles.Lock()
	defer protectedFiles.Unlock()
	if files, ok := protectedFiles.byKey[key]; ok {
		return files
	}
	files := walkProtected(home, dirs)
	if len(protectedFiles.byKey) >= 16 { // homes of tests, not of one run
		protectedFiles.byKey = nil
	}
	if protectedFiles.byKey == nil {
		protectedFiles.byKey = map[string][]protectedFile{}
	}
	protectedFiles.byKey[key] = files
	return files
}

// deviceOf is the device (the volume on Windows) the folder or file p is
// on, read as its identity is; false when it cannot be read.
func deviceOf(p string) (uint64, bool) {
	k, err := identityOf(p)
	return k.vol, err == nil
}

// walkProtected lists the files in dirs (the protected folders of home)
// with their identities, by the names they have there. A link to a file
// counts as that file, and a link to a folder (a junction on Windows) is
// walked as one more folder, once, with its names under the link: a hard
// link to ~/dotfiles/ssh/id is ~/.ssh/id when ~/.ssh/id or ~/.ssh itself is
// a link to it. A folder link to the home, to a folder above it, or to a
// folder that holds a protected folder is not followed: those are walked
// on their own, and the rest of it is no protected place. The caches of
// walkSkipped are left out.
//
// What the walk cannot see is a protectedFile with an error and the
// device it is on: a folder it cannot list, a link it cannot follow, and
// the rest once it has read protectedWalkLimit entries. A folder that
// belongs to another user and gives this user no right to search it is
// not such a gap: this user could not name a file in it, so could not
// have linked one. Accepted: a hard link that was made before another
// user (root, after `sudo docker login`) took the folder over, to a file
// this user can still read; it needs that order on purpose. A folder or
// link that is not there holds nothing.
func walkProtected(home string, dirs []string) []protectedFile {
	w := &protectedWalk{skip: map[string]bool{}, bounds: []string{realPath(home)}, walked: map[fileKey]bool{}, roots: slices.Clone(dirs), entries: map[string]int{}}
	for _, c := range walkSkipped {
		c = filepath.Join(home, filepath.FromSlash(c))
		w.skip[c], w.skip[realPath(c)] = true, true
	}
	for _, d := range dirs {
		w.bounds = append(w.bounds, realPath(d))
	}
	for w.i = 0; w.i < len(w.roots) && !w.full; w.i++ {
		w.walkRoot(w.roots[w.i])
	}
	return w.files
}

// protectedWalk is the state of walkProtected.
type protectedWalk struct {
	files   []protectedFile
	skip    map[string]bool // walkSkipped, by name and where it really is
	bounds  []string        // no folder link is followed to these or above one
	walked  map[fileKey]bool
	roots   []string       // the protected folders, then folders links lead to
	i       int            // the root being walked
	entries map[string]int // entries of each folder, for the limit's message
	seen    int
	full    bool
}

// gap notes what the walk could not see, on device dev (any device).
func (w *protectedWalk) gap(q string, dev uint64, anyDevice bool, err error) {
	w.files = append(w.files, protectedFile{path: q, id: fileKey{vol: dev}, err: err, anyDevice: anyDevice})
}

// unseen is gap for q, which could not be listed or followed.
func (w *protectedWalk) unseen(q, how string, dev uint64, anyDevice bool, err error) {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	w.gap(q, dev, anyDevice, fmt.Errorf("%s could not be %s (%v)", q, how, err))
}

// followed: the folder link q leads below the bounds.
func (w *protectedWalk) followed(q string) bool {
	r := realPath(q)
	for _, b := range w.bounds {
		if pathIn(b, r) || caseFoldFS && pathIn(foldCase(b), foldCase(r)) {
			return false
		}
	}
	return true
}

// walkRoot walks the protected folder d, once per folder identity.
func (w *protectedWalk) walkRoot(d string) {
	root, err := identityOf(d)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		w.unseen(d, "listed", 0, true, err)
		return
	case w.walked[root]:
		return
	}
	w.walked[root] = true
	// the separator at the end makes the walk follow d when it is a link
	_ = filepath.WalkDir(d+string(filepath.Separator), func(q string, e fs.DirEntry, err error) error {
		q = filepath.Clean(q)
		switch {
		case err != nil:
			w.listingFailed(q, err)
			return nil
		case w.skip[q] && e.IsDir():
			return filepath.SkipDir
		case w.skip[q]:
			return nil
		}
		w.entries[filepath.Dir(q)]++
		if w.seen++; w.seen > protectedWalkLimit {
			w.limitReached(q, root.vol)
			return filepath.SkipAll
		}
		w.entry(q, e)
		return nil
	})
}

// listingFailed notes the folder q the walk could not list, unless it is
// not there or belongs to another user who gives this user no right to
// search it (closedToThisUser).
func (w *protectedWalk) listingFailed(q string, err error) {
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if errors.Is(err, fs.ErrPermission) {
		// owner and search right of the folder the listing failed on:
		// where the link leads, as the listing and access(2) follow it. A
		// planted link cannot make a folder look closed that this user
		// could search: the answer is the target's own owner and right
		countRead()
		if fi, serr := os.Stat(q); serr == nil && folderClosed(q, fi) {
			return
		}
	}
	dev, ok := deviceOf(q)
	w.unseen(q, "listed", dev, !ok, err)
}

// limitReached notes what is left once the walk read protectedWalkLimit
// entries: the rest of this folder (on its device and the root's: a mount
// inside it is not known) and the folders not walked yet, each on its own
// device; the message names the folder with the most entries.
func (w *protectedWalk) limitReached(q string, rootDev uint64) {
	w.full = true
	biggest := q
	for f, n := range w.entries {
		if n > w.entries[biggest] || n == w.entries[biggest] && f < biggest {
			biggest = f
		}
	}
	limit := fmt.Errorf("the protected folders hold more than %d entries, most of them in %s; the user can clear that folder", protectedWalkLimit, biggest)
	w.gap(q, rootDev, false, limit)
	if dev, ok := deviceOf(filepath.Dir(q)); !ok {
		w.gap(q, 0, true, limit)
	} else if dev != rootDev {
		w.gap(q, dev, false, limit)
	}
	for _, r := range w.roots[w.i+1:] {
		if k, err := identityOf(r); err == nil {
			w.gap(r, k.vol, false, limit)
		} else if !errors.Is(err, fs.ErrNotExist) {
			w.gap(r, 0, true, limit)
		}
	}
}

// entry adds the file q to the list: a link to a file as that file, a link
// to a folder as one more root (below the bounds).
func (w *protectedWalk) entry(q string, e fs.DirEntry) {
	t := e.Type()
	if t.IsDir() {
		return
	}
	if !t.IsRegular() { // a link, a junction or another kind of entry
		countRead()
		fi, err := os.Stat(q)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return
		case err != nil:
			// where it leads is not known, nor its device
			w.unseen(q, "followed", 0, true, err)
			return
		case fi.IsDir():
			if w.followed(q) {
				w.roots = append(w.roots, q)
			}
			return
		case !fi.Mode().IsRegular():
			return
		}
	}
	id, err := identityOf(q)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		dev, ok := deviceOf(filepath.Dir(q))
		w.files = append(w.files, protectedFile{path: q, id: fileKey{vol: dev}, err: err, anyDevice: !ok})
	default:
		w.files = append(w.files, protectedFile{path: q, id: id})
	}
}

// guardLocalRead stops komando from reading a secret file on this computer
// for an AI agent: what komando reads it sends to a server (--stdin-file,
// script FILE, uploads, db --file, cluster -f), and a
// server can send it back where masking does not see it (base64 of a key).
// The guard keeps the agent's own tools from the same files, so komando
// must not be the way around it. A person allows a project secret (.env,
// a TLS key) with --reveal; komando's own data never goes.
func guardLocalRead(cl *call, p string) error {
	if p == "" || p == "-" || !cl.isAgent() {
		return nil
	}
	why := localSecret(cl, p)
	switch {
	case why == "":
		return nil
	case why == komandoData:
		return out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
			"komando never reads its own folder for an AI agent; use komando commands (`komando list`, `komando credential list`), or ask the user to run this in their own terminal",
			"%s is %s", p, why).NoFlag()
	case why == procEnv:
		return out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
			"ask the user for the one value you need",
			"%s is %s; komando does not read it for an AI agent", p, why).NoFlag()
	case whyIs(why, linkUnknown):
		return out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
			"ask the user to run this in their own terminal; when a protected folder could not be listed or holds too many entries, the user can make it readable or clear its caches",
			"%s is %s; komando does not read it for an AI agent", p, why).NoFlag()
	case cl.revealOK():
		return nil
	}
	return out.Errf(out.ExitPolicy, "SENSITIVE_FILE", revealHint(cl, "if the user wants komando to send this file, run it again with --reveal; komando asks the user in a window on their screen"),
		"%s is %s; komando does not read it for an AI agent", p, why)
}

// revealHint is h, or under --dry-run, why --reveal does not count there.
func revealHint(cl *call, h string) string {
	if cl.dryRun() && cl.reveal() {
		return "a dry run never asks the user, so --reveal does not count under --dry-run; run it without --dry-run and komando asks the user in a window"
	}
	return h
}

// readLocalFile reads a file on this computer for a command, after
// guardLocalRead. Every command that reads a path given to it uses it.
func readLocalFile(cl *call, p string) ([]byte, error) {
	if err := guardLocalRead(cl, p); err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// readImportFile reads a file an import takes secrets from (kubeconfig,
// .pgpass, ~/.docker/config.json, .env): they go into komando's vault, whose
// values komando never shows an AI agent, so the agent may point komando at
// them, as with `credential key add --file` and `vpn add --config`.
// komando's own data and process environments still never go.
func readImportFile(cl *call, p string) ([]byte, error) {
	if p == "-" {
		return readAllStdin(cl)
	}
	if cl.isAgent() {
		if why := localSecret(cl, p); why == komandoData || why == procEnv || whyIs(why, linkUnknown) {
			return nil, out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
				"komando does not import its own folder or a process environment for an AI agent; ask the user to run this in their own terminal",
				"%s is %s", p, why).NoFlag()
		}
	}
	return os.ReadFile(p)
}

// readKubeRefFile reads a file a kubeconfig names (client key and
// certificate, CA, token file) as readImportFile does. For an AI agent it
// may not come from a credential store other than ~/.kube, nor be an SSH
// private key: import keeps it in the vault, so a key the agent may not
// read would end up in komando's hands without the user (C113).
func readKubeRefFile(cl *call, p string) ([]byte, error) {
	if cl.isAgent() && p != "-" {
		if why := kubeRefSecret(cl, p); why != "" {
			return nil, out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
				"a kubeconfig's keys belong in ~/.kube or next to it; ask the user to run the import in their own terminal",
				"the kubeconfig names %s, which is %s; komando does not copy it into the vault for an AI agent", p, why).NoFlag()
		}
	}
	return readImportFile(cl, p)
}

// kubeRefSecret decides by the file a path reaches (at every place
// localPlaces names, links followed, hard links compared): an SSH private
// key, or a credential store other than ~/.kube, is refused; "" otherwise.
func kubeRefSecret(cl *call, p string) string {
	for _, q := range localPlaces(p) {
		real := realPath(q)
		for _, home := range guardHomes() {
			for _, why := range []string{secretPath(cl, real, home), hardLinkSecret(cl, real, home), secretPath(cl, q, home)} {
				switch {
				case why == komandoData || why == procEnv || whyIs(why, linkUnknown) || whyIs(why, privateKeyWhy):
					return why
				case whyIs(why, credentialStoreWhy) && !inKubeDir(real, home):
					return why
				}
			}
		}
	}
	return ""
}

// inKubeDir: p is in home's ~/.kube, or where it really is (a link to
// ~/dotfiles/kube), compared without ASCII case where the file system
// ignores it (~/.KUBE/config on macOS). It lets a credential
// store through, so only ASCII is folded: a lookalike such as the Kelvin
// sign (~/.\u212Aube) is not let through.
func inKubeDir(p, home string) bool {
	for _, d := range []string{filepath.Join(realPath(home), ".kube"), filepath.Join(home, ".kube"), realPath(filepath.Join(home, ".kube"))} {
		if caseFoldFS {
			// byte for byte after lowering ASCII: filepath.Rel (pathIn) folds
			// Unicode on Windows, which turns the Kelvin sign into k again
			lp, ld := asciiLower(filepath.Clean(p)), asciiLower(filepath.Clean(d))
			if lp == ld || strings.HasPrefix(lp, ld+string(filepath.Separator)) {
				return true
			}
		} else if pathIn(p, d) {
			return true
		}
	}
	return false
}

// asciiLower lowers A to Z only; strings.ToLower also turns the Kelvin
// sign into k.
func asciiLower(p string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, p)
}

// skipLocalSecret reports whether a folder upload leaves a file out for an
// AI agent, as folder downloads do; meta.skipped lists it.
func skipLocalSecret(cl *call, p string) bool {
	if guardLocalRead(cl, p) == nil {
		return false
	}
	cl.out.Skip(out.Skipped{Name: p, Kind: "file", Reason: "holds secrets; an AI agent needs --reveal, which the user allows, to send it"})
	return true
}

// unlockVar reports whether name opens a secret store komando reads: its
// vault (KOMANDO_VAULT_PASS) or one of vault.UnlockVars (KeePass,
// Bitwarden, 1Password Connect, HashiCorp Vault / OpenBao). One list, the
// one TakeUnlockEnv takes out of the environment.
func unlockVar(name string) bool {
	return name == "KOMANDO_VAULT_PASS" || slices.Contains(vault.UnlockVars, name)
}

// refGuard is vault.RefGuard for one call (call_hooks.go, where a credential:
// reference never reads a secret komando keeps for itself, the approval
// code's key, for anyone). An AI agent cannot point a file: or env:
// reference (a password komando
// sends to a server) at komando's own data, a private key, a credential
// store or the password of a secret store. Files that are secret only by
// name stay allowed: VPN configs, key and password files are what a person
// points file: references at, and a reference is read on every connection,
// long after the person set it. Other variables stay allowed too: an agent
// can read those in its own shell anyway, and the place a reference goes
// to needs a person's yes (guardSends).
func refGuard(cl *call, kind, name string) error {
	if !cl.isAgent() {
		return nil
	}
	switch kind {
	case "file":
		if why := localSecret(cl, name); why != "" && !whyIs(why, secretFileWhy) {
			return out.Errf(out.ExitPolicy, "SENSITIVE_FILE", "store the password in komando's vault and use credential:NAME; the user sets it up in their own terminal",
				"the reference file:%s points at %s; komando does not send it for an AI agent", name, why).NoFlag()
		}
	case "env":
		if unlockVar(name) {
			return out.Errf(out.ExitPolicy, "SENSITIVE_FILE", "use credential:NAME; the user sets it up in their own terminal",
				"the reference env:%s is the password of a secret store; komando does not send it for an AI agent", name).NoFlag()
		}
	}
	return nil
}

// isSensitive reports whether err is guardLocalRead's refusal.
func isSensitive(err error) bool {
	var e *out.Error
	return errors.As(err, &e) && e.Code == "SENSITIVE_FILE"
}

// credentialFileGuard is cloud.CheckLocalFile: what names a file whose
// contents a cloud login sends to its sign-in address. An AI agent sets
// the variable on its own command line, so for an agent's call the file
// may be none the agent guard keeps from the agent: komando's own data, a
// private key, a credential store, or a file that holds secrets by its
// name (.env, *.pem). A file: reference may name the last kind because a
// person allows where a reference goes; nobody allows this.
func credentialFileGuard(what, path string) error {
	for _, cl := range runningCalls() {
		if !cl.isAgent() {
			continue
		}
		if why := localSecret(cl, path); why != "" {
			return out.Errf(out.ExitPolicy, "NEEDS_PERSON", "the user sets up this cloud login in their own terminal; an AI agent's command does not choose the file",
				"%s names %s, which is %s; komando does not send it for an AI agent", what, path, why).NoFlag()
		}
	}
	return nil
}

// policyStop reports whether err is one of komando's own stops (exit 6:
// SENSITIVE_FILE, NEEDS_PERSON ...), which a caller passes on as it is,
// not as a failed login.
func policyStop(err error) bool {
	var e *out.Error
	return errors.As(err, &e) && e.Exit == out.ExitPolicy
}

// variableRefusal refuses a dump (listsVariables) and a mapfile callback
// (mapfileCallback), read in args and in margs, where an output keeps its mark.
func variableRefusal(base string, args, margs []string) guardDecision {
	switch {
	case listsVariables(base, args) || listsVariables(base, margs):
		return dumpRefusal()
	case (base == "mapfile" || base == "readarray") && (mapfileCallback(args) || mapfileCallback(margs)):
		return deny("the callback of %s (-C) is shell code komando's guard does not read; read the lines first (`%s -t NAME < FILE`), then loop over them", base, base)
	}
	return allow()
}

// mapfileCallback says whether mapfile or readarray args give a callback
// (-C, -CCODE, C in a cluster, or a word that expands): code the guard does not read.
func mapfileCallback(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.ContainsAny(a, "$`"+unknownOutput) {
			return true // a word the shell expands can hold -C
		}
		for i := 1; strings.HasPrefix(a, "-") && i < len(a); i++ {
			if a[i] == 'C' {
				return true
			}
			if strings.IndexByte("dnOsuc", a[i]) >= 0 {
				break // the rest of the word is this option's value
			}
		}
	}
	return false
}
