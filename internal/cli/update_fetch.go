package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/releasesig"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/transport"
	"github.com/sgnd/komando/internal/version"
)

// releaseSite is where komando's releases are published (install.sh uses
// the same place). Tests point it at a local server.
var releaseSite = "https://github.com/sgnd/komando"

// retryWait is the pause before a failed request is tried again (twice
// that before the third try). Tests make it short.
var retryWait = 2 * time.Second

const (
	maxArchive   = 256 << 20 // a release archive is about 20 MB
	maxChecksums = 1 << 20
	maxBinary    = 512 << 20
)

// newestRelease reads the newest release's tag from where GitHub sends
// /releases/latest (a redirect to /releases/tag/vX.Y.Z), which needs no
// API token and has no rate limit.
func newestRelease(cl *call, ctx context.Context) (string, error) {
	c := updateClient()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := send(cl, ctx, c, http.MethodHead, releaseSite+"/releases/latest", "the newest release")
	if err != nil {
		return "", releaseErr(cl, err)
	}
	_ = resp.Body.Close()
	hint := "run it again later; the releases are at " + releaseSite + "/releases"
	loc, err := resp.Location()
	if err != nil {
		return "", out.Errf(out.ExitConnect, "CONN_UNREACHABLE", hint,
			"cannot find the newest release (HTTP %d, no redirect)", resp.StatusCode)
	}
	tag, _ := url.PathUnescape(path.Base(loc.Path))
	if !strings.Contains(loc.Path, "/releases/tag/") || !isReleaseTag(tag) {
		return "", out.Errf(out.ExitConnect, "CONN_UNREACHABLE", hint,
			"cannot find the newest release (it points to %s)", loc.Redacted())
	}
	if !asRoot() { // root's update leaves a person's ~/.komando alone (leavesHome)
		keepNewest(tag, time.Now()) // for the notice and version's newest
	}
	return tag, nil
}

func updateClient() *http.Client {
	t := transport.HTTP()
	t.Proxy = transport.Proxy() // a person's HTTPS_PROXY
	c := transport.Client(t, 0)
	c.CheckRedirect = httpsOnlyRedirect
	return c
}

// httpsOnlyRedirect follows a redirect only when it stays on HTTPS, so a
// release download (GitHub sends it on to its CDN) can never be pulled over
// plain HTTP, and keeps net/http's usual limit of ten hops.
func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to %s://%s (komando update downloads over HTTPS only)", req.URL.Scheme, req.URL.Host)
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// send sends one request, and again (up to three tries) when the network
// fails on the way or the server answers 5xx: GitHub's downloads do that
// now and then (HTTP 504). what names the file in the note on stderr.
func send(cl *call, ctx context.Context, c *http.Client, method, u, what string) (*http.Response, error) {
	for try := 1; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "komando/"+version.Version)
		resp, err := c.Do(req)
		failed := err != nil && ctx.Err() == nil || err == nil && resp.StatusCode >= 500
		if !failed || try == 3 {
			return resp, err
		}
		why := ""
		if err != nil {
			why = out.HideRedirectText(flatText(err.Error())) // this note goes to stderr as it is
		} else {
			why = "HTTP " + strconv.Itoa(resp.StatusCode)
			_ = resp.Body.Close()
		}
		wait := time.Duration(try) * retryWait
		if isTerminal(cl.out.Err) {
			fmt.Fprintf(cl.out.Err, "%s: %s; trying again in %s\n", what, why, wait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// releaseErr turns a failed request into komando's error. A timeout and
// Ctrl-C stay as they are: updateErr says them in words.
func releaseErr(cl *call, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	hint := "check this computer's internet connection (and HTTPS_PROXY), then run it again"
	if asRoot() && cl.getenv("HTTPS_PROXY") == "" && cl.getenv("https_proxy") == "" {
		hint = "check this computer's internet connection; behind a proxy, keep it for sudo: sudo --preserve-env=HTTPS_PROXY komando update"
	}
	return out.Errf(out.ExitConnect, "CONN_UNREACHABLE", hint, "cannot reach komando's releases: %s", flatText(err.Error()))
}

func flatText(s string) string { return strings.Join(strings.Fields(s), " ") }

// releaseSums is checksums.txt of release tag, once its signature shows
// that the komando project made it. It also shows that the release exists
// and has an archive for this computer.
func releaseSums(cl *call, ctx context.Context, tag string) ([]byte, error) {
	sums, err := fetch(cl, ctx, tag, "checksums.txt", maxChecksums, "")
	if err != nil {
		return nil, err
	}
	if err := checkSigned(cl, ctx, tag, sums); err != nil {
		return nil, err
	}
	if err := checkVersion(tag, sums); err != nil {
		return nil, err
	}
	if sumFor(sums, archiveName()) == "" {
		return nil, out.Errf(out.ExitNotFound, "VERSION_NOT_FOUND", "pick another version from "+releaseSite+"/releases",
			"komando %s has no download for %s", tag, platform())
	}
	return sums, nil
}

// checkSigned checks the release's signature of checksums.txt with the
// public keys built into komando (internal/releasesig). checksums.txt
// alone cannot show who made a release: whoever can replace the archives
// can replace it too.
func checkSigned(cl *call, ctx context.Context, tag string, sums []byte) error {
	sig, err := fetch(cl, ctx, tag, releasesig.File, releasesig.MaxSize, "")
	if err != nil {
		return err
	}
	err = releasesig.Verify(sums, sig)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, releasesig.ErrNotSigned):
		return unsignedErr(tag)
	case errors.Is(err, releasesig.ErrBadSignature):
		return out.Errf(out.ExitUsage, "RELEASE_SIGNATURE_INVALID", "do not install it another way, someone may have replaced the release's files: report it privately at "+releaseSite+"/security, and check again later with `komando update --dry-run`",
			"komando %s is not signed with the komando project's key; nothing was changed", tag)
	}
	// a komando built without the public key, or with a broken one
	return fmt.Errorf("cannot check komando %s: %w; nothing was changed", tag, err)
}

// checkVersion checks that the signed checksums.txt is the one of release
// tag (its version line, internal/releasesig): otherwise the signed files
// of an older release, put under a newer tag, would install as that one.
func checkVersion(tag string, sums []byte) error {
	err := releasesig.CheckVersion(sums, tag)
	if err == nil {
		return nil
	}
	hint := "do not install it another way, someone may have replaced the release's files: report it privately at " + releaseSite + "/security, and check again later with `komando update --dry-run`"
	if got, _, ok := releasesig.Version(sums); ok {
		return out.Errf(out.ExitUsage, "RELEASE_SIGNATURE_INVALID", hint,
			"the release under tag %s holds komando %s; nothing was changed", tag, got)
	}
	return out.Errf(out.ExitUsage, "RELEASE_SIGNATURE_INVALID", hint,
		"komando %s does not name its version, though every release after %s does; nothing was changed", tag, releasesig.Unversioned[len(releasesig.Unversioned)-1])
}

// lastUnsigned is the newest release made before releases were signed.
const lastUnsigned = "v0.13.0"

// unsignedErr refuses a release without a signature. An old release has
// none, and a person can still install it by hand; a newer one without a
// signature had it taken away.
func unsignedErr(tag string) error {
	if compareVersions(tag, lastUnsigned) <= 0 {
		return out.Errf(out.ExitNotFound, "RELEASE_SIGNATURE_NOT_FOUND",
			"releases up to "+strings.TrimPrefix(lastUnsigned, "v")+" have no signature: to go back to one anyway, use the install line with KOMANDO_VERSION="+tag+" ("+releaseSite+"#install); to stay on a signed release, run `komando update`",
			"komando %s has no signature, so komando cannot tell it comes from the komando project; nothing was changed", tag)
	}
	return out.Errf(out.ExitNotFound, "RELEASE_SIGNATURE_NOT_FOUND", "do not install it another way, someone may have replaced the release's files: report it privately at "+releaseSite+"/security, and check again later with `komando update --dry-run`",
		"komando %s has no signature, though every release after %s has one; nothing was changed", tag, lastUnsigned)
}

// archiveName is this computer's release archive: a .zip with komando.exe
// on Windows, a .tar.gz with komando elsewhere.
func archiveName() string {
	if runtime.GOOS == "windows" {
		return "komando_windows_" + runtime.GOARCH + ".zip"
	}
	return "komando_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
}

// fetch downloads one release file, up to max bytes. label, when set, shows
// progress on a terminal.
func fetch(cl *call, ctx context.Context, tag, name string, max int64, label string) ([]byte, error) {
	resp, err := send(cl, ctx, updateClient(), http.MethodGet, releaseSite+"/releases/download/"+tag+"/"+name, name)
	if err != nil {
		return nil, releaseErr(cl, err)
	}
	defer resp.Body.Close()
	bad := "report it at " + releaseSite + "/issues"
	switch {
	case resp.StatusCode == http.StatusNotFound && name == "checksums.txt":
		return nil, out.Errf(out.ExitNotFound, "VERSION_NOT_FOUND", "pick a version from "+releaseSite+"/releases",
			"there is no komando release %s", tag)
	case resp.StatusCode == http.StatusNotFound && name == releasesig.File:
		return nil, unsignedErr(tag)
	case resp.StatusCode == http.StatusNotFound:
		return nil, out.Errf(out.ExitNotFound, "VERSION_NOT_FOUND", "pick another version from "+releaseSite+"/releases",
			"komando %s has no %s", tag, name)
	case resp.StatusCode != http.StatusOK:
		return nil, out.Errf(out.ExitConnect, "CONN_UNREACHABLE", "GitHub did not answer as it should; run it again in a few minutes",
			"downloading %s failed: HTTP %d", name, resp.StatusCode)
	case resp.ContentLength > max:
		return nil, out.Errf(out.ExitError, "BAD_RELEASE", bad, "%s is %d bytes, more than komando accepts; nothing was changed", name, resp.ContentLength)
	}
	var body io.Reader = io.LimitReader(resp.Body, max+1)
	if label != "" && isTerminal(cl.out.Err) {
		p := &progress{cl: cl, label: label, total: resp.ContentLength}
		defer p.done()
		body = io.TeeReader(body, p)
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return nil, releaseErr(cl, err)
	}
	if int64(len(b)) > max {
		return nil, out.Errf(out.ExitError, "BAD_RELEASE", bad, "%s is more than %d bytes, more than komando accepts; nothing was changed", name, max)
	}
	return b, nil
}

// progress shows a download on stderr, at most a few times a second.
type progress struct {
	cl        *call // the call it works for
	label     string
	total, n  int64
	last      time.Time
	wroteLine bool
}

func (p *progress) Write(b []byte) (int, error) {
	p.n += int64(len(b))
	if time.Since(p.last) < 200*time.Millisecond && p.n != p.total {
		return len(b), nil
	}
	p.last = time.Now()
	mb := func(n int64) string { return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) }
	if p.total > 0 {
		fmt.Fprintf(p.cl.out.Err, "\r%s: %s of %s MB", p.label, mb(p.n), mb(p.total))
	} else {
		fmt.Fprintf(p.cl.out.Err, "\r%s: %s MB", p.label, mb(p.n))
	}
	p.wroteLine = true
	return len(b), nil
}

func (p *progress) done() {
	if p.wroteLine {
		fmt.Fprintln(p.cl.out.Err)
	}
}

// newest.json in the data folder is the newest release komando last heard
// of: a person at a terminal sees a line under the first line
// of `komando` alone when it is newer, and `version` gives it to an app as
// data.newest. It is its own small file, never the store: reading it opens
// no store and needs no key, and writing it does not move the stamp of
// `status --changed`.
//
// The setting update_notice in the store is the truth. newest.notice holds
// a copy of it (on or off) so the notice reads it without the store, and a
// missing or unreadable copy counts as off: no line, no newest, no check.
// Each file has one writer, so neither can put back an old value of the
// other: the check writes newest.json, and only config set and the repair
// write newest.notice. The repair runs at the end of every command that
// read or wrote the store and rewrites a copy that differs from what the
// store held (syncNotice); the command that makes the store writes it
// first. KOMANDO_UPDATE_NOTICE=off wins over both. Root never writes either
// file and never starts the check: it never writes into a person's data
// folder, and nothing here creates that folder.
type newestCache struct {
	Tag       string    `json:"tag,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"` // when the tag was last read from the release site
	TriedAt   time.Time `json:"tried_at,omitzero"`   // the last try, also one that failed: at most one a day
}

// newestMax is the most bytes newest.json may hold: a tag and two times.
const newestMax = 4 << 10

func newestPath() string     { return store.Path("newest.json") }
func newestLockPath() string { return store.Path("newest.lock") }
func noticePath() string     { return store.Path("newest.notice") }

// readSmallFile reads the regular file p of at most max bytes: false when
// it is missing, a link, a folder or larger.
func readSmallFile(p string, max int64) ([]byte, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, false
	}
	b, err := os.ReadFile(p)
	return b, err == nil
}

// readNewestFile reads newest.json as it is: false when it is missing, not
// a small regular file, or not JSON.
func readNewestFile() (newestCache, bool) {
	b, ok := readSmallFile(newestPath(), newestMax)
	if !ok {
		return newestCache{}, false
	}
	var c newestCache
	if json.Unmarshal(b, &c) != nil {
		return newestCache{}, false
	}
	return c, true
}

// readNotice reads the copy of update_notice: on is true for "on", false
// for "off"; ok is false when the copy is missing or holds anything else.
func readNotice() (on, ok bool) {
	b, ok := readSmallFile(noticePath(), 16)
	if !ok {
		return false, false
	}
	switch strings.TrimSpace(string(b)) {
	case "on":
		return true, true
	case "off":
		return false, true
	}
	return false, false
}

// noticeOffEnv says whether KOMANDO_UPDATE_NOTICE turns the notice off:
// off, 0 or false, as CI is read.
func noticeOffEnv(cl *call) bool {
	switch strings.ToLower(strings.TrimSpace(cl.getenv("KOMANDO_UPDATE_NOTICE"))) {
	case "off", "0", "false":
		return true
	}
	return false
}

// noticeOn is the cache when the notice is on: the variable does not turn
// it off and the copy of the setting says on. A missing or unreadable
// newest.json is an empty cache (nothing heard of yet).
func noticeOn(cl *call) (newestCache, bool) {
	if noticeOffEnv(cl) {
		return newestCache{}, false
	}
	if on, ok := readNotice(); !on || !ok {
		return newestCache{}, false
	}
	c, _ := readNewestFile()
	return c, true
}

// readNewest is the cached newest release, when the notice is on and the
// cache holds a release tag: anything else in the file (text, an escape
// sequence, a control character) is ignored and never printed.
func readNewest(cl *call) (newestCache, bool) {
	c, ok := noticeOn(cl)
	if !ok || !isReleaseTag(c.Tag) {
		return newestCache{}, false
	}
	return c, true
}

// newestIsNewer says whether tag is a release newer than this komando. A
// build from source is never told to update, and a pre-release counts only
// for a komando that is a pre-release itself.
func newestIsNewer(tag string) bool {
	if !isReleaseTag(version.Version) || !isReleaseTag(tag) {
		return false
	}
	if strings.Contains(tag, "-") && !strings.Contains(version.Version, "-") {
		return false
	}
	return compareVersions(tag, version.Version) > 0
}

// newerLine is the line under the first line of `komando` alone for a
// person, or "" when no newer release is known.
func newerLine(cl *call) string {
	c, ok := readNewest(cl)
	if !ok || !newestIsNewer(c.Tag) {
		return ""
	}
	return "A newer version is out: " + c.Tag + " (this is " + version.Version + "). Update with: komando update"
}

// versionNewest is data.newest of `komando version`.
type versionNewest struct {
	Tag       string    `json:"tag"`
	Newer     bool      `json:"newer"`
	CheckedAt time.Time `json:"checked_at"`
}

// versionData is `komando version` in JSON.
type versionData struct {
	Version string         `json:"version"`
	Home    string         `json:"home"`
	Newest  *versionNewest `json:"newest,omitempty"`
	// Features are what an app may use of this komando beyond its commands
	// and fields: sign_in_to_app, a VPN sign-in shown by the app
	// (vpn globalprotect start --sign-in-to-app, macOS);
	// sign_in_to_app_questions, the VPN server's questions answered by the
	// app (vpn KIND start --sign-in-to-app, macOS)
	Features []string `json:"features"`
}

// versionFeatures are the features this komando has here: the sign-in an
// app shows works only on macOS.
func versionFeatures() []string {
	if signInAppGOOS == "darwin" {
		return []string{"sign_in_to_app", "sign_in_to_app_questions"}
	}
	return []string{}
}

func versionAnswer(cl *call) versionData {
	d := versionData{Version: version.Version, Home: store.Home(), Features: versionFeatures()}
	if c, ok := readNewest(cl); ok {
		d.Newest = &versionNewest{Tag: c.Tag, Newer: newestIsNewer(c.Tag), CheckedAt: c.CheckedAt}
	}
	return d
}

// writeHomeFile writes b to the file p in the data folder by a rename,
// private to the user. It never creates the data folder and never writes
// as root.
func writeHomeFile(p string, b []byte) error {
	if asRoot() {
		return errors.New("root does not write into a person's data folder")
	}
	if fi, err := os.Stat(store.Home()); err != nil || !fi.IsDir() {
		return errors.New("no data folder") // a fresh computer: nothing to keep yet
	}
	tmp, err := os.CreateTemp(store.Home(), ".newest-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone after the rename; left only by a failure
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func writeNewestFile(c newestCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeHomeFile(newestPath(), b)
}

// keepNewest keeps tag, read now from the release site, when it is a
// release tag. It writes newest.json alone, never the copy of the setting.
func keepNewest(tag string, now time.Time) {
	if !isReleaseTag(tag) {
		return
	}
	c, _ := readNewestFile()
	c.Tag, c.CheckedAt, c.TriedAt = tag, now.UTC(), now.UTC()
	_ = writeNewestFile(c)
}

// setNotice writes the copy of update_notice, after the store took it.
func setNotice(on bool) error {
	v := "off\n"
	if on {
		v = "on\n"
	}
	return writeHomeFile(noticePath(), []byte(v))
}

// seenNotice is update_notice as this command last read it from the store
// or saved it, with the data folder it was in (store.Seen).
type seenNotice struct{ home, value string }

var lastSeenNotice atomic.Pointer[seenNotice]

func init() {
	// the hidden newest-check is komando's own plumbing, like login-holder:
	// no kind, so its tier is a change, and the ssh gate refuses it
	cmdKeys["newest-check"] = safetyKey{verb: "newest-check"}
	store.Seen = func(s store.Settings) {
		lastSeenNotice.Store(&seenNotice{home: store.Home(), value: s.UpdateNotice})
	}
}

// syncNotice repairs the copy of update_notice at the end of a command
// that read or wrote the store: when it is missing, unreadable or says
// another value than the command saw in the store, it is written again.
// Never as root and never in a dry run. The command's own reads tell it
// the setting (store.Seen), so a copy that agrees costs no store read.
//
// What a command saw may be old: a long command (exec, a tunnel, serve)
// read on, and config set turned it off since. So the copy is written only
// from the setting read again while the lock every write step takes first
// is held (store.SettingsLocked). config set writes its copy after its
// commit, so whichever comes last writes the newest value. serve runs
// commands side by side in one process and they share lastSeenNotice; one
// command may then try a repair another's read asked for, but what it
// writes is always the store's value at that moment.
func syncNotice(cl *call) {
	s := lastSeenNotice.Swap(nil)
	if s == nil || s.home != store.Home() || asRoot() || cl.dryRun() {
		return
	}
	if on, ok := readNotice(); ok && on == !strings.EqualFold(s.value, "off") {
		return
	}
	_ = store.SettingsLocked(func(st store.Settings) error {
		want := !strings.EqualFold(st.UpdateNotice, "off")
		if on, ok := readNotice(); ok && on == want {
			return nil
		}
		return setNotice(want)
	})
}

// newestCheckDue says whether the daily check may run now: the variable
// does not turn it off, and the last try is a day old, missing, or in the
// future (a clock set back).
func newestCheckDue(cl *call, c newestCache, now time.Time) bool {
	if noticeOffEnv(cl) {
		return false
	}
	return c.TriedAt.IsZero() || now.Sub(c.TriedAt) >= 24*time.Hour || c.TriedAt.After(now)
}

// newestCheckTimeout bounds the hidden check's one request.
const newestCheckTimeout = 5 * time.Second

// newestLockStale is when a lock a check left (a crash) no longer counts.
const newestLockStale = 10 * time.Minute

// newestCheckCmd is the hidden check of the newest release: one request,
// the answer kept in newest.json. It prints nothing and never fails: it
// runs detached, for nobody. Run by hand (no lock held), it honours the
// off switch and the daily limit too. It is komando's own plumbing: an AI
// agent, CI and root that run it get no request (the ssh gate refuses it
// for every key).
func newestCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "newest-check",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			c, ok := noticeOn(cl)
			if asRoot() || cl.isAgent() || ciRun(cl) || !ok {
				return nil
			}
			if _, err := os.Lstat(newestLockPath()); err != nil {
				// by hand: no parent claimed today's try
				if !newestCheckDue(cl, c, time.Now()) {
					return nil
				}
				c.TriedAt = time.Now().UTC()
				if writeNewestFile(c) != nil {
					return nil
				}
			}
			defer os.Remove(newestLockPath())
			ctx, cancel := context.WithTimeout(cmd.Context(), newestCheckTimeout)
			defer cancel()
			_, _ = newestRelease(cl, ctx) // keeps the tag it finds (keepNewest)
			return nil
		}),
	}
}

// newestCheckProgram is the program that runs the hidden check: this
// komando. Tests replace it.
var newestCheckProgram = os.Executable

// newestSpawn starts the hidden check detached. Tests replace it.
var newestSpawn = func(cl *call, self string) error {
	p := exec.Command(self, "newest-check")
	p.Dir = filepath.Dir(self)
	p.Env = cl.environ()
	p.SysProcAttr = detachAttr() // it outlives this command and its terminal
	if err := p.Start(); err != nil {
		return err
	}
	return p.Process.Release()
}

// startNewestCheck starts the daily check of the newest release in the
// background when it is due, and says whether it did. Never for an AI
// agent, CI or root, never with the notice off or its copy missing. Who
// may start it at all is the caller's: komando alone for a person at a
// terminal, and version for a person at a terminal or an app that asks
// (versionStartsCheck). The command goes on at once.
//
// Today's try is claimed first, by creating newest.lock exclusively (two
// commands at the same moment start one check) and writing the try time;
// when either cannot be written (a read-only data folder), nothing starts,
// so a folder komando cannot write never starts a check per command.
func startNewestCheck(cl *call) bool {
	if cl.isAgent() || ciRun(cl) || asRoot() {
		return false
	}
	c, ok := noticeOn(cl)
	now := time.Now()
	if !ok || !newestCheckDue(cl, c, now) {
		return false
	}
	if !claimNewestLock(now) {
		return false
	}
	c.TriedAt = now.UTC()
	self, err := newestCheckProgram()
	if err == nil {
		err = writeNewestFile(c)
	}
	if err == nil {
		err = newestSpawn(cl, self)
	}
	if err != nil {
		os.Remove(newestLockPath())
		return false
	}
	return true
}

// claimNewestLock creates newest.lock exclusively; a lock older than
// newestLockStale (a check that crashed) is taken over once.
func claimNewestLock(now time.Time) bool {
	for range 2 {
		f, err := os.OpenFile(newestLockPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f.Close() == nil
		}
		fi, serr := os.Lstat(newestLockPath())
		if !errors.Is(err, os.ErrExist) || serr != nil || now.Sub(fi.ModTime()) < newestLockStale {
			return false
		}
		os.Remove(newestLockPath())
	}
	return false
}

// versionStartsCheck says whether `komando version` may start the check:
// for a person reading text at a terminal, or for an app that shows
// data.newest and says so with KOMANDO_UPDATE_CHECK=1. A script, a pipe or
// cron reading JSON never starts it.
func versionStartsCheck(cl *call) bool {
	if cl.getenv("KOMANDO_UPDATE_CHECK") == "1" {
		return true
	}
	return cl.out.Format == "text" && promptable(cl, outputFlag(cl))
}
