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
// of (row C1218): a person at a terminal sees a line under the first line
// of `komando` alone when it is newer, and `version` gives it to an app as
// data.newest. It is its own small file, never the store: reading it opens
// no store and needs no key, and writing it does not move the stamp of
// `status --changed`. The notice's off switch is mirrored in it (Off), so
// that it is read without the store, and KOMANDO_UPDATE_NOTICE=off wins.
type newestCache struct {
	Tag       string    `json:"tag,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"` // when the tag was last read from the release site
	TriedAt   time.Time `json:"tried_at,omitzero"`   // the last try, also one that failed: at most one a day
	Off       bool      `json:"off,omitempty"`       // update_notice off
}

// newestMax is the most bytes newest.json may hold: a tag and two times.
const newestMax = 4 << 10

func newestPath() string { return store.Path("newest.json") }

// readNewestFile reads newest.json as it is: false when it is missing, not
// a small regular file, or not JSON.
func readNewestFile() (newestCache, bool) {
	fi, err := os.Lstat(newestPath())
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > newestMax {
		return newestCache{}, false
	}
	b, err := os.ReadFile(newestPath())
	if err != nil {
		return newestCache{}, false
	}
	var c newestCache
	if json.Unmarshal(b, &c) != nil {
		return newestCache{}, false
	}
	return c, true
}

// newestNoticeOff says whether the notice is off: by the environment, or
// by the setting as newest.json mirrors it.
func newestNoticeOff() bool {
	if os.Getenv("KOMANDO_UPDATE_NOTICE") == "off" {
		return true
	}
	c, ok := readNewestFile()
	return ok && c.Off
}

// readNewest is the cached newest release, when the notice is on and the
// cache holds a release tag: anything else in the file (text, an escape
// sequence, a control character) is ignored and never printed.
func readNewest() (newestCache, bool) {
	if os.Getenv("KOMANDO_UPDATE_NOTICE") == "off" {
		return newestCache{}, false
	}
	c, ok := readNewestFile()
	if !ok || c.Off || !isReleaseTag(c.Tag) {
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
func newerLine() string {
	c, ok := readNewest()
	if !ok || !newestIsNewer(c.Tag) {
		return ""
	}
	return "A newer komando is out: " + c.Tag + " (this is " + version.Version + "). Update with: komando update"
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
}

func versionAnswer() versionData {
	d := versionData{Version: version.Version, Home: store.Home()}
	if c, ok := readNewest(); ok {
		d.Newest = &versionNewest{Tag: c.Tag, Newer: newestIsNewer(c.Tag), CheckedAt: c.CheckedAt}
	}
	return d
}

// writeNewestFile writes c to newest.json by a rename, private to the
// user. A failure is left unsaid: the notice is a hint.
func writeNewestFile(c newestCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(store.Home(), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(store.Home(), ".newest-*.json")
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
	return os.Rename(tmp.Name(), newestPath())
}

// keepNewest keeps tag, read now from the release site, when it is a
// release tag; the off mark stays as it was.
func keepNewest(tag string, now time.Time) {
	if !isReleaseTag(tag) {
		return
	}
	c, _ := readNewestFile()
	c.Tag, c.CheckedAt, c.TriedAt = tag, now.UTC(), now.UTC()
	_ = writeNewestFile(c)
}

// setNewestOff mirrors update_notice into newest.json.
func setNewestOff(off bool) error {
	c, _ := readNewestFile()
	c.Off = off
	return writeNewestFile(c)
}

// newestCheckDue says whether the daily check may run now: the notice is
// on and the last try is a day old, missing, or in the future (a clock set
// back).
func newestCheckDue(c newestCache, now time.Time) bool {
	if c.Off || os.Getenv("KOMANDO_UPDATE_NOTICE") == "off" {
		return false
	}
	return c.TriedAt.IsZero() || now.Sub(c.TriedAt) >= 24*time.Hour || c.TriedAt.After(now)
}

// newestCheckTimeout bounds the hidden check's one request.
const newestCheckTimeout = 5 * time.Second

// newestCheckCmd is the hidden check of the newest release: one request,
// the answer kept in newest.json, a failure kept only as the time of the
// try. It prints nothing and never fails: it runs detached, for nobody.
func newestCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "newest-check",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			c, _ := readNewestFile()
			c.TriedAt = time.Now().UTC()
			_ = writeNewestFile(c) // first: a check that hangs is not started again today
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

// startNewestCheck starts the daily check of the newest release in the
// background when it is due, for a person or an app (never an AI agent or
// CI). The command goes on at once: it never waits for the network.
func startNewestCheck(cl *call) {
	if cl.isAgent() || cl.getenv("CI") != "" {
		return
	}
	c, _ := readNewestFile()
	if !newestCheckDue(c, time.Now()) {
		return
	}
	self, err := newestCheckProgram()
	if err != nil {
		return
	}
	p := exec.Command(self, "newest-check")
	p.Dir = filepath.Dir(self)
	p.Env = cl.environ()
	p.SysProcAttr = detachAttr() // it outlives this command and its terminal
	if p.Start() == nil {
		_ = p.Process.Release()
	}
}
