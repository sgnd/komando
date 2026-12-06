package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/version"
)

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
