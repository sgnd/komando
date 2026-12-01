// Package rundir finds komando's own per-user folder for short-lived
// private files (a restore's checked copy, the approval debug log), never
// the shared temp folder, where another user may have planted a name or a
// link.
package rundir

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/store"
)

// Base is where the folder goes; tests point it elsewhere. It lies in the
// account's home folder from the system's user database
// (store.AccountHome), for every caller: no variable moves it, not HOME
// or USERPROFILE and not XDG_RUNTIME_DIR, XDG_STATE_HOME or LOCALAPPDATA,
// whether set in front of komando or in front of a shell that runs it.
// The folder holds a restore's checked copy and the approval window's
// text. Only when the user database has no entry for the account (a
// container's made-up uid) is it store.UserHome; the cli then stops an
// AI agent's commands until a person allows it (guardHome).
var Base = func() (string, error) {
	home, err := store.AccountHome()
	if err != nil {
		if home, err = store.UserHome(); err != nil {
			return "", err
		}
	}
	return inHome(runtime.GOOS, home), nil
}

// inHome is the folder in home on goos:
//   - Linux and BSD: ~/.local/state/komando/run;
//   - macOS: ~/Library/Application Support/komando/run;
//   - Windows: ~\AppData\Local\komando\run.
func inHome(goos, home string) string {
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "komando", "run")
	case "windows":
		return filepath.Join(home, "AppData", "Local", "komando", "run")
	}
	return filepath.Join(home, ".local", "state", "komando", "run")
}

// Dir returns the folder, made 0700 when missing, after Check: a link, a
// file, another user's folder or one others may open is refused.
func Dir() (string, error) {
	d, err := Base()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	if err := Check(d); err != nil {
		return "", err
	}
	return d, nil
}

// Stale is the age of a leftover Sweep removes: a run that was killed
// outright (SIGKILL, a power cut) could not remove its own.
const Stale = 10 * time.Minute

// Create makes a new file NAME-<random>.tmp in dir, opened for reading
// and writing: an existing name or link is never opened, and no one else
// may change it (create, per OS).
func Create(dir, name string) (*os.File, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return create(filepath.Join(dir, name+"-"+hex.EncodeToString(b)+".tmp"))
}

// Append opens NAME in dir, a folder Dir checked, for adding to its end,
// 0600 when new. A link or anything but a file is refused (openFile, per
// OS), and a file others may open is narrowed to 0600.
func Append(dir, name string) (*os.File, error) {
	return open(dir, name, os.O_WRONLY|os.O_APPEND)
}

// Open opens NAME in dir, a folder Dir checked, for reading and writing
// (a lock file), with Append's rules.
func Open(dir, name string) (*os.File, error) {
	return open(dir, name, os.O_RDWR)
}

func open(dir, name string, flag int) (*os.File, error) {
	f, err := openFile(filepath.Join(dir, name), flag)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a file", f.Name())
	}
	if err == nil && runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Sweep removes NAME-*.tmp leftovers older than Stale from dir, a folder
// Dir checked (only this user can write there). Links are removed, never
// followed. On Unix a file another run still reads goes too: it reads
// through its open descriptor, which keeps the bytes until it closes it.
// On Windows that file cannot be removed; it goes when that run closes it.
func Sweep(dir, name string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, name+"-") || !strings.HasSuffix(n, ".tmp") || e.IsDir() {
			continue
		}
		p := filepath.Join(dir, n)
		if fi, err := os.Lstat(p); err == nil && time.Since(fi.ModTime()) > Stale {
			_ = os.Remove(p)
		}
	}
}
