package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
)

// localSFTP is an SFTP server in this process, over pipes, serving the
// local file system: writeRemoteFrom runs against it as against a server.
func localSFTP(t *testing.T) *sftp.Client {
	t.Helper()
	unixOnly(t, "a local SFTP server stands in for a Unix server (paths, modes)")
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{sr, sw})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	sc, err := sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatal(err)
	}
	// the pipes first: the client waits for its reader to stop
	t.Cleanup(func() { cw.Close(); sw.Close(); sc.Close(); srv.Close() })
	return sc
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// noModeSFTP is OpenSSH's sftp-server with setting modes forbidden, as on
// storage boxes and SFTP-only accounts; it creates files with umask.
func noModeSFTP(t *testing.T, umask string) *sftp.Client {
	t.Helper()
	var bin string
	for _, b := range []string{"/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, err := os.Stat(b); err == nil {
			bin = b
		}
	}
	if bin == "" {
		t.Skip("no OpenSSH sftp-server here")
	}
	cmd := exec.Command(bin, "-u", umask, "-e", "-l", "QUIET", "-P", "setstat,fsetstat,lsetstat")
	w, _ := cmd.StdinPipe()
	r, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc, err := sftp.NewClientPipe(r, w)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return sc
}

// A server that refuses to set modes must not leave a 0600 file at its
// default 0644 while komando reports 0600: the write fails, nothing changes.
func TestWriteFailsWhenModeIsRefused(t *testing.T) {
	sc := noModeSFTP(t, "022")
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	if err := os.WriteFile(p, []byte("DB_PASSWORD=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := writeRemoteFrom(tcl, context.Background(), nil, sc, p, strings.NewReader("DB_PASSWORD=new\n"), writeOpts{})
	if e, ok := err.(*out.Error); !ok || e.Code != "CHMOD_FAILED" || !strings.Contains(e.Hint, "does not allow setting file modes") {
		t.Fatalf("got %v, want CHMOD_FAILED", err)
	}
	if read(t, p) != "DB_PASSWORD=old\n" || mode(t, p) != 0o600 {
		t.Fatal("the file changed")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.*")); len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
}

// The same server creating files 0600: nothing is more open than asked,
// so writes work, and the result says the mode it got.
func TestWriteWorksWhenModesCannotBeSetButFilesArePrivate(t *testing.T) {
	sc := noModeSFTP(t, "077")
	dir := t.TempDir()
	for _, c := range []struct {
		name string
		was  os.FileMode
		note bool
	}{{".env", 0o600, false}, {"site.conf", 0o644, true}} {
		p := filepath.Join(dir, c.name)
		if err := os.WriteFile(p, []byte("old\n"), c.was); err != nil {
			t.Fatal(err)
		}
		res, err := writeRemoteFrom(tcl, context.Background(), nil, sc, p, strings.NewReader("new\n"), writeOpts{})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if read(t, p) != "new\n" || mode(t, p) != 0o600 || res["mode"] != "0600" || (res["note"] != nil) != c.note {
			t.Fatalf("%s: mode %04o result %v", c.name, mode(t, p), res)
		}
	}
}

func TestBackupName(t *testing.T) {
	now := time.Date(2026, 11, 5, 10, 15, 0, 0, time.FixedZone("WIB", 7*3600))
	cases := []struct {
		taken []string
		want  string
	}{
		{nil, "/etc/x.bak"},
		{[]string{"/etc/x.bak"}, "/etc/x.bak.20261105T031500Z"},
		{[]string{"/etc/x.bak", "/etc/x.bak.20261105T031500Z"}, "/etc/x.bak.20261105T031500Z-2"},
		{[]string{"/etc/x.bak", "/etc/x.bak.20261105T031500Z", "/etc/x.bak.20261105T031500Z-2"}, "/etc/x.bak.20261105T031500Z-3"},
	}
	for _, c := range cases {
		got := backupName("/etc/x", now, func(n string) bool {
			for _, t := range c.taken {
				if t == n {
					return true
				}
			}
			return false
		})
		if got != c.want {
			t.Errorf("taken %v: %s, want %s", c.taken, got, c.want)
		}
	}
}

// An upload with -p that is refused (the file changed after it was shown)
// leaves none of the folders it made; folders that were there stay, and an
// upload that works keeps the new ones.
func TestRefusedWriteLeavesNoNewFolders(t *testing.T) {
	sc := localSFTP(t)
	there := filepath.Join(t.TempDir(), "there")
	if err := os.Mkdir(there, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(there, "new", "deeper", "app.conf")
	_, err := writeRemoteFrom(tcl, context.Background(), nil, sc, p, strings.NewReader("changed\n"), writeOpts{mkdirs: true, wantSHA256: sumOf([]byte("shown\n"))})
	if e := toErr(err); e == nil || e.Code != "FILE_CHANGED" {
		t.Fatalf("got %v, want FILE_CHANGED", err)
	}
	left, err := os.ReadDir(there)
	if err != nil {
		t.Fatalf("the folder that was there is gone: %v", err)
	}
	if len(left) != 0 {
		t.Errorf("the refused upload left %v", left)
	}
	if _, err := writeRemoteFrom(tcl, context.Background(), nil, sc, p, strings.NewReader("shown\n"), writeOpts{mkdirs: true, wantSHA256: sumOf([]byte("shown\n"))}); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != "shown\n" {
		t.Error("the upload that works did not write the file")
	}
}

// hookedFolders is a server where something happens right before a folder
// is made.
type hookedFolders struct {
	*sftp.Client
	before func(p string) error
}

func (h hookedFolders) Mkdir(p string) error {
	if err := h.before(p); err != nil {
		return err
	}
	return h.Client.Mkdir(p)
}

// undo removes only the folders this call made: one that another upload made
// in between stays, with what is above it.
func TestUndoKeepsAFolderSomeoneElseMade(t *testing.T) {
	sc := localSFTP(t)
	top := filepath.Join(t.TempDir(), "top")
	theirs := filepath.Join(top, "theirs")
	undo, err := makeFolders(hookedFolders{sc, func(p string) error {
		if p == theirs {
			return os.Mkdir(theirs, 0o755)
		}
		return nil
	}}, filepath.Join(theirs, "mine"))
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if left, err := os.ReadDir(theirs); err != nil || len(left) != 0 {
		t.Errorf("theirs holds %v (%v), want it there and empty", left, err)
	}
}

// A folder that cannot be made half way leaves none of those made above it.
func TestFoldersStoppedHalfWayAreRemoved(t *testing.T) {
	sc := localSFTP(t)
	there := t.TempDir()
	_, err := makeFolders(hookedFolders{sc, func(p string) error {
		if filepath.Base(p) == "c" {
			return os.ErrPermission
		}
		return nil
	}}, filepath.Join(there, "a", "b", "c", "d"))
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("got %v, want the refusal", err)
	}
	if left, err := os.ReadDir(there); err != nil || len(left) != 0 {
		t.Errorf("left %v (%v), want nothing", left, err)
	}
}
