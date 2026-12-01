package cli

import (
	"context"
	"io"
	"testing"

	"github.com/pkg/sftp"
)

// cleaningSFTP is an SFTP server that cleans every path before it acts on
// it (pkg/sftp's request server; SFTPGo and other Go servers do the same):
// LSTAT of "current/." is LSTAT of "current", the link itself.
func cleaningSFTP(t *testing.T) *sftp.Client {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	srv := sftp.NewRequestServer(struct {
		io.Reader
		io.WriteCloser
	}{sr, sw}, sftp.InMemHandler())
	go func() { _ = srv.Serve() }()
	sc, err := sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cw.Close(); sw.Close(); sc.Close(); srv.Close() })
	return sc
}

// A server folder that is a link, on a server that cleans paths: LSTAT of
// current/. answers for the link, so the walk sees no folder and lists
// nothing. The listing must stop, not report an empty folder: a sync
// down then says "nothing to sync" (or, with --delete, SOURCE_EMPTY)
// while the folder holds files.
func TestSyncSFTPFolderLinkOnCleaningServer(t *testing.T) {
	sc := cleaningSFTP(t)
	if err := sc.MkdirAll("/releases/42"); err != nil {
		t.Fatal(err)
	}
	f, err := sc.Create("/releases/42/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("a"))
	f.Close()
	if err := sc.Symlink("/releases/42", "/current"); err != nil {
		t.Fatal(err)
	}
	files, err := sftpSide{cl: tcl, sc: sc, root: "/current"}.list(context.Background())
	if err == nil && len(files) == 0 {
		t.Errorf("/current (a link to a folder with a.txt) listed as an empty folder, without an error")
	}
}
