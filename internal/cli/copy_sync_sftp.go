package cli

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/storex"
)

// Sync side: a folder on a server, over SFTP.

type sftpSide struct {
	cl   *call // the call it works for
	sc   *sftp.Client
	root string
}

func (s sftpSide) list(context.Context) (map[string]syncFile, error) {
	files := map[string]syncFile{}
	if fi, err := s.sc.Stat(s.root); err != nil {
		if os.IsNotExist(err) {
			return files, errSideMissing
		}
		return nil, fsErrHint(s.root, err, syncPermHint)
	} else if !fi.IsDir() {
		return nil, out.Errf(out.ExitConflict, "NOT_A_FOLDER", "sync works on folders; for one file use `komando copy` without --sync", "%s is a file, not a folder", s.root)
	}
	// the folder as one spelling (no /./, // or trailing /. or /): the
	// walk names each file from it, and keys are relative to it
	root := path.Clean(s.root)
	// walked as root/.: a folder that is a symbolic link (current ->
	// releases/42) is walked as the folder it names, as Stat found it;
	// the walk still names each file root/name
	top := strings.TrimSuffix(root, "/") + "/."
	w := s.sc.Walk(top)
	for w.Step() {
		if w.Err() != nil {
			return nil, fsErrHint(w.Path(), w.Err(), syncPermHint)
		}
		if w.Path() == top && !w.Stat().IsDir() {
			// a server that cleans each path (pkg/sftp's request server,
			// SFTPGo) answers root/. for the link itself, and the walk
			// would list nothing: an empty source, or a destination whose
			// newer files the copy writes over
			return nil, out.Errf(out.ExitRemote, "UNSAFE_PATH", "sync the folder by the path the link names (for example releases/42, not current)",
				"the server answered for %s as a link, not as the folder it names; nothing was copied or deleted", s.root)
		}
		if w.Path() == top || w.Stat().IsDir() {
			continue
		}
		rel, ok := sftpRel(root, w.Path())
		if !ok {
			// --delete never runs from a listing whose names carry the
			// whole path: it would remove files the server has
			return nil, out.Errf(out.ExitRemote, "UNSAFE_PATH", "check the folder on the server, or sync it by another spelling of its path",
				"the server listed %q, which is not inside %s; nothing was copied or deleted", w.Path(), s.root)
		}
		if !w.Stat().Mode().IsRegular() {
			files[rel] = syncFile{Skip: true}
			continue
		}
		files[rel] = syncFile{Size: w.Stat().Size(), Mtime: w.Stat().ModTime(), Mode: w.Stat().Mode().Perm()}
	}
	return files, nil
}

// sftpRel names p, a path the walk of the cleaned folder root gave, from
// root; false when p is not inside root. The walk of . (the SSH user's
// working folder) gives each path without a ./ in front.
func sftpRel(root, p string) (string, bool) {
	if root == "." {
		if p == "." || !fs.ValidPath(p) {
			return "", false
		}
		return p, true
	}
	pre := strings.TrimSuffix(root, "/") + "/"
	if !strings.HasPrefix(p, pre) {
		return "", false
	}
	return p[len(pre):], true
}

const syncPermHint = "sync reads and writes as the SSH user; fix the owner or permissions, or --exclude it"

func (s sftpSide) open(_ context.Context, rel string) (io.ReadCloser, error) {
	f, err := s.sc.Open(path.Join(s.root, rel))
	if err != nil {
		return nil, fsErr(s.cl, rel, err)
	}
	return f, nil
}

func (s sftpSide) write(ctx context.Context, rel string, r io.Reader, f syncFile) error {
	if strings.Contains("/"+rel+"/", "/../") {
		return out.Errf(out.ExitRemote, "UNSAFE_PATH", "rename the file so it has no .. in its path", "path %q leads outside %s; nothing outside the folder was written", rel, s.root)
	}
	dst := path.Join(s.root, rel)
	if err := s.sc.MkdirAll(path.Dir(dst)); err != nil {
		return fsErr(s.cl, path.Dir(dst), err)
	}
	// made where only the SSH user can open it: it gets the source's mode
	// (0600 for a key) only once it is complete
	tmp, cleanup, err := privateTemp(s.cl, s.sc, path.Dir(dst), fmt.Sprintf(".komando-sync-%d-%s", time.Now().UnixNano(), path.Base(dst)), path.Base(dst))
	if err != nil {
		return err
	}
	defer cleanup()
	o, err := s.sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fsErr(s.cl, dst, err) // the file the person named, not the temporary one
	}
	_, err = io.Copy(o, storex.CtxReader(ctx, r))
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		s.sc.Remove(tmp)
		return err
	}
	if f.Mode != 0 {
		_ = s.sc.Chmod(tmp, f.Mode)
	}
	if !f.Mtime.IsZero() {
		_ = s.sc.Chtimes(tmp, f.Mtime, f.Mtime)
	}
	if err := s.sc.PosixRename(tmp, dst); err != nil {
		if err2 := s.sc.Rename(tmp, dst); err2 != nil {
			s.sc.Remove(tmp)
			return fsErr(s.cl, dst, err)
		}
	}
	return nil
}

func (s sftpSide) remove(_ context.Context, rel string) error {
	return fsErr(s.cl, rel, s.sc.Remove(path.Join(s.root, rel)))
}
