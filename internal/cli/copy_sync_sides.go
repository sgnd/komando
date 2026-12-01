package cli

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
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

// sudoSftpSide is a folder on a server that sync --sudo writes as root:
// it is listed as the SSH user (SFTP), and each file goes in as `upload
// --sudo` puts one there (writeRemoteSudo): staged in the SSH user's /tmp
// (0600), its path checked by root, never written through a folder
// another user may change (SHARED_FOLDER_CONFLICT), an existing file
// keeping its owner. The mode is the source file's, so the next sync
// sees no change.
type sudoSftpSide struct {
	sftpSide
	c *sshx.Client
}

func (s sudoSftpSide) write(ctx context.Context, rel string, r io.Reader, f syncFile) error {
	if strings.Contains("/"+rel+"/", "/../") {
		return out.Errf(out.ExitRemote, "UNSAFE_PATH", "rename the file so it has no .. in its path", "path %q leads outside %s; nothing outside the folder was written", rel, s.root)
	}
	dst := path.Join(s.root, rel)
	mode := ""
	if f.Mode != 0 {
		mode = fmt.Sprintf("%04o", f.Mode.Perm())
	}
	tmpName := fmt.Sprintf(".komando-sync-%d-%s", time.Now().UnixNano(), path.Base(dst))
	_, err := writeRemoteSudo(s.cl, ctx, s.c, s.sc, dst, mode, tmpName, writeOpts{sudo: true, mkdirs: true}, map[string]any{},
		func(w io.Writer) error { _, err := io.Copy(w, storex.CtxReader(ctx, r)); return err })
	return err
}

func (s sudoSftpSide) remove(ctx context.Context, rel string) error {
	if strings.Contains("/"+rel+"/", "/../") {
		return out.Errf(out.ExitRemote, "UNSAFE_PATH", "rename the file so it has no .. in its path", "path %q leads outside %s; nothing outside the folder was written", rel, s.root)
	}
	p := path.Join(s.root, rel)
	r, err := sshx.Run(ctx, s.c, sshx.RunRequest{Command: "rm -f -- " + sshx.Q(p), Sudo: true, Timeout: time.Minute, MaxOutput: 4096})
	if err != nil {
		return err
	}
	if e := sudoProblem(s.c.Host.Name, r); e != nil {
		return e
	}
	if r.ExitCode != 0 {
		return out.Errf(out.ExitRemote, "REMOTE_WRITE_FAILED", "look at it with `komando host ssh exec TARGET --read-only -- stat PATH`", "%s: %s", p, strings.TrimSpace(r.Stderr))
	}
	return nil
}

// Sync side: a prefix in a storage conn.

type bucketSide struct {
	b      storex.Bucket
	prefix string // "" or "folder/" inside the conn
}

func (b bucketSide) key(rel string) string { return b.prefix + rel }

func (b bucketSide) list(ctx context.Context) (map[string]syncFile, error) {
	objs, more, err := b.b.List(ctx, b.prefix, true, 1_000_000)
	if err != nil {
		if toErr(err).Exit == out.ExitNotFound {
			return map[string]syncFile{}, errSideMissing // SFTP/FTP: the folder is not there yet
		}
		return nil, err
	}
	if more {
		return nil, out.Usage("more than a million objects under %q; sync a smaller prefix", b.prefix)
	}
	files := map[string]syncFile{}
	for _, o := range objs {
		if !o.Dir && !strings.HasPrefix(o.Key, b.prefix) && o.Key+"/" != b.prefix {
			// a conn on an SFTP or FTP server lists a prefix written with
			// /./ or // by its cleaned path: --delete never runs from a
			// listing whose names carry the whole key
			return nil, out.Errf(out.ExitRemote, "UNSAFE_PATH", "write the prefix without /./ or // (for example a/b, not a/./b), then sync again",
				"the conn listed %q, which is not under %s; nothing was copied or deleted", o.Key, b.prefix)
		}
		rel := strings.TrimPrefix(o.Key, b.prefix)
		// folder markers: the prefix itself, or a key ending in / (S3
		// consoles create them); they hold no file
		if o.Dir || rel == "" || strings.HasSuffix(rel, "/") || o.Key+"/" == b.prefix {
			continue
		}
		files[rel] = syncFile{Size: o.Size, Mtime: o.Modified}
	}
	if len(files) == 0 {
		return files, errSideMissing // nothing under the prefix: S3 has no empty folders
	}
	return files, nil
}

func (b bucketSide) open(ctx context.Context, rel string) (io.ReadCloser, error) {
	return getReader(ctx, func(ctx context.Context, w io.Writer) error {
		_, err := b.b.Get(ctx, b.key(rel), w)
		return err
	}), nil
}

// getReader streams what get writes through a pipe: nothing is kept on
// disk or in memory. Closing the reader stops get, and waits for it to
// end: an FTP conn has one control connection, and a download still reads
// the server's closing reply after its last byte; a next call sent
// meanwhile would read the wrong reply.
func getReader(ctx context.Context, get func(context.Context, io.Writer) error) io.ReadCloser {
	ctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(get(ctx, pw))
	}()
	return waitReader{pr, cancel, done}
}

type waitReader struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   <-chan struct{} // closed when get has ended
}

func (r waitReader) Close() error {
	err := r.PipeReader.Close() // get's next write fails
	r.cancel()
	<-r.done
	return err
}

func (b bucketSide) write(ctx context.Context, rel string, r io.Reader, f syncFile) error {
	return b.b.Put(ctx, b.key(rel), r, f.Size, mime.TypeByExtension(path.Ext(rel)))
}

func (b bucketSide) remove(ctx context.Context, rel string) error {
	return b.b.Remove(ctx, b.key(rel))
}
