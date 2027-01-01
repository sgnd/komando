package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

type writeOpts struct {
	sudo, mkdirs bool
	mode         string
	newMode      string // with no mode: the mode of a new file (default 0644); a file there keeps its own
	wantSHA256   string // the hash the approval window showed: other bytes stop before the file goes into place
}

// notShownFile: an agent's upload of a file its approval window did not
// read. Nothing is sent.
func notShownFile(p string) error {
	return out.Errf(out.ExitConflict, "FILE_CHANGED",
		"run the command again: komando shows the file as it is now, and asks again",
		"%s is not the file the approval window showed; nothing was sent", p)
}

// sentChanged: the bytes read at send time are not the ones the window
// showed. The temporary copy is removed; the file on the server is as it was.
func sentChanged(p string) error {
	return out.Errf(out.ExitConflict, "FILE_CHANGED",
		"run the command again: komando shows the file as it is now, and asks again",
		"the file sent to %s changed after it was shown in the approval window; the file on the server was not changed", p)
}

// writeRemoteFrom is writeRemote for a stream: the content goes to the
// server as it is read, so files of any size never sit in memory.
func writeRemoteFrom(cl *call, ctx context.Context, c *sshx.Client, sc *sftp.Client, p string, src io.Reader, o writeOpts) (map[string]any, error) {
	res := map[string]any{"path": p}
	h := sha256.New()
	copyIn := func(f io.Writer) error {
		n, err := io.Copy(io.MultiWriter(f, h), src)
		res["bytes"], res["sha256"] = n, hex.EncodeToString(h.Sum(nil))
		if err == nil && o.wantSHA256 != "" && res["sha256"] != o.wantSHA256 {
			return sentChanged(p)
		}
		return err
	}
	mode := o.mode
	if mode != "" {
		if _, err := strconv.ParseUint(mode, 8, 32); err != nil {
			return nil, out.Usage("--mode %q is not an octal mode like 0644", mode)
		}
	}
	tmpName := fmt.Sprintf(".komando-%d-%s", time.Now().UnixNano(), path.Base(p))
	if o.sudo {
		return writeRemoteSudo(cl, ctx, c, sc, p, mode, tmpName, o, res, copyIn)
	}
	if fi, err := sc.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		t, err := resolveLink(cl, sc, p)
		if err != nil {
			return nil, err
		}
		res["followed"] = t
		p = t
	}
	dir := path.Dir(p)
	placed := false
	if o.mkdirs {
		undo, err := makeFolders(sc, dir)
		if err != nil {
			return nil, fsErr(cl, dir, err)
		}
		defer func() {
			if !placed {
				undo()
			}
		}()
	} else if fi, err := sc.Stat(dir); err != nil && errors.Is(err, os.ErrNotExist) {
		return nil, folderMissing(dir)
	} else if err == nil && !fi.IsDir() {
		return nil, out.Errf(out.ExitConflict, "NOT_A_FOLDER", "give a folder path, not a file", "%s is a file, not a folder", dir)
	}
	// preserve the existing mode when not specified
	existing, statErr := sc.Stat(p)
	res["replaced"] = statErr == nil
	if mode == "" {
		if statErr == nil {
			mode = fmt.Sprintf("%04o", existing.Mode().Perm())
		} else {
			mode = cmp.Or(o.newMode, "0644")
		}
	}
	perm, _ := strconv.ParseUint(mode, 8, 32)
	// only the SSH user may read the content while it goes in (it can be a
	// secret); the final mode is set before the file goes into place
	tmp, got, cleanup, err := stageRemote(cl, sc, dir, tmpName, path.Base(p), os.FileMode(perm), copyIn)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if err := sc.PosixRename(tmp, p); err != nil {
		if err2 := sc.Rename(tmp, p); err2 != nil {
			sc.Remove(tmp)
			return nil, fsErr(cl, p, err)
		}
	}
	placed = true
	res["mode"] = mode
	if got != os.FileMode(perm) {
		res["mode"] = fmt.Sprintf("%04o", got)
		res["note"] = fmt.Sprintf("the server does not allow setting file modes; the file has mode %04o, not %s", got, mode)
	}
	return res, nil
}

// folderMaker is what makeFolders needs of a server's file system.
type folderMaker interface {
	Stat(p string) (os.FileInfo, error)
	Mkdir(p string) error
	RemoveDirectory(p string) error
}

// makeFolders makes dir and the folders missing above it, one by one. undo
// removes the ones this call made, deepest first, for a write that put no
// file there; it stops at a folder that holds something. A folder that
// someone else made meanwhile is used and never removed.
func makeFolders(sc folderMaker, dir string) (undo func(), err error) {
	var missing, made []string // missing: deepest first; made: in the order they were made
	for d := dir; ; d = path.Dir(d) {
		fi, err := sc.Stat(d)
		if err == nil && !fi.IsDir() {
			return nil, &os.PathError{Op: "mkdir", Path: d, Err: syscall.ENOTDIR}
		}
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		missing = append(missing, d)
		if path.Dir(d) == d {
			break
		}
	}
	undo = func() {
		for _, d := range slices.Backward(made) {
			if sc.RemoveDirectory(d) != nil {
				return
			}
		}
	}
	for _, d := range slices.Backward(missing) {
		err := sc.Mkdir(d)
		if err == nil {
			made = append(made, d)
			continue
		}
		if fi, statErr := sc.Stat(d); statErr != nil || !fi.IsDir() {
			undo()
			return nil, err
		}
	}
	return undo, nil
}

// stageRemote writes the new content of a file named base in dir to a
// temporary file only the SSH user can open (privateTemp), created
// exclusively, and gives it perm. It returns the file, the mode it got,
// and cleanup, which removes what is left of it.
func stageRemote(cl *call, sc *sftp.Client, dir, tmpName, base string, perm os.FileMode, copyIn func(io.Writer) error) (string, os.FileMode, func(), error) {
	tmp, cleanup, err := privateTemp(cl, sc, dir, tmpName, base)
	if err != nil {
		return "", 0, nil, err
	}
	// exclusive: never write into a file, or through a link, already there
	f, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		cleanup()
		return "", 0, nil, fsErr(cl, dir, err)
	}
	_, err = chmodOpen(f, tmp, 0o600)
	if err == nil {
		err = copyIn(f)
	}
	got := perm
	if err == nil {
		got, err = chmodOpen(f, tmp, perm)
	}
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fsErr(cl, tmp, cerr)
	}
	if err != nil {
		cleanup()
		return "", 0, nil, err
	}
	return tmp, got, cleanup, nil
}

// chmodOpen sets the mode of a file komando has open, through its handle,
// so a link put in its place cannot redirect it, and returns the mode the
// file has. Some SFTP servers (storage boxes, chrooted SFTP-only accounts,
// vfat or CIFS mounts) do not allow setting a mode: that is fine when the
// file already has no more permissions than asked for, and refused when it
// would end up more open.
func chmodOpen(f *sftp.File, p string, mode os.FileMode) (os.FileMode, error) {
	err := f.Chmod(mode)
	if err == nil {
		return mode.Perm(), nil
	}
	if fi, serr := f.Stat(); serr == nil && fi.Mode().Perm()&^mode.Perm() == 0 {
		return fi.Mode().Perm(), nil
	}
	return 0, out.Errf(out.ExitRemote, "CHMOD_FAILED", "this SFTP server does not allow setting file modes, and its new files are more open than asked for; if the server has a shell and sudo, retry with --sudo",
		"cannot set mode %04o on %s: %v; the file was not changed", mode.Perm(), p, err)
}

// privateTemp makes a folder named dirName in dir that only the SSH user
// can enter (0700) and returns the path of name in it, and cleanup, which
// removes what is left there. pkg/sftp opens a new file with no mode, so
// the server makes it at its own default (0644 under the usual umask)
// until komando narrows it: another server user who opened it in between
// would read all that is written after. Inside this folder no other user
// can open the file, whatever its mode. A server that will not make the
// folder private gets CHMOD_FAILED and nothing is written.
func privateTemp(cl *call, sc *sftp.Client, dir, dirName, name string) (string, func(), error) {
	d := path.Join(dir, dirName)
	if err := sc.Mkdir(d); err != nil {
		return "", nil, fsErr(cl, dir, err)
	}
	cerr := sc.Chmod(d, 0o700)
	if fi, err := sc.Lstat(d); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		_ = sc.RemoveDirectory(d)
		if cerr == nil {
			cerr = err
		}
		return "", nil, out.Errf(out.ExitRemote, "CHMOD_FAILED", "this SFTP server does not allow setting file modes, and its new folders are open to other users; if the server has a shell and sudo, retry with --sudo",
			"cannot make the private folder %s for the new file: %v; nothing was written", d, cerr)
	}
	tmp := path.Join(d, name)
	return tmp, func() { _ = sc.Remove(tmp); _ = sc.RemoveDirectory(d) }, nil
}
