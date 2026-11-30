package cli

import (
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// remoteHome is the login user's home folder (where SFTP starts).
func remoteHome(sc *sftp.Client) string {
	if h, err := sc.Getwd(); err == nil && h != "" {
		return h
	}
	if h, err := sc.RealPath("."); err == nil {
		return h
	}
	return "."
}

// expandRemote reads a remote path the way scp does: "" and "~" are the
// home folder, "~/x" is x in it.
func expandRemote(sc *sftp.Client, p string) string {
	switch {
	case p == "" || p == "~":
		return remoteHome(sc)
	case strings.HasPrefix(p, "~/"):
		return path.Join(remoteHome(sc), p[2:])
	}
	return p
}

// oneServer is singleHost with a hint that fits the command when the
// target picks several servers.
func oneServer(cl *call, st *store.State, target, manyHint string) (*store.Host, error) {
	hs, err := resolveTargets(cl, st, target)
	if err != nil {
		return nil, err
	}
	if len(hs) != 1 {
		return nil, out.Errf(out.ExitUsage, "USAGE", manyHint, "target %q matched %d servers; this command works on one", target, len(hs))
	}
	return hs[0], nil
}

// fs list.

// fs write and fs replace.

// resolveLink follows a symlink chain to the file it names (which may not
// exist yet), so a write changes the target and keeps the link.
func resolveLink(cl *call, sc *sftp.Client, p string) (string, error) {
	cur := p
	for i := 0; i < 40; i++ {
		fi, err := sc.Lstat(cur)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return cur, nil
		}
		t, err := sc.ReadLink(cur)
		if err != nil {
			return "", fsErr(cl, cur, err)
		}
		if !path.IsAbs(t) {
			t = path.Join(path.Dir(cur), t)
		}
		cur = path.Clean(t)
	}
	return "", out.Errf(out.ExitConflict, "SYMLINK_LOOP", "a link points back to itself; look at it with `komando host ssh exec SERVER --read-only -- stat PATH`", "%s: too many levels of symbolic links", p)
}

func folderMissing(dir string) error {
	return out.Errf(out.ExitNotFound, "FOLDER_NOT_FOUND", "add -p/--parents to create it", "no folder named %q", dir)
}

// notRootsLink: a write as root met a link another user made, or one into
// a folder root does not own (sudoWriteScript).
func notRootsLink(p string) error {
	return out.Errf(out.ExitConflict, "IS_A_SYMLINK",
		"look at where it leads (`komando host ssh exec TARGET --read-only -- stat PATH`), then write that file by its own path, or write without --sudo",
		"%s is, or leads through, a link made by another user than root, or one that leads into a folder root does not own: as root, komando does not follow it", p)
}

// readLinkStop is exit 92 of a read as root.
func readLinkStop(p string) error {
	return out.Errf(out.ExitConflict, "IS_A_SYMLINK",
		"look at where it leads (`komando host ssh exec TARGET --read-only -- stat PATH`), then read that file by its own path, or read without --sudo",
		"%s leads through a link made by a user other than root and the SSH user, or changed while root opened it: as root, komando does not read through such a link", p)
}
