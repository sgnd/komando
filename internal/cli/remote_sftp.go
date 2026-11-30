package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

func sftpClient(c *sshx.Client) (*sftp.Client, error) {
	s, err := sftp.NewClient(c.Client)
	if err != nil {
		return nil, out.Errf(out.ExitConnect, "SFTP_UNAVAILABLE", "enable the sftp subsystem in sshd_config", "sftp: %v", err)
	}
	return s, nil
}

func fsErr(cl *call, p string, err error) error {
	return fsErrHint(p, err, cl.fsSudoRetry)
}

// fsErrHint is fsErr for commands without --sudo: permHint says what to do
// about a permission problem instead.
func fsErrHint(p string, err error, permHint string) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return out.Errf(out.ExitNotFound, "PATH_NOT_FOUND", "look in the folder with `komando host ssh exec TARGET --read-only -- ls "+sshx.Q(path.Dir(p))+"`", "%s: no such file or directory", p)
	case errors.Is(err, os.ErrPermission):
		return out.Errf(out.ExitRemote, "PERMISSION_DENIED", permHint, "%s: permission denied", p)
	}
	return err
}

func readRemote(cl *call, ctx context.Context, c *sshx.Client, sc *sftp.Client, p string, sudo bool, limit int64) ([]byte, bool, error) {
	if sudo {
		r, err := sshx.Run(ctx, c, sshx.RunRequest{Command: sudoReadScript(p, "cat"), Sudo: true, MaxOutput: int(limit), Timeout: 2 * time.Minute})
		if err != nil {
			return nil, false, err
		}
		if r.ExitCode == sudoExitLink {
			return nil, false, readLinkStop(p)
		}
		if r.ExitCode != 0 {
			if strings.Contains(r.Stderr, "No such file") {
				return nil, false, fsErr(cl, p, os.ErrNotExist)
			}
			if strings.Contains(r.Stderr, "Is a directory") {
				return nil, false, isADirectory(p)
			}
			return nil, false, out.Errf(out.ExitRemote, "READ_FAILED", "check the path and its permissions with `komando host ssh exec SERVER --read-only -- stat PATH`, or add --sudo", "%s", strings.TrimSpace(r.Stderr))
		}
		return []byte(r.Stdout), r.StdoutTruncated, nil
	}
	if fi, err := sc.Stat(p); err == nil && fi.IsDir() {
		return nil, false, isADirectory(p)
	}
	f, err := sc.Open(p)
	if err != nil {
		return nil, false, fsErr(cl, p, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, fsErr(cl, p, err)
	}
	if int64(len(b)) > limit {
		return b[:limit], true, nil
	}
	return b, false, nil
}

func isADirectory(p string) error {
	return out.Errf(out.ExitUsage, "IS_A_DIRECTORY", "look in it with `komando host ssh exec TARGET --read-only -- ls "+sshx.Q(p)+"`", "%s is a folder, not a file", p)
}

func quoteAll(a []string) string {
	q := make([]string, len(a))
	for i, s := range a {
		q[i] = sshx.Q(s)
	}
	return strings.Join(q, " ")
}
