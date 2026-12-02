//go:build !windows

package cli

import (
	"encoding/binary"
	"errors"
	"os"
	"os/signal"
	"syscall"
)

// detachAttr makes a child process outlive this command and its terminal.
func detachAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// withUmask runs fn with the process umask set to mask, so files fn
// creates (a socket) are never readable by others even for a moment.
func withUmask(mask int, fn func()) {
	old := syscall.Umask(mask)
	defer syscall.Umask(old)
	fn()
}

// notifyResize sends on ch whenever the terminal fd changes size, until
// the returned stop is called.
func notifyResize(_ int, ch chan os.Signal) (stop func()) {
	signal.Notify(ch, syscall.SIGWINCH)
	return func() { signal.Stop(ch) }
}

// alive reports whether pid is a process this user may signal.
func alive(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) == nil
}

// fileOwner is the user and group that own fi.
func fileOwner(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// fileLinks is how many names (hard links) the file p, stat'ed as fi, has.
func fileLinks(p string, fi os.FileInfo) (uint64, error) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), nil
	}
	return 0, &os.PathError{Op: "links", Path: p, Err: errors.ErrUnsupported}
}

// fileIdentity is what makes the file p (links followed) one file: its
// device and inode.
func fileIdentity(p string) (fileKey, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return fileKey{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileKey{}, &os.PathError{Op: "identity", Path: p, Err: errors.ErrUnsupported}
	}
	var k fileKey
	k.vol = uint64(st.Dev)
	binary.LittleEndian.PutUint64(k.id[:], uint64(st.Ino))
	return k, nil
}

// exeSuffix ends the name of a program file.
const exeSuffix = ""

// swapExe puts the new program tmp where exe is. A rename is atomic, and a
// komando running now keeps the old file.
func swapExe(tmp, exe string) error { return os.Rename(tmp, exe) }

// noCoreDumps keeps a crash of komando from writing its memory to a core
// file: it holds vault values, the store's key and passwords as Go
// strings, which cannot be wiped. Programs komando starts inherit it.
func noCoreDumps() {
	var l syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_CORE, &l) == nil && l.Cur != 0 {
		l.Cur = 0
		_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &l)
	}
}

// closedToThisUser says whether the folder p, stat'ed as fi, belongs to
// another user and gives this user no right to search it: this user can
// name no file in it, so cannot have made a hard link to one.
func closedToThisUser(p string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) == os.Getuid() {
		return false
	}
	return syscall.Access(p, 1) != nil // 1: the right to search (X_OK)
}
