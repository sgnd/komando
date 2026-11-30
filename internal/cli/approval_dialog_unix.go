//go:build !windows

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// holdWindowFile keeps f, the file kdialog shows, open while the window is
// on screen, and returns the check an answer must pass: f still has its
// one name, holds text and nothing else, and its change time is the one
// komando's own write gave it. Any write, truncate, rename or new link by
// another process, even one that puts the text back afterwards, moves the
// change time, which no process of the user can set back. done closes f.
func holdWindowFile(f *os.File, text string) (check func() error, done func(), err error) {
	var before unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &before); err != nil { //nolint:gosec // a descriptor fits an int
		f.Close()
		return nil, nil, err
	}
	check = func() error {
		var now unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &now); err != nil { //nolint:gosec // a descriptor fits an int
			return errTextChanged
		}
		var named unix.Stat_t
		if err := unix.Lstat(f.Name(), &named); err != nil || named.Dev != now.Dev || named.Ino != now.Ino {
			return errTextChanged
		}
		if now.Ctim != before.Ctim || now.Nlink != 1 || now.Size != int64(len(text)) {
			return errTextChanged
		}
		b := make([]byte, len(text)+1)
		n, _ := f.ReadAt(b, 0)
		if string(b[:n]) != text {
			return errTextChanged
		}
		return nil
	}
	return check, func() { f.Close() }, nil
}
