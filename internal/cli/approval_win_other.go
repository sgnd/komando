//go:build !windows

package cli

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// approvalWindow exists on Windows only; the other systems use their own
// dialog tools (askOnScreen).
func approvalWindow(approvalView, bool) (code string, allowed, gaveUp, shown bool) {
	return "", false, false, false
}

// holdWindowFile keeps f, the file kdialog shows, open while the window is
// on screen. show is what kdialog is given to read, with extra the files
// it inherits. On Linux the file's name is removed and kdialog reads it
// through the descriptor it inherits (/dev/fd/3), so no path, and no
// folder on the way, can lead it to another file. On BSD kdialog reads
// it by its name.
//
// check is what an answer must pass: the file holds text and nothing
// else, has the links and the change time it had once komando wrote it,
// and (BSD) its name still leads to it. Any write, truncate, rename or
// new link by another process, even one that puts the text back
// afterwards, moves the change time, which no process of the user can
// set back. done closes f.
func holdWindowFile(f *os.File, text string) (show string, extra []*os.File, check func() error, done func(), err error) {
	show = f.Name()
	if runtime.GOOS == "linux" {
		if err := os.Remove(f.Name()); err != nil {
			f.Close()
			return "", nil, nil, nil, err
		}
		show, extra = "/dev/fd/3", []*os.File{f}
	}
	var before unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &before); err != nil { //nolint:gosec // a descriptor fits an int
		f.Close()
		return "", nil, nil, nil, err
	}
	check = func() error {
		var now unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &now); err != nil { //nolint:gosec // a descriptor fits an int
			return errTextChanged
		}
		if now.Ctim != before.Ctim || now.Nlink != before.Nlink || now.Size != int64(len(text)) {
			return errTextChanged
		}
		if extra == nil {
			var named unix.Stat_t
			if err := unix.Lstat(show, &named); err != nil || named.Dev != now.Dev || named.Ino != now.Ino {
				return errTextChanged
			}
		}
		b := make([]byte, len(text)+1)
		n, _ := f.ReadAt(b, 0)
		if string(b[:n]) != text {
			return errTextChanged
		}
		return nil
	}
	return show, extra, check, func() { f.Close() }, nil
}
