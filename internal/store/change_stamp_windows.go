package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// fileStamp is the identity of the file at p for ChangeStamp: size, and
// the creation and last write times. A file put back in place (a restore)
// is a new file, with a new creation time, even when it keeps the old last
// write time.
func fileStamp(p string) (string, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return "", &os.PathError{Op: "stamp", Path: p, Err: errors.ErrUnsupported}
	}
	return fmt.Sprintf("%d %d %d", fi.Size(), d.CreationTime.Nanoseconds(), d.LastWriteTime.Nanoseconds()), nil
}
