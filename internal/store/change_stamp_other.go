//go:build !windows

package store

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// fileStamp is the identity of the file at p for ChangeStamp: device,
// inode, size, and the modification and change times in nanoseconds.
func fileStamp(p string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return "", &os.PathError{Op: "stat", Path: p, Err: err}
	}
	return fmt.Sprintf("%d %d %d %d.%09d %d.%09d", uint64(st.Dev), uint64(st.Ino), st.Size,
		st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec), nil
}
