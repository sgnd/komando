package store

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// fileStamp is the identity of the file at p for ChangeStamp: its volume
// and file index, size, and creation and last write times. A file put back
// in place (a restore) is another file, with another index: NTFS's name
// tunnelling can give it the old creation time when it takes a name freed
// a moment before, but never the old index. It opens the file for its
// attributes only, sharing it, so SQLite's own handle is not disturbed.
func fileStamp(p string) (string, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", &os.PathError{Op: "stamp", Path: p, Err: err}
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer windows.CloseHandle(h)
	var d windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &d); err != nil {
		return "", &os.PathError{Op: "stamp", Path: p, Err: err}
	}
	return fmt.Sprintf("%d %d:%d %d:%d %d %d", d.VolumeSerialNumber, d.FileIndexHigh, d.FileIndexLow,
		d.FileSizeHigh, d.FileSizeLow, d.CreationTime.Nanoseconds(), d.LastWriteTime.Nanoseconds()), nil
}
