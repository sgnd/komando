//go:build windows

package cli

import (
	"encoding/binary"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"

	"github.com/sgnd/komando/internal/netx"
)

// detachAttr makes a child process outlive this command and its console:
// it gets no console of its own and its own process group, so Ctrl+C in
// this window does not reach it.
func detachAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
}

// withUmask runs fn. Windows has no umask: a new file gets the ACL of its
// folder, and the callers chmod/limit access themselves.
func withUmask(_ int, fn func()) { fn() }

// notifyResize sends on ch whenever the console fd changes size, until the
// returned stop is called. Windows has no SIGWINCH, so the size is polled.
func notifyResize(fd int, ch chan os.Signal) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		w0, h0, _ := term.GetSize(fd)
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			w, h, err := term.GetSize(fd)
			if err != nil || (w == w0 && h == h0) {
				continue
			}
			w0, h0 = w, h
			select {
			case ch <- syscall.Signal(0): // not Ctrl+C: the receiver only reads the new size
			default:
			}
		}
	}()
	return func() { close(done) }
}

// alive reports whether pid is a running process.
func alive(pid int) bool { return netx.Alive(pid) }

// fileOwner reports no owner: Windows files have an owner SID, not a uid.
func fileOwner(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

// openForInfo opens p (links followed) only to read what the file is.
func openForInfo(p string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: p, Err: err}
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return h, nil
}

// fileLinks is how many names (hard links) the file p has.
func fileLinks(p string, _ os.FileInfo) (uint64, error) {
	h, err := openForInfo(p)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, &os.PathError{Op: "links", Path: p, Err: err}
	}
	return uint64(info.NumberOfLinks), nil
}

// fileIDInfo is FILE_ID_INFO: the volume and the 128-bit file id, which
// ReFS needs (its 64-bit index need not be unique).
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// fileIDUnsupported says whether err from FileIdInfo means the volume
// does not offer it, by the codes Windows gives for the NT statuses a file
// system or redirector answers then: STATUS_INVALID_INFO_CLASS and
// STATUS_INVALID_PARAMETER (87), STATUS_NOT_IMPLEMENTED and
// STATUS_INVALID_DEVICE_REQUEST (1), STATUS_NOT_SUPPORTED (50), and
// STATUS_INVALID_LEVEL (124, an SMB server). Any other error is an error:
// the file is refused, not compared by the older index.
func fileIDUnsupported(err error) bool {
	switch err {
	case windows.ERROR_INVALID_PARAMETER, windows.ERROR_INVALID_FUNCTION, windows.ERROR_NOT_SUPPORTED, windows.ERROR_INVALID_LEVEL:
		return true
	}
	return false
}

// fileIdentity is what makes the file p (links followed) one file: its
// volume and file id, read from a handle. A directory entry is not used:
// on a volume without object ids (ReFS, a Dev Drive) os.ReadDir gives no
// file id, and os.SameFile with such an entry is always false. A file
// system without FileIdInfo (FAT) gives the 64-bit index instead.
func fileIdentity(p string) (fileKey, error) {
	h, err := openForInfo(p)
	if err != nil {
		return fileKey{}, err
	}
	defer windows.CloseHandle(h)
	var id fileIDInfo
	err = windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)))
	if err == nil {
		return fileKey{vol: id.VolumeSerialNumber, id: id.FileID}, nil
	}
	if !fileIDUnsupported(err) {
		return fileKey{}, &os.PathError{Op: "identity", Path: p, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fileKey{}, &os.PathError{Op: "identity", Path: p, Err: err}
	}
	k := fileKey{vol: uint64(info.VolumeSerialNumber)}
	binary.LittleEndian.PutUint64(k.id[:], uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow))
	return k, nil
}

// exeSuffix ends the name of a program file.
const exeSuffix = ".exe"

// swapExe puts the new program tmp where exe is. Windows does not let a
// running program's file be replaced, but it may be renamed: exe moves
// aside to exe.old, tmp takes its name, and exe.old is removed when no
// komando runs it any more (here, or at the next update). A failed second
// rename puts exe back.
func swapExe(tmp, exe string) error {
	old := exe + ".old"
	_ = os.Remove(old) // left by an earlier update
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(old, exe)
		return err
	}
	_ = os.Remove(old) // fails while this komando runs from it
	return nil
}

// noCoreDumps: Windows writes no core file of its own (a crash dump needs
// Windows Error Reporting set up for it).
func noCoreDumps() {}

// closedToThisUser: a Windows folder's owner and rights are an ACL that
// komando does not read, so no folder counts as closed to this user.
func closedToThisUser(string, os.FileInfo) bool { return false }
