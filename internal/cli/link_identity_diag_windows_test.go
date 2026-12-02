//go:build windows

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The hard-link checks of the guard (hardLinkSecret) rest on two Windows
// answers: how many names a file has (fileLinks) and whether two paths are
// one file (os.SameFile, between a stat of the path asked about and an
// entry of the walk over the protected folders). Three tests failed on
// some Windows jobs and passed on others with the same code, all three at
// once. These lines say which of the two answers was wrong there and on
// what kind of volume, so the next red job names its cause.

// fileIDInfo is FILE_ID_INFO (GetFileInformationByHandleEx, FileIdInfo):
// the 128-bit file id that ReFS uses.
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// volumeFacts is the file system of the volume dir is on and the flags
// that decide what os.ReadDir entries carry for os.SameFile.
func volumeFacts(dir string) string {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "volume: " + err.Error()
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "volume: open " + dir + ": " + err.Error()
	}
	defer windows.CloseHandle(h)
	var serial, flags uint32
	fs := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, &serial, nil, &flags, &fs[0], uint32(len(fs))); err != nil {
		return "volume: GetVolumeInformationByHandle: " + err.Error()
	}
	return fmt.Sprintf("volume of %s: file system %s, serial %08x, object ids %t, open by file id %t, hard links %t",
		dir, windows.UTF16ToString(fs), serial,
		flags&windows.FILE_SUPPORTS_OBJECT_IDS != 0,
		flags&windows.FILE_SUPPORTS_OPEN_BY_FILE_ID != 0,
		flags&windows.FILE_SUPPORTS_HARD_LINKS != 0)
}

// handleFacts is what a handle on p says: names, volume serial, the
// 64-bit index (GetFileInformationByHandle) and the 128-bit id (FileIdInfo),
// with the error of each call that failed.
func handleFacts(p string) string {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p + ": " + err.Error()
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return p + ": CreateFile: " + err.Error()
	}
	defer windows.CloseHandle(h)
	s := p + ":"
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		s += " GetFileInformationByHandle: " + err.Error() + ";"
	} else {
		s += fmt.Sprintf(" names %d, serial %08x, index %08x%08x;", info.NumberOfLinks, info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
	}
	var id fileIDInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id))); err != nil {
		s += " FileIdInfo: " + err.Error()
	} else {
		s += fmt.Sprintf(" id128 %x on %016x", id.FileID, id.VolumeSerialNumber)
	}
	return s
}

// walkedInfo is the FileInfo of p as the walk over the protected folders
// gets it (a directory entry), or nil.
func walkedInfo(p string) os.FileInfo {
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.Name() == filepath.Base(p) {
			if fi, err := e.Info(); err == nil {
				return fi
			}
		}
	}
	return nil
}

// logLinkIdentity writes, for link (a hard link) and orig (the protected
// file it names), every answer the guard's hard-link check rests on.
func logLinkIdentity(t *testing.T, link, orig string) {
	t.Helper()
	t.Log("[link-identity] " + volumeFacts(filepath.Dir(link)))
	t.Log("[link-identity] " + handleFacts(link))
	t.Log("[link-identity] " + handleFacts(orig))
	t.Logf("[link-identity] fileLinks(link) = %d", fileLinks(link, nil))
	sl, so, wo := statFile(link), statFile(orig), walkedInfo(orig)
	stat := sl != nil && so != nil && os.SameFile(sl, so)
	walk := sl != nil && wo != nil && os.SameFile(sl, wo)
	t.Logf("[link-identity] os.SameFile: stat and stat %t, stat and walked entry %t (stat link %t, stat orig %t, walked orig %t)",
		stat, walk, sl != nil, so != nil, wo != nil)
}

// TestWindowsLinkIdentityFacts prints, on every Windows job, what the
// temporary folder's volume gives the hard-link checks, so a red job can
// be told apart from a green one. It fails nothing.
func TestWindowsLinkIdentityFacts(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig")
	if err := os.WriteFile(orig, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Link(orig, link); err != nil {
		t.Logf("[link-identity] os.Link: %v", err)
		return
	}
	logLinkIdentity(t, link, orig)
}
