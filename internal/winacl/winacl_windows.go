package winacl

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PathAdminsAlone checks p and every folder above it up to and including
// top with AdminsAlone.
func PathAdminsAlone(p, top string) bool {
	for {
		if !AdminsAlone(p) {
			return false
		}
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(top)) {
			return true
		}
		up := filepath.Dir(p)
		if up == p {
			return false // never reached top: not under it
		}
		p = up
	}
}

// trustedInstaller is the service that owns Windows' own files.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// adminSID: the system, the administrators group or TrustedInstaller.
func adminSID(sid *windows.SID) bool {
	return sid != nil && (sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.String() == trustedInstaller)
}

// writeRights are the rights that let a holder change a file, or add,
// replace or remove files in a folder (FILE_DELETE_CHILD is 0x40).
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | 0x40 |
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// AdminsAlone reports whether p belongs to an admin SID and its access
// list lets no one else write it. An entry that only passes down to new
// files (inherit-only) is skipped; a deny entry is not counted in p's
// favour, so a list komando cannot read with certainty counts as unsafe.
// An empty (null) access list lets everyone in.
func AdminsAlone(p string) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || !adminSID(owner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 ||
			uint32(ace.Mask)&writeRights == 0 {
			continue
		}
		if !adminSID((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return false
		}
	}
	return true
}
