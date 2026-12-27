package browserx

import (
	"golang.org/x/sys/windows"

	"github.com/sgnd/komando/internal/winacl"
)

// windowsBrowserRoots are the places Find looks on Windows, in this order:
// Program Files, then Program Files (x86), as Windows names them for this
// computer. A browser one user installed in their own LocalAppData is
// never used: that folder belongs to the login komando runs as, so any
// program running as it (an AI agent too) could put a chrome.exe there.
// Edge sits in Program Files (x86) on every Windows 10 and 11.
func windowsBrowserRoots() []browserRoot {
	var roots []browserRoot
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		if d, err := windows.KnownFolderPath(id, 0); err == nil && d != "" {
			roots = append(roots, browserRoot{dir: d})
		}
	}
	return roots
}

// browserSafe: the browser file and its folders up to its root can be
// changed by the administrators alone, so no other account put the program
// komando starts there (the check local tools get, C116).
func browserSafe(c browserCandidate) bool {
	return winacl.PathAdminsAlone(c.path, c.root.dir)
}
