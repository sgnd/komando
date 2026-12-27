package browserx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The folders the sign-in browser is looked for in come from Windows, not
// from ProgramFiles or LOCALAPPDATA in the environment, which the caller
// sets; they are Program Files and Program Files (x86), in that order, and
// never the user's own LocalAppData, which any program of the login can
// write.
func TestBrowserRootsAreProgramFilesOnly(t *testing.T) {
	own := t.TempDir()
	for _, v := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		t.Setenv(v, own)
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	local, _ := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	roots := windowsBrowserRoots()
	if len(roots) == 0 || !strings.EqualFold(roots[0].dir, pf) {
		t.Fatalf("Program Files is not searched first: %v", roots)
	}
	for _, r := range roots {
		if strings.EqualFold(filepath.Clean(r.dir), filepath.Clean(own)) {
			t.Errorf("a folder from the environment is searched: %s", r.dir)
		}
		if local != "" && strings.EqualFold(filepath.Clean(r.dir), filepath.Clean(local)) {
			t.Errorf("the user's own LocalAppData is searched: %s", r.dir)
		}
	}
}

// A browser counts only when its file and folders belong to the
// administrators and no one else may write them; a file this user made,
// or one outside its folder, never counts. Edge, which Windows installs,
// does.
func TestBrowserSafeChecksOwnerAndAccessList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "chrome.exe")
	if err := os.WriteFile(p, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	if browserSafe(browserCandidate{p, browserRoot{dir: dir}}) {
		t.Error("a file this user made counts as an administrators' program")
	}
	win, _ := windows.GetWindowsDirectory()
	if browserSafe(browserCandidate{p, browserRoot{dir: filepath.Join(win, "System32")}}) {
		t.Error("a file outside its folder passed the walk up to it")
	}
	for _, c := range windowsBrowsers(windowBrowserRootsOrSkip(t)) {
		if strings.HasSuffix(c.path, "msedge.exe") {
			if _, err := os.Stat(c.path); err == nil && !browserSafe(c) {
				t.Errorf("Edge in Program Files does not count: %s", c.path)
			}
		}
	}
}

func windowBrowserRootsOrSkip(t *testing.T) []browserRoot {
	r := windowsBrowserRoots()
	if len(r) == 0 {
		t.Skip("Windows names no Program Files folder")
	}
	return r
}
