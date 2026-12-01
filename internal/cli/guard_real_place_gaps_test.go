package cli

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sgnd/komando/internal/rundir"
)

const runFolderReason = "komando's run folder (approval windows, a restore's checked copy)"

// runFolderRefused fails the test when a write of komando's own writers to
// a file in dir is not refused as the run folder.
func runFolderRefused(t *testing.T, label, dir string) {
	t.Helper()
	p := filepath.Join(dir, "restore-x.tmp")
	if got := localWriteProtected(tcl, p); got != runFolderReason {
		t.Errorf("%s: localWriteProtected(%s) = %q, want %q", label, p, got, runFolderReason)
	}
}

// The run folder the system gives komando (rundir.Base) is kept even when
// it is not the usual place of the home the guard looks at.
func TestRunFolderOfAnotherPlaceIsKept(t *testing.T) {
	guardLineHome(t)
	base := filepath.Join(t.TempDir(), "elsewhere", "run")
	saved := rundir.Base
	rundir.Base = func() (string, error) { return base, nil }
	t.Cleanup(func() { rundir.Base = saved })
	runFolderRefused(t, "rundir.Base", base)
}

// Where XDG_STATE_HOME moves the run folder (Linux and BSD) it is kept too.
func TestRunFolderMovedByXDGStateHomeIsKept(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t.Skip("XDG_STATE_HOME moves the run folder on Linux and BSD only")
	}
	guardLineHome(t)
	state := filepath.Join(t.TempDir(), "state dir")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("XDG_STATE_HOME", state)
	runFolderRefused(t, "XDG_STATE_HOME", filepath.Join(state, "komando", "run"))
}

// Where LOCALAPPDATA moves the run folder (Windows) it is kept too.
func TestRunFolderMovedByLocalAppDataIsKept(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("LOCALAPPDATA moves the run folder on Windows only")
	}
	guardLineHome(t)
	local := filepath.Join(t.TempDir(), "Local App Data")
	t.Setenv("LOCALAPPDATA", local)
	runFolderRefused(t, "LOCALAPPDATA", filepath.Join(local, "komando", "run"))
}
