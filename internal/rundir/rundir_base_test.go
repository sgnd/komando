package rundir

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// The run folder is in the account's home folder: variables a command
// line can set in front of komando (XDG_RUNTIME_DIR, XDG_STATE_HOME,
// LOCALAPPDATA) do not move it to a folder of the caller's choosing.
func TestBaseIgnoresFolderVariables(t *testing.T) {
	other := t.TempDir()
	if err := os.Chmod(other, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"XDG_RUNTIME_DIR", "XDG_STATE_HOME", "LOCALAPPDATA"} {
		t.Setenv(v, other)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Base()
	if err != nil {
		t.Fatal(err)
	}
	if want := inHome(runtime.GOOS, home); got != want {
		t.Errorf("Base() = %q, want %q", got, want)
	}
}

func TestInHome(t *testing.T) {
	home := filepath.FromSlash("/h/me")
	for goos, want := range map[string]string{
		"linux":   "/h/me/.local/state/komando/run",
		"freebsd": "/h/me/.local/state/komando/run",
		"darwin":  "/h/me/Library/Application Support/komando/run",
		"windows": "/h/me/AppData/Local/komando/run",
	} {
		if got := inHome(goos, home); got != filepath.FromSlash(want) {
			t.Errorf("%s: %q, want %q", goos, got, filepath.FromSlash(want))
		}
	}
}

// HOME and USERPROFILE do not move it either: the folder is in the home
// the user database gives the account, whoever runs komando and however
// a shell in front of it set its variables.
func TestBaseIsTheAccountsHome(t *testing.T) {
	account := filepath.Join(t.TempDir(), "account")
	saved := store.AccountHome
	store.AccountHome = func() (string, error) { return account, nil }
	t.Cleanup(func() { store.AccountHome = saved })
	// a person runs komando: no AI agent above it
	savedAgent := store.AncestorAgent
	store.AncestorAgent = func() string { return "" }
	t.Cleanup(func() { store.AncestorAgent = savedAgent })
	other := t.TempDir()
	t.Setenv("HOME", other)
	t.Setenv("USERPROFILE", other)
	got, err := Base()
	if err != nil {
		t.Fatal(err)
	}
	if want := inHome(runtime.GOOS, account); got != want {
		t.Errorf("Base() = %q, want %q (the account's home)", got, want)
	}
}
