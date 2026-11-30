package rundir

import (
	"os"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/testhome"
)

// No test of this package sees the real home folder (internal/testhome);
// for an AI agent above the tests, the account's home is the throwaway one.
func TestMain(m *testing.M) {
	homeDone := testhome.Use()
	store.AccountHome = os.UserHomeDir
	code := m.Run()
	homeDone()
	os.Exit(code)
}
