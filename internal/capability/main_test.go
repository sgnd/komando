package capability

import (
	"os"
	"testing"

	"github.com/sgnd/komando/internal/testhome"
)

// The command words name example paths under a home folder (~/.ssh/...):
// the tests run in the throwaway home like every package that names one.
func TestMain(m *testing.M) {
	done := testhome.Use()
	code := m.Run()
	done()
	os.Exit(code)
}
