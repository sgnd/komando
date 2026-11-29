// An external test package: testhome imports engine, so engine's own
// tests cannot import it. Its TestMain still runs every test of the
// package.
package engine_test

import (
	"os"
	"testing"

	"github.com/sgnd/komando/internal/testhome"
)

// No test of this package sees the real home folder (internal/testhome).
func TestMain(m *testing.M) {
	homeDone := testhome.Use()
	code := m.Run()
	homeDone()
	os.Exit(code)
}
