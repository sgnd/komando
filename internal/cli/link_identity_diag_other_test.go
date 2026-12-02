//go:build !windows

package cli

import (
	"os"
	"testing"
)

// logLinkIdentity is the Windows report's short form here: the names and
// the identity answer the guard's hard-link check rests on.
func logLinkIdentity(t *testing.T, link, orig string) {
	t.Helper()
	sl, so := statFile(link), statFile(orig)
	var n uint64
	if sl != nil {
		n = fileLinks(link, sl)
	}
	t.Logf("[link-identity] fileLinks(link) = %d, os.SameFile %t", n, sl != nil && so != nil && os.SameFile(sl, so))
}
