//go:build e2elab

package releasesig

import (
	"errors"
	"reflect"
	"testing"
)

// A komando built for the e2e lab checks a release with the key the lab
// made for its run (KOMANDO_E2E_RELEASE_KEY), and with no other key.
func TestLabReleaseKey(t *testing.T) {
	saved := Keys
	t.Cleanup(func() { Keys = saved })
	pub, priv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sums := []byte(VersionLine("v0.99.0", "2026-11-28") + "00  komando_linux_amd64.tar.gz\n")
	sig, err := Sign(priv, sums)
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := Sign(otherPriv, sums)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("KOMANDO_E2E_RELEASE_KEY", "")
	useLabKey()
	if !reflect.DeepEqual(Keys, saved) {
		t.Fatalf("with the variable empty, Keys = %v, want the built-in %v", Keys, saved)
	}

	t.Setenv("KOMANDO_E2E_RELEASE_KEY", pub)
	useLabKey()
	if !reflect.DeepEqual(Keys, []string{pub}) {
		t.Fatalf("Keys = %v, want only the lab's key %s", Keys, pub)
	}
	if err := Verify(sums, []byte(sig)); err != nil {
		t.Errorf("a release signed with the lab's key: %v", err)
	}
	if err := Verify(sums, []byte(otherSig)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a release signed with another key: %v, want ErrBadSignature", err)
	}
}
