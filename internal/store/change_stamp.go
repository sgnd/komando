package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
)

// ChangeStamp is a short text that moves when this home's records or what
// runs may have changed, for an app that redraws a screen only after a
// change (`komando status --changed`, U329). It is worked out from the
// files alone: it never opens the store, so it needs no key and reads no
// vault.
//
// It hashes komando's version and the identity of store.db and
// runtime.json: on macOS and Linux the device, inode, size and the
// modification and change times; on Windows the volume, the file index,
// the size and the creation and last write times. A write step rewrites
// store.db, a change of what runs replaces runtime.json, and a restore or
// a migration puts another file in place, so each moves it. Opening and
// reading the store leave all of it as it was (sealdb opens without a
// chmod when the mode is right). A missing file counts as absent.
//
// It is a hint for redrawing, not a check: the same stamp means the files
// most likely did not change. A write in the same instant with the same
// size is the one it can miss, and it says nothing about whether a VPN or
// tunnel process still runs. It never says that a value is current or that
// the store was not changed by someone else.
func ChangeStamp(version string) (string, error) {
	h := sha256.New()
	fmt.Fprintf(h, "komando %s\n", version)
	for _, f := range []struct{ name, path string }{
		{StoreFile, Path(StoreFile)},
		{"runtime.json", runtimePath()},
	} {
		id, err := fileStamp(f.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			id = "absent"
		case err != nil:
			return "", fmt.Errorf("reading the identity of %s: %w", f.name, err)
		}
		fmt.Fprintf(h, "%s %s\n", f.name, id)
	}
	return hex.EncodeToString(h.Sum(nil)[:16]), nil
}
