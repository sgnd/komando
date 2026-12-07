package store

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// repairCopyName is the name of the copy a repair makes of the store
// before it writes (BackupStore): store.db.before-WHAT-TIME, -N when that
// name was taken. Nothing else is one, a journal beside it neither.
var repairCopyName = regexp.MustCompile(`^` + regexp.QuoteMeta(StoreFile) + `\.before-[a-z0-9-]+-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(-\d+)?$`)

// OldCopy is a copy of the store komando left beside it: a backup of the
// move to format 3, or the copy a repair made first. Each holds every
// secret of the store as it was then, and komando never removes one on
// its own.
type OldCopy struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"` // "format-2 backup" or "repair copy"
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// OldCopies lists the old copies in the komando home, regular files only
// (never a link), sorted by name.
func OldCopies() ([]OldCopy, error) {
	es, err := os.ReadDir(Home())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cs []OldCopy
	for _, e := range es {
		n := e.Name()
		kind := ""
		switch {
		case strings.HasPrefix(n, backupPrefix) && strings.HasSuffix(n, ".db"):
			kind = "format-2 backup"
		case repairCopyName.MatchString(n):
			kind = "repair copy"
		}
		if kind == "" || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return nil, err
		}
		cs = append(cs, OldCopy{Name: n, Kind: kind, Size: fi.Size(), Modified: fi.ModTime()})
	}
	return cs, nil
}

// RemoveOldCopies removes the old copies named, under the store lock. Each
// name must be one OldCopies lists at that moment; otherwise nothing is
// removed. It returns the names removed.
func RemoveOldCopies(names []string) ([]string, error) {
	unlock, err := Lock(storeLock)
	if err != nil {
		return nil, err
	}
	defer unlock()
	cs, err := OldCopies()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if !slices.ContainsFunc(cs, func(c OldCopy) bool { return c.Name == n }) {
			return nil, fmt.Errorf("%s is not an old copy of the store in %s: nothing was removed", n, Home())
		}
	}
	var removed []string
	for _, n := range names {
		if err := os.Remove(Path(n)); err != nil {
			return removed, err
		}
		removed = append(removed, n)
	}
	return removed, nil
}
