package cli

import (
	"runtime"
	"sort"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

// Names that differ only by case. macOS and Windows fold case by default:
// a sync down that writes dir/X.txt writes over dir/x.txt there.

// caseFoldsAt reports whether the local folder root takes two names that
// differ only by case as one file. It goes by the system (macOS and
// Windows fold case by default); tests replace it.
var caseFoldsAt = func(string) bool { return systemFoldsCase(runtime.GOOS) }

func systemFoldsCase(goos string) bool { return goos == "darwin" || goos == "windows" }

// caseTwins refuses a source with two files whose names differ only by
// case, for a destination folder that folds case: one would replace the
// other. Excluded files and links are not copied, so they do not count.
func caseTwins(sf map[string]syncFile, exclude []string, srcName, dstName string) error {
	rels := make([]string, 0, len(sf))
	for rel, f := range sf {
		if !f.Skip && !excluded(rel, exclude) {
			rels = append(rels, rel)
		}
	}
	sort.Strings(rels)
	seen := make(map[string]string, len(rels))
	for _, rel := range rels {
		k := strings.ToLower(rel)
		if first, ok := seen[k]; ok {
			return out.Errf(out.ExitConflict, "CASE_NAME_CONFLICT", "rename one of them on the source, or leave one out with --exclude, then sync again",
				"%s holds %q and %q, names that differ only by case; %s does not tell them apart, so one would replace the other; nothing was copied or deleted", srcName, first, rel, dstName)
		}
		seen[k] = rel
	}
	return nil
}
