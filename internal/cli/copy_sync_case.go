package cli

import (
	"runtime"
	"sort"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/sgnd/komando/internal/out"
)

// Names that differ only by case, or by how an accent is written. macOS
// and Windows fold case by default, and macOS takes é written as one
// letter (NFC) or as e and an accent (NFD) as one name: a sync down that
// writes dir/X.txt writes over dir/x.txt there.

// caseFoldsAt reports whether the local folder root takes two names that
// differ only by case as one file. It goes by the system (macOS and
// Windows fold case by default); tests replace it.
var caseFoldsAt = func(string) bool { return systemFoldsCase(runtime.GOOS) }

func systemFoldsCase(goos string) bool { return goos == "darwin" || goos == "windows" }

// dropsTrailingDots reports whether the local file system drops a dot or a
// space at the end of each part of a name (Windows does: dir./x.txt is
// dir/x.txt). It goes by the system; tests replace it.
var dropsTrailingDots = func() bool { return runtime.GOOS == "windows" }

// foldName is rel as a folder that folds names compares it: case folded
// as Unicode does in full, as APFS does (ſ is s, ß is ss, ﬁ is fi; İ
// stays apart from i), with each accented letter written one way (NFC).
// Windows folds fewer letters (ß and ss are two names there): it keeps a
// few more files and refuses a few more twins than it must. Lower case
// after the fold: x/text folds Cherokee by swapping case (ꭰ to Ꭰ, Ꭰ to
// ꭰ), not to one form, and APFS takes each pair as one name. The name is
// put in one spelling (NFD) before the fold: U+0345 (iota subscript) is a
// mark that the fold turns into the letter ι, so folding first gives two
// keys to names APFS takes as one when that mark and an accent swap places.
func foldName(rel string) string {
	return norm.NFC.String(strings.ToLower(cases.Fold().String(norm.NFD.String(rel))))
}

// dropDots is rel as Windows writes it: each part of the name without the
// dots and spaces at its end (dir./x.txt is dir/x.txt). A part made only of
// them stays as it is.
func dropDots(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		if t := strings.TrimRight(p, ". "); t != "" {
			parts[i] = t
		}
	}
	return strings.Join(parts, "/")
}

// keepName is the name --delete compares a destination file by: a
// destination name that is a source name by this key is kept on every
// system, where the folder folds names it is the file the copy writes.
func keepName(rel string) string { return foldName(dropDots(rel)) }

// caseTwins refuses a source with two files whose names differ only by
// case, accent spelling or (where the system drops them) a dot or space at
// the end of a part, for a destination folder that folds case: one
// would replace the other. Excluded files and links are not copied, so
// they do not count.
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
		k := foldName(rel)
		if dropsTrailingDots() {
			k = keepName(rel)
		}
		if first, ok := seen[k]; ok {
			// %+q: two spellings of an accent print the same otherwise
			return out.Errf(out.ExitConflict, "CASE_NAME_CONFLICT", "rename one of them on the source, or leave one out with --exclude, then run `komando copy SOURCE DESTINATION --sync --dry-run` again",
				"%s holds %+q and %+q, names that differ only by case, accent spelling or a dot or space at the end of a part; %s does not tell them apart, so one would replace the other; nothing was copied or deleted", srcName, first, rel, dstName)
		}
		seen[k] = rel
	}
	return nil
}
