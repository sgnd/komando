package cli

import (
	"regexp"
	"slices"
	"strings"
)

// ghRepoSlug is a repository as gh's -R takes it, written out:
// [HOST/]OWNER/REPO, each part starting with a letter or a digit and made
// of letters, digits, dot, dash and underscore. A part that starts with a
// dash is another flag, and a part of dots only is a path.
var ghRepoSlug = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*/){1,2}[A-Za-z0-9][A-Za-z0-9._-]*$`)

// literalWord says whether the shell hands the word w, written with its
// quotes, to its program as it stands: no $, backtick, backslash, glob
// character, brace, ~ or !, so only plain text and quotes around it.
func literalWord(w string) bool {
	return !strings.ContainsAny(w, "$`\\*?[]{}~!")
}

// ghRepoValues are the words of line, as komandoPathWord finds them, that
// are the value of the -R or --repo flag of the program gh (-R V, -RV,
// -R=V, --repo V, --repo=V) written out as ghRepoSlug. Each flag gives its
// value once, by its place on the line. With readOnly the gh command must
// also have its group and verb written out and write no local file
// (ghReadsOnly). Another program's -R is a flag of its own.
func ghRepoValues(line string, readOnly bool) []string {
	var found []string
	for _, seg := range splitShell(line) {
		raw := rawWords(seg)
		words := shellWords(strings.Join(raw, " "))
		if len(raw) != len(words) {
			continue
		}
		prog, args := program(words)
		first := len(words) - len(args)
		if prog != "gh" || first < 1 || !literalWord(raw[first-1]) {
			continue
		}
		if readOnly && (len(args) < 2 || !literalWord(raw[first]) || !literalWord(raw[first+1]) || !ghReadsOnly(args)) {
			continue
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			at, v := -1, ""
			switch {
			case (a == "-R" || a == "--repo") && i+1 < len(args):
				i++ // the next word is this flag's value, not a flag
				at, v = first+i, args[i]
			case strings.HasPrefix(a, "--repo="):
				at, v = first+i, a[len("--repo="):]
			case strings.HasPrefix(a, "-R") && len(a) > 2:
				at, v = first+i, strings.TrimPrefix(a[2:], "=")
			}
			if at < 0 || !literalWord(raw[at]) || !ghRepoSlug.MatchString(v) {
				continue
			}
			for _, m := range komandoPathWord.FindAllStringSubmatch(raw[at], -1) {
				found = append(found, m[1])
			}
		}
	}
	return found
}

// ghSlugWords are the repositories of line that name no file: the -R and
// --repo values of a gh command that writes no local file.
func ghSlugWords(line string) []string { return ghRepoValues(line, true) }

// ghRepoValue says whether w is the -R or --repo value of a gh command of
// line, whether or not that command writes a file.
func ghRepoValue(line, w string) bool { return slices.Contains(ghRepoValues(line, false), w) }

// ghSlugOnly says whether every word w of line that komandoPathWord finds
// is a repository given to gh (ghSlugWords), so w names no file.
func ghSlugOnly(line, w string) bool {
	slugs := 0
	for _, s := range ghSlugWords(line) {
		if s == w {
			slugs++
		}
	}
	named := 0
	for _, m := range komandoPathWord.FindAllStringSubmatch(line, -1) {
		if m[1] == w {
			named++
		}
	}
	return slugs > 0 && named <= slugs
}
