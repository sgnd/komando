package cli

import (
	"regexp"
	"slices"
	"strings"
)

// ghRepoSlug is a repository as gh's -R takes it, written out:
// [HOST/]OWNER/REPO in letters, digits, dot, dash and underscore.
var ghRepoSlug = regexp.MustCompile(`^([A-Za-z0-9._-]+/){1,2}[A-Za-z0-9._-]+$`)

// literalWord says whether the shell hands the word w, written with its
// quotes, to its program as it stands: no $, backtick, backslash, glob
// character, brace, ~ or !, so only plain text and quotes around it.
func literalWord(w string) bool {
	return !strings.ContainsAny(w, "$`\\*?[]{}~!")
}

// ghSlugWords are the words of line, as komandoPathWord finds them, that
// are the value of gh's -R or --repo (-R V, -RV, -R=V, --repo V, --repo=V)
// and name a repository, not a file: written out as ghRepoSlug with no .
// or .. part, in a gh command whose program, group and verb are written
// out and that writes no local file (ghReadsOnly). Another program's -R is
// a flag of its own.
func ghSlugWords(line string) []string {
	var found []string
	for _, seg := range splitShell(line) {
		raw := rawWords(seg)
		words := shellWords(strings.Join(raw, " "))
		if len(raw) != len(words) {
			continue
		}
		prog, args := program(words)
		first := len(words) - len(args)
		if prog != "gh" && !strings.HasSuffix(prog, "/gh") || first < 1 || len(args) < 2 || !literalWord(raw[first-1]) ||
			!literalWord(raw[first]) || !literalWord(raw[first+1]) || !ghReadsOnly(args) {
			continue
		}
		for i, a := range args {
			at, v := -1, ""
			switch {
			case (a == "-R" || a == "--repo") && i+1 < len(args):
				at, v = first+i+1, args[i+1]
			case strings.HasPrefix(a, "--repo="):
				at, v = first+i, a[len("--repo="):]
			case strings.HasPrefix(a, "-R") && len(a) > 2:
				at, v = first+i, strings.TrimPrefix(a[2:], "=")
			}
			if at < 0 || !literalWord(raw[at]) || !ghRepoSlug.MatchString(v) ||
				slices.ContainsFunc(strings.Split(v, "/"), func(p string) bool { return p == "." || p == ".." }) {
				continue
			}
			for _, m := range komandoPathWord.FindAllStringSubmatch(raw[at], -1) {
				found = append(found, m[1])
			}
		}
	}
	return found
}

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
