package cli

import (
	"path/filepath"
	"slices"
	"strings"
)

// Reading and writing are two questions. The guard lets an AI agent read a
// few files in a folder it keeps (an ssh config, known_hosts, a public
// key, docker's settings): secretPath answers whether an agent may read a
// path, with those exceptions. homeWriteWhy answers whether it may write
// one, without any: an agent writes nothing in those folders, so a read
// exception never opens a write. What ssh, docker or komando trust there
// runs later as the person, without the agent's marker.

// homeWriteWhy says why an AI agent may not write w, a path or glob as a
// line names it (read from cwd), or "": it is in a folder secretPath
// guards (protectedDirs), as named or where the folder really is, or it is
// where one of linkedFiles really is.
func homeWriteWhy(cl *call, w, home, cwd string, glob bool) string {
	if w == "" {
		return ""
	}
	pats := []string{w}
	if glob {
		var whole bool
		if pats, whole = expandBraces(w); !whole {
			return braceLimitWhy
		}
	}
	forms := homeWriteForms(cl, home)
	for _, pat := range pats {
		p := guardPathAt(cl, pat, home, cwd)
		if !filepath.IsAbs(p) {
			continue
		}
		cands := withReal(nil, p)
		if glob {
			m, _ := filepath.Glob(p)
			cands = withReal(cands, m[:min(len(m), 500)]...)
		}
		for _, q := range cands {
			for _, c := range []string{q, underHome(q, home)} {
				// c in f.d, with names folded where the file system folds
				// them: c is folded once for every form, each form once per
				// check (homeWriteForms)
				fc := c
				if caseFoldFS {
					fc = foldCase(c)
				}
				for _, f := range forms {
					if pathIn(c, f.d) || caseFoldFS && pathIn(fc, f.folded) {
						return f.why()
					}
					// globUnder's answer counts only for a glob, and it
					// changes nothing (it only reads), so it runs only then
					if glob {
						if _, ok := globUnder(c, f.d, home); ok {
							return f.why()
						}
					}
				}
			}
		}
	}
	return ""
}

// homeWriteForm is a form d of a place homeWriteWhy checks (homePlace.forms),
// with d folded by foldCase where the file system folds names
// (caseFoldFS), else d itself.
type homeWriteForm struct {
	pl        homePlace
	d, folded string
	later     bool // pl is one of runLaterPlaces
}

// why is homeWriteWhy's answer for a path at f: where it is, after
// runLaterMark for runLaterPlaces.
func (f homeWriteForm) why() string {
	if f.later {
		return runLaterMark + f.pl.in(f.d)
	}
	return f.pl.in(f.d)
}

// homeWriteForms are the forms of protectedDirPlaces, linkedPlaces and
// runLaterPlaces, in their order, each folded once per check: kept
// (keptFor) on the same inputs as those places, the home folder,
// KOMANDO_HOME and runLaterKey.
func homeWriteForms(cl *call, home string) []homeWriteForm {
	key := keptKey{"home write forms", home, cl.getenv("KOMANDO_HOME"), runLaterKey(cl)}
	return slices.Clip(keptFor(key, func() []homeWriteForm {
		var l []homeWriteForm
		kept := append(protectedDirPlaces(cl, home), linkedPlaces(home)...)
		for i, pl := range append(kept, runLaterPlaces(cl, home)...) {
			for _, d := range pl.forms() {
				f := homeWriteForm{pl: pl, d: d, folded: d, later: i >= len(kept)}
				if caseFoldFS {
					f.folded = foldCase(d)
				}
				l = append(l, f)
			}
		}
		return l
	}))
}

// homeFolderItself says whether w (read from cwd) names a folder
// homeWriteWhy guards itself, as named or where it really is, not a path
// in it: mkdir -p ~/.ssh or ~/Library/LaunchAgents makes the folder and
// writes nothing in it.
func homeFolderItself(cl *call, w, home, cwd string) bool {
	p := guardPathAt(cl, w, home, cwd)
	for _, pl := range append(protectedDirPlaces(cl, home), runLaterPlaces(cl, home)...) {
		for _, d := range pl.forms() {
			if p == d || caseFoldFS && foldCase(p) == foldCase(d) {
				return true
			}
		}
	}
	return false
}

func refuseHomeWrite(w, why string) guardDecision {
	if where, ok := strings.CutPrefix(why, runLaterMark); ok {
		return refuseRunLaterWrite(w, where)
	}
	return deny("%s is %s, where an AI agent writes nothing: it holds keys, credentials or settings that ssh, docker, cloud tools or komando trust; ask the user to do it", w, why)
}

// plainMkdir says whether a mkdir's options are only -p and -v: -m 777
// would make a new folder that others can write to.
func plainMkdir(words []string) bool {
	for _, w := range words {
		switch w {
		case "-p", "-v", "-pv", "-vp", "--parents", "--verbose", "--":
		default:
			if strings.HasPrefix(w, "-") {
				return false
			}
		}
	}
	return true
}

// writtenNames are the file names a value that names a written file can
// give: the value, and for a program's argument the part after = and each
// part after a short option's letters (-ft/x gives t/x and /x).
func writtenNames(v string, redirect bool) []string {
	names := []string{v}
	if redirect {
		return names
	}
	if i := strings.IndexByte(v, '='); i > 0 {
		names = append(names, v[i+1:])
	}
	if len(v) > 2 && v[0] == '-' && v[1] != '-' {
		for k := 2; k < len(v); k++ {
			names = append(names, v[k:])
			if c := v[k]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
				break
			}
		}
	}
	return names
}
