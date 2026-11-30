package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The guard checks a protected folder by where it really is, not only by
// its name: a protected home folder or file that is a link (a dotfiles
// repo, a synced folder) is protected where the link leads too, whether
// that place exists yet or not, and a written path that is a link is read
// where it leads, whether that exists yet or not. The protected names are
// built from the guard's own lists, never written out here.

// placeHome is a fresh home for one case: HOME points at it, written as
// the system names it (no link in front), and komando's data stays in a
// temp folder of its own.
func placeHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	setHome(t, filepath.Join(t.TempDir(), "kh"))
	return home
}

// fileEntries are the entries of writeProtectedDirs that are files, not
// folders.
var fileEntries = map[string]bool{
	".gitconfig": true, ".netrc": true, ".git-credentials": true, ".zshrc": true, ".zshenv": true, ".zprofile": true,
	".zlogin": true, ".bashrc": true, ".bash_profile": true, ".bash_login": true, ".profile": true,
}

// protectedEntries are every protected home entry the guard and komando's
// writers keep an AI agent's writes from: writeProtectedDirs and komando's
// own folder.
func protectedEntries() []string {
	return append([]string{".komando"}, writeProtectedDirs...)
}

// entryFiles are the names written in a protected folder entry: a plain
// file, and the files the guard hook keeps by name there (an agent's hook
// settings, a private key, docker's credentials).
func entryFiles(entry string) []string {
	names := []string{"f"}
	names = append(names, hookSettingFiles[entry]...)
	switch entry {
	case ".ssh":
		names = append(names, "id_ed25519")
	case ".docker":
		names = append(names, "config.json")
	}
	return names
}

// linkShape makes home/entry a link of one kind, and gives the path the
// link leads to.
type linkShape struct {
	name string
	make func(t *testing.T, home, named string) string
}

func mustMkdir(t *testing.T, d string) {
	t.Helper()
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustLink(t *testing.T, target, link string) {
	t.Helper()
	mustMkdir(t, filepath.Dir(link))
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic link here: %v", err)
	}
}

// slug is entry as one plain file name: .config/gcloud is config-gcloud.
func slug(entry string) string {
	return strings.ReplaceAll(strings.TrimPrefix(entry, "."), "/", "-")
}

var linkShapes = []linkShape{
	{"a link to a place that exists", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "dotfiles", slug(filepath.Base(named)))
		if fileEntries[filepath.Base(named)] {
			mustMkdir(t, filepath.Dir(target))
			if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			mustMkdir(t, target)
		}
		mustLink(t, target, named)
		return target
	}},
	{"a relative link to a place that exists", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "dotfiles", slug(filepath.Base(named)))
		if fileEntries[filepath.Base(named)] {
			mustMkdir(t, filepath.Dir(target))
			if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			mustMkdir(t, target)
		}
		rel, err := filepath.Rel(filepath.Dir(named), target)
		if err != nil {
			t.Fatal(err)
		}
		mustLink(t, rel, named)
		return target
	}},
	{"a link to a place not made yet", func(t *testing.T, home, named string) string {
		mustMkdir(t, filepath.Join(home, "later"))
		target := filepath.Join(home, "later", slug(filepath.Base(named)))
		mustLink(t, target, named)
		return target
	}},
	{"a relative link to a place not made yet", func(t *testing.T, home, named string) string {
		mustMkdir(t, filepath.Join(home, "later"))
		target := filepath.Join(home, "later", slug(filepath.Base(named)))
		rel, err := filepath.Rel(filepath.Dir(named), target)
		if err != nil {
			t.Fatal(err)
		}
		mustLink(t, rel, named)
		return target
	}},
	{"a link into a folder not made yet", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "gone", "a", slug(filepath.Base(named)))
		mustLink(t, target, named)
		return target
	}},
	{"a chain of links to a place not made yet", func(t *testing.T, home, named string) string {
		mustMkdir(t, filepath.Join(home, "later"))
		target := filepath.Join(home, "later", slug(filepath.Base(named)))
		hop := filepath.Join(home, "hop", slug(filepath.Base(named)))
		mustLink(t, target, hop)
		mustLink(t, hop, named)
		return target
	}},
	{"a link with .. to a place not made yet", func(t *testing.T, home, named string) string {
		mustMkdir(t, filepath.Join(home, "later", "sub"))
		target := filepath.Join(home, "later", slug(filepath.Base(named)))
		mustLink(t, filepath.Join(home, "later", "sub", "..", slug(filepath.Base(named))), named)
		return target
	}},
}

// writeAt is where a write into the protected entry lands for the file
// name f: the entry itself for a file entry, else f in it.
func writeAt(entry, base, f string) string {
	if fileEntries[entry] {
		return base
	}
	return filepath.Join(base, f)
}

// hookWrites are the guard hook's answers to an agent's write of p: with
// its Write tool and with a shell redirect.
func hookWrites(home, p string) map[string]guardDecision {
	return map[string]guardDecision{
		"Write": checkTool(tcl, "Write", map[string]any{"file_path": p, "content": "x"}, home, home),
		"Bash":  checkTool(tcl, "Bash", map[string]any{"command": "echo x > '" + p + "'"}, home, home),
	}
}

// For every protected entry and every kind of link, a write where the
// link leads gets the guard hook's answer for the same write by the
// entry's name, and komando's own writers refuse it, naming the entry.
func TestGuardProtectedEntryWhereItReallyIs(t *testing.T) {
	unixOnly(t, "symbolic links")
	for _, entry := range protectedEntries() {
		for _, shape := range linkShapes {
			t.Run(slug(entry)+"/"+shape.name, func(t *testing.T) {
				home := placeHome(t)
				named := filepath.Join(home, filepath.FromSlash(entry))
				target := shape.make(t, home, named)
				for _, f := range entryFiles(entry) {
					byName, byPlace := writeAt(entry, named, f), writeAt(entry, target, f)
					want, got := hookWrites(home, byName), hookWrites(home, byPlace)
					for tool, w := range want {
						if g := got[tool]; g.Deny != w.Deny {
							t.Errorf("hook %s of %s (where %s leads): deny=%v %q; by its name %s: deny=%v %q",
								tool, byPlace, named, g.Deny, g.Reason, byName, w.Deny, w.Reason)
						}
						if g := got[tool]; g.Deny && !strings.Contains(g.Reason, named) && entry != ".komando" {
							t.Errorf("hook %s of %s: the refusal does not name %s: %q", tool, byPlace, named, g.Reason)
						}
					}
					why := localWriteProtected(tcl, byPlace)
					if why == "" {
						t.Errorf("komando's writers: %s (where %s leads) is allowed", byPlace, named)
					} else if entry != ".komando" && !strings.Contains(why, named) {
						t.Errorf("komando's writers: %s: the refusal does not name %s: %q", byPlace, named, why)
					}
					if fileEntries[entry] {
						break
					}
				}
			})
		}
	}
}

// The protected entries the guard hook keeps by name are refused where
// they really are, so the test above is not empty: credential stores, a
// private key, docker's credentials, every agent's hook settings, komando's
// data.
func TestGuardHookKeepsProtectedEntriesWhereTheyAre(t *testing.T) {
	unixOnly(t, "symbolic links")
	var cases [][2]string
	for _, d := range credentialStores {
		cases = append(cases, [2]string{d, "f"})
	}
	cases = append(cases, [2]string{".ssh", "id_ed25519"}, [2]string{".docker", "config.json"}, [2]string{".komando", "state.json"})
	for dir, files := range hookSettingFiles {
		for _, f := range files {
			cases = append(cases, [2]string{dir, f})
		}
	}
	for _, c := range cases {
		for _, shape := range linkShapes {
			t.Run(slug(c[0])+"/"+c[1]+"/"+shape.name, func(t *testing.T) {
				home := placeHome(t)
				target := shape.make(t, home, filepath.Join(home, filepath.FromSlash(c[0])))
				for tool, d := range hookWrites(home, filepath.Join(target, c[1])) {
					if !d.Deny {
						t.Errorf("hook %s: a write of %s in %s (where %s leads) is allowed", tool, c[1], target, c[0])
					}
				}
			})
		}
	}
}

// A protected file that is a link on its own (a dotfiles repo links the
// hook settings file, not the folder) is protected where it leads.
func TestGuardHookSettingsFileThatIsALink(t *testing.T) {
	unixOnly(t, "symbolic links")
	for dir, files := range hookSettingFiles {
		for _, f := range files {
			home := placeHome(t)
			mustMkdir(t, filepath.Join(home, dir))
			for _, made := range []bool{true, false} {
				target := filepath.Join(home, "dotfiles", slug(dir)+"-"+f)
				named := filepath.Join(home, dir, f)
				os.Remove(named)
				os.Remove(target)
				if made {
					mustMkdir(t, filepath.Dir(target))
					if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				mustLink(t, target, named)
				for tool, d := range hookWrites(home, target) {
					if !d.Deny || !strings.Contains(d.Reason, named) {
						t.Errorf("hook %s: %s (where %s leads, made %v): deny=%v %q, want a refusal naming it", tool, target, named, made, d.Deny, d.Reason)
					}
				}
				other := filepath.Join(home, "dotfiles", "README.md")
				for tool, d := range hookWrites(home, other) {
					if d.Deny {
						t.Errorf("hook %s: %s, another file of the dotfiles repo, is refused: %q", tool, other, d.Reason)
					}
				}
			}
		}
	}
}

// A written path that is itself a link, to a place in a protected folder
// that is not made yet, is read where it leads: writing it makes that
// file. The same when the protected folder is itself a link not made yet.
func TestGuardWrittenLinkToAPlaceNotMadeYet(t *testing.T) {
	unixOnly(t, "symbolic links")
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, home string) (link string)
	}{
		{"into a credential store", func(t *testing.T, home string) string {
			store := filepath.Join(home, filepath.FromSlash(credentialStores[2]))
			mustMkdir(t, store)
			link := filepath.Join(home, "proj", "x")
			mustLink(t, filepath.Join(store, "credentials"), link)
			return link
		}},
		{"to an agent's hook settings", func(t *testing.T, home string) string {
			for dir, files := range hookSettingFiles {
				mustMkdir(t, filepath.Join(home, dir))
				link := filepath.Join(home, "proj", "x")
				mustLink(t, filepath.Join(home, dir, files[0]), link)
				return link
			}
			return ""
		}},
		{"through a chain", func(t *testing.T, home string) string {
			store := filepath.Join(home, filepath.FromSlash(credentialStores[2]))
			mustMkdir(t, store)
			hop := filepath.Join(home, "proj", "hop")
			mustLink(t, filepath.Join(store, "credentials"), hop)
			link := filepath.Join(home, "proj", "x")
			mustLink(t, "hop", link)
			return link
		}},
		{"into a protected folder that is a link not made yet", func(t *testing.T, home string) string {
			mustMkdir(t, filepath.Join(home, "later"))
			mustLink(t, filepath.Join(home, "later", "aws"), filepath.Join(home, filepath.FromSlash(credentialStores[2])))
			link := filepath.Join(home, "proj", "x")
			mustLink(t, filepath.Join(home, "later", "aws", "credentials"), link)
			return link
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := placeHome(t)
			link := c.setup(t, home)
			for tool, d := range hookWrites(home, link) {
				if !d.Deny {
					t.Errorf("hook %s: a write of %s is allowed", tool, link)
				}
			}
			if why := localWriteProtected(tcl, link); why == "" {
				t.Errorf("komando's writers: a write of %s is allowed", link)
			}
		})
	}
}

// realPath reads a link whose target is not there yet as the system
// writes it: at the target. Links that never end stop after a limit.
func TestGuardRealPathFollowsALinkToAPlaceNotMadeYet(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	mustMkdir(t, filepath.Join(home, "later"))
	mustLink(t, filepath.Join(home, "later", "t"), filepath.Join(home, "l"))
	mustLink(t, "later/t2", filepath.Join(home, "rel"))
	mustLink(t, filepath.Join(home, "l"), filepath.Join(home, "chain"))
	mustLink(t, filepath.Join(home, "loop2"), filepath.Join(home, "loop1"))
	mustLink(t, filepath.Join(home, "loop1"), filepath.Join(home, "loop2"))
	for _, c := range []struct{ name, p, want string }{
		{"a link", filepath.Join(home, "l"), filepath.Join(home, "later", "t")},
		{"below a link", filepath.Join(home, "l", "a", "b"), filepath.Join(home, "later", "t", "a", "b")},
		{"a relative link", filepath.Join(home, "rel", "x"), filepath.Join(home, "later", "t2", "x")},
		{"a chain", filepath.Join(home, "chain", "x"), filepath.Join(home, "later", "t", "x")},
		{"no link", filepath.Join(home, "none", "x"), filepath.Join(home, "none", "x")},
	} {
		if got := realPath(c.p); got != c.want {
			t.Errorf("%s: realPath(%s) = %s, want %s", c.name, c.p, got, c.want)
		}
	}
	// a loop ends; the system cannot write there either
	_ = realPath(filepath.Join(home, "loop1", "x"))
}
