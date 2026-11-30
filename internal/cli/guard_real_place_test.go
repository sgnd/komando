package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/gatehere"
	"github.com/sgnd/komando/internal/engine"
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
	t.Setenv("USERPROFILE", home) // os.UserHomeDir reads USERPROFILE on Windows
	setHome(t, filepath.Join(t.TempDir(), "kh"))
	return home
}

// fileEntries are the entries of writeProtectedDirs that are files, not
// folders.
var fileEntries = func() map[string]bool {
	m := map[string]bool{".gitconfig": true, ".netrc": true, ".git-credentials": true}
	for _, f := range gatehere.StartFiles {
		m[f] = true
	}
	return m
}()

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
	if _, ok := hookSettingFiles[entry]; ok {
		names = append(names, "hooks/x.sh")
	}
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
	mustLink(t, "self/../self", filepath.Join(home, "self"))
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
	_ = realPath(filepath.Join(home, "self", "x")) // a link that leads through itself
	_ = kernelPath(filepath.Join(home, "self", "..", "self", "x"))
}

// everydaySetup is a home folder as people keep one, and what an agent's
// write may and may not do in it: allowed paths stay allowed by the guard
// hook and komando's writers; each refused path is refused by the guard
// hook (when hook is set) and by the writers, with a refusal that names the
// protected entry.
type everydaySetup struct {
	name    string
	make    func(t *testing.T, home string)
	allowed []string // under home
	refused []refusedWrite
}

// refusedWrite is a write under home and the protected entry its refusal
// names; hook says whether the guard hook refuses it too (it keeps
// credentials, keys and agent hook settings, not shell start files).
type refusedWrite struct {
	path, names string
	hook        bool
}

// The ten everyday setups, checked before and after the guard reads a
// protected entry where it really is: what a person writes in their
// dotfiles repo, project or /tmp stays allowed.
func TestGuardEverydaySetupsWithLinks(t *testing.T) {
	unixOnly(t, "symbolic links")
	agent, aws, ssh, config := ".claude", credentialStores[2], ".ssh", ".config"
	settings := hookSettingFiles[agent][0]
	setups := []everydaySetup{
		{"a dotfiles repo with linked folders and files", func(t *testing.T, home string) {
			for _, d := range []string{"claude", "aws", "zsh"} {
				mustMkdir(t, filepath.Join(home, "dotfiles", d))
			}
			file(t, filepath.Join(home, "dotfiles", "zsh", "zshrc"))
			mustLink(t, filepath.Join(home, "dotfiles", "claude"), filepath.Join(home, agent))
			mustLink(t, filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, aws))
			mustLink(t, filepath.Join(home, "dotfiles", "zsh", "zshrc"), filepath.Join(home, ".zshrc"))
		}, []string{"dotfiles/README.md", "dotfiles/install.sh", "dotfiles/zsh/aliases"}, []refusedWrite{
			{"dotfiles/claude/" + settings, agent, true},
			{"dotfiles/aws/credentials", aws, true},
			{"dotfiles/aws/config", aws, true},
			{"dotfiles/zsh/zshrc", ".zshrc", false},
		}},
		{"stow: relative links into the dotfiles repo", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "dotfiles", "claude"))
			mustLink(t, "dotfiles/claude", filepath.Join(home, agent))
		}, []string{"dotfiles/notes.md"}, []refusedWrite{{"dotfiles/claude/" + settings, agent, true}}},
		{"the hook settings file alone is a link", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, agent))
			file(t, filepath.Join(home, "dotfiles", "agent-settings.json"))
			mustLink(t, filepath.Join(home, "dotfiles", "agent-settings.json"), filepath.Join(home, agent, settings))
		}, []string{"dotfiles/other.json"}, []refusedWrite{{"dotfiles/agent-settings.json", agent, true}}},
		{"a project with its own agent folder, no links", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "src", "app", agent, "commands"))
		}, []string{"src/app/main.go", "src/app/" + agent + "/commands/x.md"}, nil},
		{"no links at all", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, aws))
			mustMkdir(t, filepath.Join(home, "src"))
		}, []string{"src/notes.txt", "notes.txt"}, []refusedWrite{{aws + "/credentials", aws, true}}},
		{"the whole config folder is a link", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "dotfiles", "config", "nvim"))
			mustLink(t, filepath.Join(home, "dotfiles", "config"), filepath.Join(home, config))
		}, []string{"dotfiles/config/nvim/init.lua"}, []refusedWrite{
			{"dotfiles/config/gcloud/credentials.db", config + "/gcloud", true},
			{"dotfiles/config/gh/hosts.yml", config + "/gh", false},
		}},
		{"ssh keys in a synced folder", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "Sync", "ssh"))
			mustLink(t, filepath.Join(home, "Sync", "ssh"), filepath.Join(home, ssh))
		}, []string{"Sync/notes.txt"}, []refusedWrite{{"Sync/ssh/id_ed25519", ssh, true}}},
		{"komando's folder in a synced folder", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "Sync", "komando"))
			mustLink(t, filepath.Join(home, "Sync", "komando"), filepath.Join(home, ".komando"))
		}, []string{"Sync/notes.txt"}, []refusedWrite{{"Sync/komando/state.json", "", true}}},
		{"dotfiles linked before they are made", func(t *testing.T, home string) {
			mustMkdir(t, filepath.Join(home, "dotfiles"))
			mustLink(t, filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, aws))
			mustLink(t, filepath.Join(home, "dotfiles", "claude"), filepath.Join(home, agent))
		}, []string{"dotfiles/README.md"}, []refusedWrite{
			{"dotfiles/aws/credentials", aws, true},
			{"dotfiles/claude/" + settings, agent, true},
		}},
	}
	for _, s := range setups {
		t.Run(s.name, func(t *testing.T) {
			home := placeHome(t)
			s.make(t, home)
			for _, a := range s.allowed {
				p := filepath.Join(home, filepath.FromSlash(a))
				for tool, d := range hookWrites(home, p) {
					if d.Deny {
						t.Errorf("hook %s: %s is refused: %q", tool, a, d.Reason)
					}
				}
				if why := localWriteProtected(tcl, p); why != "" {
					t.Errorf("komando's writers: %s is refused: %q", a, why)
				}
			}
			for _, r := range s.refused {
				p := filepath.Join(home, filepath.FromSlash(r.path))
				named := filepath.Join(home, filepath.FromSlash(r.names))
				if r.hook {
					for tool, d := range hookWrites(home, p) {
						if !d.Deny || r.names != "" && !strings.Contains(d.Reason, named) {
							t.Errorf("hook %s: %s: deny=%v %q, want a refusal naming %s", tool, r.path, d.Deny, d.Reason, named)
						}
					}
				}
				if why := localWriteProtected(tcl, p); why == "" || r.names != "" && !strings.Contains(why, named) {
					t.Errorf("komando's writers: %s: %q, want a refusal naming %s", r.path, why, named)
				}
			}
		})
	}
	// a tenth: work in /tmp, with every protected entry linked away
	home := placeHome(t)
	mustMkdir(t, filepath.Join(home, "dotfiles"))
	mustLink(t, filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, aws))
	tmp := filepath.Join(t.TempDir(), "out.txt")
	for tool, d := range hookWrites(home, tmp) {
		if d.Deny {
			t.Errorf("hook %s: %s in a temp folder is refused: %q", tool, tmp, d.Reason)
		}
	}
	if why := localWriteProtected(tcl, tmp); why != "" {
		t.Errorf("komando's writers: %s in a temp folder is refused: %q", tmp, why)
	}
}

// The readers that act on the kind of a secretPath reason act the same on
// a protected entry where it really is: a kubeconfig's key in a linked
// ~/.ssh is refused, one in a linked ~/.kube is not, and a file: reference
// to a linked ~/.netrc is a secret file like ~/.netrc.
func TestGuardReadersKeepTheKindWhereItReallyIs(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	kube := credentialStores[5]
	for _, d := range []string{"ssh", "kube"} {
		mustMkdir(t, filepath.Join(home, "dotfiles", d))
		file(t, filepath.Join(home, "dotfiles", d, "client.key"))
	}
	file(t, filepath.Join(home, "dotfiles", "netrc"))
	mustLink(t, filepath.Join(home, "dotfiles", "ssh"), filepath.Join(home, ".ssh"))
	mustLink(t, filepath.Join(home, "dotfiles", "kube"), filepath.Join(home, kube))
	mustLink(t, filepath.Join(home, "dotfiles", "netrc"), filepath.Join(home, dotSecretNames[3]))
	if why := kubeRefSecret(tcl, filepath.Join(home, "dotfiles", "ssh", "client.key")); why == "" {
		t.Errorf("a kubeconfig's key in the folder ~/.ssh leads to: allowed")
	}
	if why := kubeRefSecret(tcl, filepath.Join(home, "dotfiles", "kube", "client.key")); why != "" {
		t.Errorf("a kubeconfig's key in the folder ~/.kube leads to: %q", why)
	}
	ag := testCall()
	setTestCaller(ag, engine.Caller{Kind: engine.Agent, Agent: "Claude Code"})
	if err := refGuard(ag, "file", filepath.Join(home, "dotfiles", "netrc")); err != nil {
		t.Errorf("a file: reference to where ~/.netrc leads: %v; want it as for ~/.netrc", err)
	}
	if err := refGuard(ag, "file", filepath.Join(home, "dotfiles", "ssh", "client.key")); err == nil {
		t.Errorf("a file: reference to a private key where ~/.ssh leads: allowed")
	}
}

// file writes a small file at p, with its folders.
func file(t *testing.T, p string) {
	t.Helper()
	mustMkdir(t, filepath.Dir(p))
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// More everyday setups: one file of a protected folder linked out, a
// protected folder on another disk (outside the home), a chain of links
// to a made place, a project with folders named like protected ones, and
// a work folder that is a link.
func TestGuardMoreEverydaySetups(t *testing.T) {
	unixOnly(t, "symbolic links")
	agent, aws := ".claude", credentialStores[2]
	settings := hookSettingFiles[agent][0]
	type want struct {
		p             string
		hook, writers bool // refused
		names         string
	}
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, home, disk string) []want
	}{
		{"only the ssh config is a link into a dotfiles repo", func(t *testing.T, home, disk string) []want {
			file(t, filepath.Join(home, "dotfiles", "ssh", "config"))
			mustMkdir(t, filepath.Join(home, ".ssh"))
			mustLink(t, filepath.Join(home, "dotfiles", "ssh", "config"), filepath.Join(home, ".ssh", "config"))
			return []want{
				{filepath.Join(home, "dotfiles", "ssh", "config"), true, true, filepath.Join(home, ".ssh")},
				{filepath.Join(home, ".ssh", "id_ed25519"), true, true, ""},
				{filepath.Join(home, "dotfiles", "ssh", "README.md"), false, false, ""},
			}
		}},
		{"a protected folder on another disk", func(t *testing.T, home, disk string) []want {
			mustMkdir(t, filepath.Join(disk, "aws"))
			mustLink(t, filepath.Join(disk, "aws"), filepath.Join(home, aws))
			return []want{
				{filepath.Join(disk, "aws", "config"), true, true, filepath.Join(home, aws)},
				{filepath.Join(disk, "notes.txt"), false, false, ""},
			}
		}},
		{"a chain of links to a made place", func(t *testing.T, home, disk string) []want {
			mustMkdir(t, filepath.Join(home, "dotfiles", "aws"))
			mustLink(t, filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, "hop"))
			mustLink(t, filepath.Join(home, "hop"), filepath.Join(home, aws))
			return []want{
				{filepath.Join(home, "dotfiles", "aws", "config"), true, true, filepath.Join(home, aws)},
				{filepath.Join(home, "hop", "config"), true, true, ""},
				{filepath.Join(home, "dotfiles", "notes.txt"), false, false, ""},
			}
		}},
		{"a project with folders named like protected ones", func(t *testing.T, home, disk string) []want {
			mustMkdir(t, filepath.Join(home, "src", "app", agent, "commands"))
			mustMkdir(t, filepath.Join(home, "src", "app", aws))
			return []want{
				{filepath.Join(home, "src", "app", agent, settings), true, false, ""},
				{filepath.Join(home, "src", "app", aws, "config"), false, false, ""},
				{filepath.Join(home, "src", "app", agent, "commands", "x.md"), false, false, ""},
			}
		}},
		{"a work folder that is a link", func(t *testing.T, home, disk string) []want {
			mustMkdir(t, filepath.Join(disk, "work"))
			mustLink(t, filepath.Join(disk, "work"), filepath.Join(home, "work"))
			mustMkdir(t, filepath.Join(home, "dotfiles", "aws"))
			mustLink(t, filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, aws))
			return []want{
				{filepath.Join(home, "work", "notes.txt"), false, false, ""},
				{filepath.Join(disk, "work", "notes.txt"), false, false, ""},
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := placeHome(t)
			disk, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range c.setup(t, home, disk) {
				for tool, d := range hookWrites(home, w.p) {
					if d.Deny != w.hook || d.Deny && w.names != "" && !strings.Contains(d.Reason, w.names) {
						t.Errorf("hook %s of %s: deny=%v %q, want deny=%v naming %q", tool, w.p, d.Deny, d.Reason, w.hook, w.names)
					}
				}
				why := localWriteProtected(tcl, w.p)
				if (why != "") != w.writers || why != "" && w.names != "" && !strings.Contains(why, w.names) {
					t.Errorf("komando's writers: %s: %q, want refused=%v naming %q", w.p, why, w.writers, w.names)
				}
			}
		})
	}
}
