package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// A file of a protected folder that is a link on its own (the folder is a
// plain one, the file a link into a dotfiles repo: ssh's config is the
// common case) is protected where it leads. The names are built from the
// guard's own lists, never written out here.

// linkedFileCases are the files ssh, kubectl, gpg, docker and the cloud
// tools read in a protected home folder, each with whether a read where it
// leads is refused: only for a file that holds secrets (a settings file
// such as gpg.conf or the aws config is read where it leads, as ssh's
// config is).
func linkedFileCases() []struct {
	rel     string
	readOff bool
} {
	gnupg, aws, kube := credentialStores[0], credentialStores[2], credentialStores[5]
	return []struct {
		rel     string
		readOff bool
	}{
		{".ssh/config", false}, {".ssh/known_hosts", false}, {".ssh/authorized_keys", false},
		{".ssh/authorized_keys2", true}, {".ssh/rc", true}, {".ssh/environment", true},
		{kube + "/config", true}, {aws + "/config", false}, {aws + "/credentials", true},
		{gnupg + "/gpg-agent.conf", false}, {gnupg + "/gpg.conf", false}, {gnupg + "/dirmngr.conf", false},
		{gnupg + "/scdaemon.conf", false}, {".docker/config.json", true},
	}
}

// fileShapes make home/rel a link of one kind in its plain folder, and give
// the path the link leads to.
var fileShapes = []struct {
	name string
	make func(t *testing.T, home, named string) string
}{
	{"a link to a made file", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "dotfiles", slug(strings.TrimPrefix(named, home+"/")))
		file(t, target)
		mustLink(t, target, named)
		return target
	}},
	{"a relative link to a made file", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "dotfiles", slug(strings.TrimPrefix(named, home+"/")))
		file(t, target)
		rel, err := filepath.Rel(filepath.Dir(named), target)
		if err != nil {
			t.Fatal(err)
		}
		mustLink(t, rel, named)
		return target
	}},
	{"a chain of links to a made file", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "dotfiles", slug(strings.TrimPrefix(named, home+"/")))
		file(t, target)
		hop := filepath.Join(home, "hop", "x")
		mustLink(t, target, hop)
		mustLink(t, hop, named)
		return target
	}},
	{"a dangling link", func(t *testing.T, home, named string) string {
		mustMkdir(t, filepath.Join(home, "later"))
		target := filepath.Join(home, "later", slug(strings.TrimPrefix(named, home+"/")))
		mustLink(t, target, named)
		return target
	}},
	{"a chain of links to a file not made yet", func(t *testing.T, home, named string) string {
		target := filepath.Join(home, "gone", "a", "x")
		hop := filepath.Join(home, "hop", "x")
		mustLink(t, target, hop)
		mustLink(t, hop, named)
		return target
	}},
}

// hookReads are the guard hook's answers to an agent's read of p: with its
// Read tool and with cat.
func hookReads(home, p string) map[string]guardDecision {
	return map[string]guardDecision{
		"Read": checkTool(tcl, "Read", map[string]any{"file_path": p}, home, home),
		"Bash": checkTool(tcl, "Bash", map[string]any{"command": "cat '" + p + "'"}, home, home),
	}
}

// A write where the file leads is refused by the hook and komando's
// writers, naming the file; a read there gets the answer a read by the
// file's name gets; another file next to it stays open.
func TestGuardProtectedFileThatIsALink(t *testing.T) {
	unixOnly(t, "symbolic links")
	for _, f := range linkedFileCases() {
		for _, shape := range fileShapes {
			t.Run(slug(f.rel)+"/"+shape.name, func(t *testing.T) {
				home := placeHome(t)
				named := filepath.Join(home, filepath.FromSlash(f.rel))
				mustMkdir(t, filepath.Dir(named))
				target := shape.make(t, home, named)
				for tool, d := range hookWrites(home, target) {
					if !d.Deny || !strings.Contains(d.Reason, named) {
						t.Errorf("hook %s: a write of %s (where %s leads): deny=%v %q, want a refusal naming it", tool, target, named, d.Deny, d.Reason)
					}
				}
				if why := localWriteProtected(tcl, target); !strings.Contains(why, named) {
					t.Errorf("komando's writers: %s (where %s leads): %q, want a refusal naming it", target, named, why)
				}
				byName := hookReads(home, named)
				for tool, d := range hookReads(home, target) {
					if d.Deny != f.readOff || f.readOff && !byName[tool].Deny {
						t.Errorf("hook %s: a read of %s (where %s leads): deny=%v %q; by its name deny=%v, want %v", tool, target, named, d.Deny, d.Reason, byName[tool].Deny, f.readOff)
					}
				}
				other := filepath.Join(filepath.Dir(target), "README.md")
				for tool, d := range hookWrites(home, other) {
					if d.Deny {
						t.Errorf("hook %s: %s, next to where %s leads, is refused: %q", tool, other, named, d.Reason)
					}
				}
				if why := localWriteProtected(tcl, other); why != "" {
					t.Errorf("komando's writers: %s, next to where %s leads, is refused: %q", other, named, why)
				}
				for tool, d := range hookReads(home, other) {
					if d.Deny {
						t.Errorf("hook %s: a read of %s is refused: %q", tool, other, d.Reason)
					}
				}
			})
		}
	}
}

// A file of a protected folder that is a plain file, and a link out of a
// protected folder to a file of another name, keep their answers: the
// fix reads only the known files where they lead.
func TestGuardPlainProtectedFilesKeepTheirAnswers(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	ssh := filepath.Join(home, ".ssh")
	file(t, filepath.Join(ssh, "config"))
	file(t, filepath.Join(home, "dotfiles", "notes.txt"))
	mustLink(t, filepath.Join(home, "dotfiles", "notes.txt"), filepath.Join(ssh, "notes"))
	for tool, d := range hookReads(home, filepath.Join(ssh, "config")) {
		if d.Deny {
			t.Errorf("hook %s: a read of ssh's plain config is refused: %q", tool, d.Reason)
		}
	}
	for tool, d := range hookReads(home, filepath.Join(home, "dotfiles", "notes.txt")) {
		if d.Deny {
			t.Errorf("hook %s: a read of a dotfiles note is refused: %q", tool, d.Reason)
		}
	}
}

// The shell's write forms into ssh's folder are refused by the hook: an
// agent writes nothing there (authorized_keys, config and rc run as the
// person at the next ssh).
func TestGuardShellWriteFormsIntoTheSSHFolder(t *testing.T) {
	home := placeHome(t)
	mustMkdir(t, filepath.Join(home, ".ssh"))
	file(t, filepath.Join(home, "k.pub"))
	// a shell line names a path with / on every system: a \ there is an
	// escape (D:\a reads D:a)
	ssh, h := filepath.ToSlash(filepath.Join(home, ".ssh")), filepath.ToSlash(home)
	for _, line := range []string{
		"sort -o " + ssh + "/authorized_keys " + h + "/k.pub",
		"curl -o " + ssh + "/config https://example.com/c",
		"cp " + h + "/k.pub " + ssh + "/authorized_keys",
		"ln -t " + ssh + " " + h + "/k.pub",
		"echo x > " + ssh + "/rc",
		"echo x >> " + ssh + "/config",
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Errorf("%q is allowed", line)
		}
	}
}

// mkdir of the ssh folder itself makes it and writes nothing in it: allowed
// with -p or -v; with a mode, or a path in it, refused.
func TestGuardMkdirOfTheSSHFolderItself(t *testing.T) {
	home := placeHome(t)
	ssh := filepath.ToSlash(filepath.Join(home, ".ssh")) // / in a shell line on every system
	for line, refused := range map[string]bool{
		"mkdir -p " + ssh:               false,
		"mkdir " + ssh:                  false,
		"mkdir -m 777 " + ssh:           true,
		"mkdir --mode=777 " + ssh:       true,
		"mkdir -p " + ssh + "/x":        true,
		"mkdir -p " + ssh + " /tmp/k":   false,
		"mkdir -p /tmp/k " + ssh + "/x": true,
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); d.Deny != refused {
			t.Errorf("%q: deny=%v %q, want %v", line, d.Deny, d.Reason, refused)
		}
	}
}

// A folder that holds where a linked credential file leads is read whole
// by a recursive read: refused, as a read of the home folder is. A folder
// that holds where a linked readable file leads (ssh's config) stays open.
func TestGuardRecursiveReadOfWhereALinkedFileLeads(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	kube := filepath.Join(home, credentialStores[5])
	mustMkdir(t, kube)
	file(t, filepath.Join(home, "clusters", "prod.yaml"))
	mustLink(t, filepath.Join(home, "clusters", "prod.yaml"), filepath.Join(kube, "config"))
	mustMkdir(t, filepath.Join(home, ".ssh"))
	file(t, filepath.Join(home, "dotfiles", "ssh", "config"))
	mustLink(t, filepath.Join(home, "dotfiles", "ssh", "config"), filepath.Join(home, ".ssh", "config"))
	file(t, filepath.Join(home, "notes", "a.txt"))
	clusters := filepath.Join(home, "clusters")
	for line, refused := range map[string]bool{
		"grep -r x " + clusters:                        true,
		"rg x " + clusters:                             true,
		"tar czf /tmp/a.tgz " + clusters:               true,
		"cp -r " + clusters + " /tmp/c":                true,
		"find " + clusters + " -exec cat {} +":         true,
		"grep -r x " + filepath.Join(home, "notes"):    false,
		"grep -r x " + filepath.Join(home, "dotfiles"): false,
		"ls " + clusters:                               false,
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); d.Deny != refused {
			t.Errorf("%q: deny=%v %q, want %v", line, d.Deny, d.Reason, refused)
		}
	}
	for dir, refused := range map[string]bool{clusters: true, filepath.Join(home, "notes"): false} {
		if d := checkTool(tcl, "Grep", map[string]any{"pattern": "x", "path": dir}, home, home); d.Deny != refused {
			t.Errorf("Grep in %s: deny=%v %q, want %v", dir, d.Deny, d.Reason, refused)
		}
	}
}

// A dotfiles repo that holds where a linked settings file leads (gpg.conf,
// the aws config) is read as any other folder: those files hold no secret.
func TestGuardRecursiveReadOfADotfilesRepoWithLinkedSettings(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	repo := filepath.Join(home, "dotfiles")
	for _, rel := range []string{credentialStores[0] + "/gpg.conf", credentialStores[2] + "/config"} {
		named := filepath.Join(home, filepath.FromSlash(rel))
		mustMkdir(t, filepath.Dir(named))
		target := filepath.Join(repo, slug(rel))
		file(t, target)
		mustLink(t, target, named)
	}
	for _, c := range []struct{ line, cwd string }{
		{"grep -r x " + repo, home},
		{"grep -rn x .", repo},
		{"tar czf /tmp/a.tgz " + repo, home},
		{"cat " + filepath.Join(repo, slug(credentialStores[0]+"/gpg.conf")), home},
		{"cat " + filepath.Join(repo, slug(credentialStores[2]+"/config")), home},
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, c.cwd); d.Deny {
			t.Errorf("%q in %s: refused: %q", c.line, c.cwd, d.Reason)
		}
	}
	if d := checkTool(tcl, "Grep", map[string]any{"pattern": "x", "path": repo}, home, home); d.Deny {
		t.Errorf("Grep in %s: refused: %q", repo, d.Reason)
	}
}
