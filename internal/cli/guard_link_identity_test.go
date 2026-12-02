package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A file with more than one name is compared with the protected files by
// identity. When komando cannot read that identity (how many names it
// has, which file it is, which file a protected one is), it cannot say
// the file is not komando's data, so the file is refused, also with
// --reveal; a file with one name is read as before.
func TestHardLinkRefusedWhenIdentityCannotBeRead(t *testing.T) {
	noAgent(t)
	kh, _, proj := agentFiles(t)
	key := filepath.Join(kh, "vault.key")
	notes := filepath.Join(proj, "notes.txt")
	if err := os.Link(key, notes); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	plain := filepath.Join(proj, "deploy.sh")
	n := asAgent(t, true, true)
	defer func() { setGate(tcl, false, gateReveal) }()
	failed := errors.New("the identity call failed")
	failFor := func(want string) func(string) (fileKey, error) {
		return func(p string) (fileKey, error) {
			if p == want {
				return fileKey{}, failed
			}
			return fileIdentity(p)
		}
	}
	for _, c := range []struct {
		name     string
		names    func(string, os.FileInfo) (uint64, error)
		identity func(string) (fileKey, error)
		plain    string // what a file with one name gives
	}{
		{"names", func(string, os.FileInfo) (uint64, error) { return 0, failed }, fileIdentity, "SENSITIVE_FILE"},
		{"the file asked about", fileLinks, failFor(notes), ""},
		{"a protected file", fileLinks, failFor(key), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			savedNames, savedIdentity := namesOf, identityOf
			t.Cleanup(func() { namesOf, identityOf = savedNames, savedIdentity })
			namesOf, identityOf = c.names, c.identity
			forgetProtectedFiles(t)
			if got := localReadCode(notes); got != "SENSITIVE_FILE" {
				t.Errorf("a hard link read while its identity cannot be read: %q", got)
			}
			if d := checkTool(tcl, "Read", map[string]any{"file_path": notes}, filepath.Dir(proj), ""); !d.Deny {
				t.Error("guard: a hard link allowed while its identity cannot be read")
			}
			setGate(tcl, true, gateReveal)
			if got := localReadCode(notes); got != "SENSITIVE_FILE" {
				t.Errorf("--reveal let a hard link through while its identity cannot be read: %q", got)
			}
			setGate(tcl, false, gateReveal)
			if _, err := readImportFile(tcl, notes); err == nil {
				t.Error("an import read a hard link while its identity cannot be read")
			}
			// a kubeconfig that names it says so in the kubeconfig's words
			if _, err := readKubeRefFile(tcl, notes); err == nil || !strings.Contains(err.Error(), "the kubeconfig names") {
				t.Errorf("a kubeconfig's hard link while its identity cannot be read: %v", err)
			}
			if got := localReadCode(plain); got != c.plain {
				t.Errorf("a file with one name: %q, want %q", got, c.plain)
			}
		})
	}
	if *n != 0 {
		t.Errorf("a refused read asked the user: %d windows", *n)
	}
	// the platform's own answers find the link
	forgetProtectedFiles(t)
	if got := localReadCode(notes); got != "SENSITIVE_FILE" {
		t.Errorf("a hard link to komando's data: %q", got)
	}
}

// The walk over the protected folders sees every protected file, or says
// it did not: a hard link to a protected file is refused when the walk
// stopped at its limit, when a protected folder cannot be listed, and when
// the protected file is a link to a file or folder elsewhere. A hard link
// that is no protected file is read when the walk saw everything; a file
// with one name is read in every case.
func TestProtectedWalkSeesEveryFile(t *testing.T) {
	for _, c := range []struct {
		name string
		// set up makes link a hard link to a protected file, in a home
		// whose komando folder is kh, and gives the words the refusal
		// must hold ("" for none)
		setUp func(t *testing.T, kh, home, link string) (says string)
	}{
		{"more entries than the walk reads", func(t *testing.T, kh, home, link string) string {
			saved := protectedWalkLimit
			t.Cleanup(func() { protectedWalkLimit = saved })
			protectedWalkLimit = 10
			for i := range protectedWalkLimit + 1 {
				writeSecretFile(t, filepath.Join(home, ".komando", fmt.Sprintf("f%02d", i)))
			}
			hardLinkOrSkip(t, filepath.Join(kh, "vault.key"), link)
			return "more than 10 entries"
		}},
		{"a protected folder that cannot be listed", func(t *testing.T, _, home, link string) string {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("mode 000 keeps no one out here")
			}
			creds := filepath.Join(home, ".aws", "credentials")
			writeSecretFile(t, creds)
			hardLinkOrSkip(t, creds, link)
			t.Cleanup(func() { os.Chmod(filepath.Dir(creds), 0o700) })
			if err := os.Chmod(filepath.Dir(creds), 0); err != nil {
				t.Fatal(err)
			}
			return "could not be listed"
		}},
		{"a protected file that is a link to a file elsewhere", func(t *testing.T, _, home, link string) string {
			real := filepath.Join(home, "dotfiles", "ssh", "id_work")
			writeSecretFile(t, real)
			symlinkOrSkip(t, real, filepath.Join(home, ".ssh", "id_work"))
			hardLinkOrSkip(t, real, link)
			return ""
		}},
		{"a protected folder that is a link to a folder elsewhere", func(t *testing.T, _, home, link string) string {
			real := filepath.Join(home, "dotfiles", "keys")
			writeSecretFile(t, filepath.Join(real, "id_deploy"))
			symlinkOrSkip(t, real, filepath.Join(home, ".ssh", "keys"))
			hardLinkOrSkip(t, filepath.Join(real, "id_deploy"), link)
			return ""
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			noAgent(t)
			kh, home, proj := agentFiles(t)
			forgetProtectedFiles(t)
			notes := filepath.Join(proj, "notes.txt")
			says := c.setUp(t, kh, home, notes)
			// an ordinary hard link: refused only when the walk was cut short
			a, b := filepath.Join(proj, "a.txt"), filepath.Join(proj, "b.txt")
			writeSecretFile(t, a)
			if err := os.Link(a, b); err != nil {
				t.Fatal(err)
			}
			asAgent(t, true, true)
			_, err := readLocalFile(tcl, notes)
			if e := toErr(err); e == nil || e.Code != "SENSITIVE_FILE" {
				t.Fatalf("a hard link to a protected file was read: %v", err)
			}
			if says != "" && !strings.Contains(err.Error(), says) {
				t.Errorf("the refusal does not say why (%q): %v", says, err)
			}
			if d := checkTool(tcl, "Read", map[string]any{"file_path": notes}, home, ""); !d.Deny {
				t.Error("guard: a hard link to a protected file is allowed")
			}
			want := ""
			if says != "" {
				want = "SENSITIVE_FILE"
			}
			if got := localReadCode(b); got != want {
				t.Errorf("an ordinary hard link: %q, want %q", got, want)
			}
			if got := localReadCode(filepath.Join(proj, "deploy.sh")); got != "" {
				t.Errorf("a file with one name: %q", got)
			}
		})
	}
}

// Each protected file's identity is read once per home for the process,
// not once per check: two homes taking turns do not walk again, and a
// second check of a file with two names reads no protected file. On
// Windows each identity read opens the file.
func TestProtectedFilesReadOncePerHome(t *testing.T) {
	homes := make([]string, 2)
	for i := range homes {
		homes[i] = t.TempDir()
		for j := range 5 {
			writeSecretFile(t, filepath.Join(homes[i], ".ssh", fmt.Sprintf("id_%d", j)))
		}
	}
	forgetProtectedFiles(t)
	identities := 0
	saved := identityOf
	t.Cleanup(func() { identityOf = saved })
	identityOf = func(p string) (fileKey, error) { identities++; return saved(p) }
	reads := func(home string) int {
		before := identities
		protectedFilesOf(tcl, home)
		return identities - before
	}
	for _, home := range homes {
		if n := reads(home); n < 5 {
			t.Errorf("the first walk of %s read %d identities, want at least 5", home, n)
		}
	}
	for _, home := range homes {
		if n := reads(home); n != 0 {
			t.Errorf("the walk of %s again, after another home's: %d identities read, want 0", home, n)
		}
	}

	noAgent(t)
	_, home, proj := agentFiles(t)
	for j := range 5 {
		writeSecretFile(t, filepath.Join(home, ".ssh", fmt.Sprintf("id_%d", j)))
	}
	a, b := filepath.Join(proj, "a.txt"), filepath.Join(proj, "b.txt")
	writeSecretFile(t, a)
	if err := os.Link(a, b); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	asAgent(t, true, true)
	check := func() int {
		lookups.last = -1
		checkTool(tcl, "Read", map[string]any{"file_path": b}, home, "")
		if lookups.last < 0 {
			t.Fatal("the check kept no count of its reads")
		}
		return lookups.last
	}
	first, second := check(), check()
	if first-second < 5 {
		t.Errorf("reads of two checks of a file with two names: %d, then %d; want the second to read no protected file again", first, second)
	}
}

// hardLinkOrSkip makes link a second name of target.
func hardLinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Link(target, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
}

// localReadCode is the error code of reading p for a command, or "".
func localReadCode(p string) string {
	if _, err := readLocalFile(tcl, p); err != nil {
		if e := toErr(err); e != nil {
			return e.Code
		}
		return err.Error()
	}
	return ""
}

// forgetProtectedFiles drops the protected files kept from an earlier
// lookup, so the next one reads them with the identity call in place.
func forgetProtectedFiles(t *testing.T) {
	t.Helper()
	clearProtectedFiles()
	t.Cleanup(clearProtectedFiles)
}

// A walk that could not see everything refuses only what a link could
// still be: a file with two or more names on the device of a protected
// folder it did not see whole. Another device, a folder of another user
// this user cannot search, and the caches that hold no secret leave an
// ordinary hard link (pnpm's node_modules, a uv environment) readable.
// Links in a protected folder are followed once, and a folder link to
// the home is not followed.
func TestProtectedWalkMarksOnlyWhatALinkCouldReach(t *testing.T) {
	closedDir := func(t *testing.T, d string) {
		t.Helper()
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("mode 000 keeps no one out here")
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(d, 0o700) })
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	fill := func(t *testing.T, d string, n int) {
		t.Helper()
		for i := range n {
			writeSecretFile(t, filepath.Join(d, fmt.Sprintf("f%02d", i)))
		}
	}
	lowLimit := func(t *testing.T, n int) {
		saved := protectedWalkLimit
		t.Cleanup(func() { protectedWalkLimit = saved })
		protectedWalkLimit = n
	}
	type row struct {
		name string
		// set up makes the home; asked is a hard link it returns, with
		// the code reading it gives and words the refusal holds
		setUp func(t *testing.T, kh, home, proj string) (asked, code, says string)
	}
	ordinary := func(t *testing.T, proj string) string {
		store := filepath.Join(proj, ".pnpm-store", "index.js")
		writeSecretFile(t, store)
		nm := filepath.Join(proj, "node_modules", "pkg", "index.js")
		if err := os.MkdirAll(filepath.Dir(nm), 0o755); err != nil {
			t.Fatal(err)
		}
		hardLinkOrSkip(t, store, nm)
		return nm
	}
	rows := []row{
		{"walk cut short, the same device: refused", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			fill(t, filepath.Join(home, ".komando"), 11)
			return ordinary(t, proj), "SENSITIVE_FILE", "more than 10 entries"
		}},
		{"walk cut short, another device: read", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			fill(t, filepath.Join(home, ".komando"), 11)
			nm := ordinary(t, proj)
			saved := identityOf
			t.Cleanup(func() { identityOf = saved })
			identityOf = func(p string) (fileKey, error) {
				k, err := saved(p)
				if p == nm {
					k.vol ^= 1
				}
				return k, err
			}
			return nm, "", ""
		}},
		{"the biggest folder is named", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			fill(t, filepath.Join(home, ".docker", "plugins-data"), 11)
			return ordinary(t, proj), "SENSITIVE_FILE", filepath.Join(".docker", "plugins-data")
		}},
		{"a folder of another user this user cannot search (sudo docker): read", func(t *testing.T, _, home, proj string) (string, string, string) {
			writeSecretFile(t, filepath.Join(home, ".docker", "config.json"))
			closedDir(t, filepath.Join(home, ".docker"))
			saved := folderClosed
			t.Cleanup(func() { folderClosed = saved })
			folderClosed = func(string, os.FileInfo) bool { return true } // as if root owned it
			return ordinary(t, proj), "", ""
		}},
		{"this user's own folder that cannot be listed: refused", func(t *testing.T, _, home, proj string) (string, string, string) {
			writeSecretFile(t, filepath.Join(home, ".docker", "config.json"))
			closedDir(t, filepath.Join(home, ".docker"))
			return ordinary(t, proj), "SENSITIVE_FILE", "could not be listed"
		}},
		{"a link to a folder the user cannot search: refused", func(t *testing.T, _, home, proj string) (string, string, string) {
			closed := filepath.Join(home, "closed")
			writeSecretFile(t, filepath.Join(closed, "sock"))
			closedDir(t, closed)
			symlinkOrSkip(t, filepath.Join(closed, "sock"), filepath.Join(home, ".ssh", "agent.sock"))
			return ordinary(t, proj), "SENSITIVE_FILE", "could not be followed"
		}},
		{"a protected folder that cannot be read: refused", func(t *testing.T, _, home, proj string) (string, string, string) {
			closed := filepath.Join(home, "closed")
			closedDir(t, closed)
			symlinkOrSkip(t, filepath.Join(closed, "gnupg"), filepath.Join(home, ".gnupg"))
			return ordinary(t, proj), "SENSITIVE_FILE", "could not be listed"
		}},
		{"a link loop in a protected folder: walked once", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 50)
			keys := filepath.Join(home, ".ssh", "keys")
			writeSecretFile(t, filepath.Join(keys, "id_deploy"))
			symlinkOrSkip(t, keys, filepath.Join(keys, "back"))
			return ordinary(t, proj), "", ""
		}},
		{"a folder link to the home: not followed", func(t *testing.T, _, home, proj string) (string, string, string) {
			if err := os.MkdirAll(filepath.Join(home, ".kube"), 0o700); err != nil {
				t.Fatal(err)
			}
			symlinkOrSkip(t, home, filepath.Join(home, ".kube", "up"))
			return ordinary(t, proj), "", ""
		}},
	}
	// devices: the paths under each prefix answer with the device
	// changed by its number, as if mounted there
	devices := func(t *testing.T, moved map[string]uint64) {
		saved := identityOf
		t.Cleanup(func() { identityOf = saved })
		identityOf = func(p string) (fileKey, error) {
			k, err := saved(p)
			for pre, x := range moved {
				if p == pre || pathIn(p, pre) {
					k.vol ^= x
				}
			}
			return k, err
		}
	}
	rows = append(rows,
		row{"a folder of another device inside a protected folder cannot be listed: refused on that device", func(t *testing.T, _, home, proj string) (string, string, string) {
			mnt := filepath.Join(home, ".docker", "mnt")
			closedDir(t, mnt)
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{mnt: 8, nm: 8})
			return nm, "SENSITIVE_FILE", "could not be listed"
		}},
		row{"the limit reached inside a folder of another device: refused on that device", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			mnt := filepath.Join(home, ".komando", "mnt")
			fill(t, mnt, 11)
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{mnt: 8, nm: 8})
			return nm, "SENSITIVE_FILE", "more than 10 entries"
		}},
		row{"the limit reached before a root on another device: refused on that device", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			fill(t, filepath.Join(home, ".komando"), 11)
			aws := filepath.Join(home, ".aws")
			writeSecretFile(t, filepath.Join(aws, "config"))
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{aws: 16, nm: 16})
			return nm, "SENSITIVE_FILE", "more than 10 entries"
		}},
		row{"the limit reached, a third device no root is on: read", func(t *testing.T, _, home, proj string) (string, string, string) {
			lowLimit(t, 10)
			fill(t, filepath.Join(home, ".komando"), 11)
			aws := filepath.Join(home, ".aws")
			writeSecretFile(t, filepath.Join(aws, "config"))
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{aws: 16, nm: 32})
			return nm, "", ""
		}},
		row{"a protected root that is a link: its owner is read where it leads", func(t *testing.T, _, home, proj string) (string, string, string) {
			real := filepath.Join(home, "docker-real")
			writeSecretFile(t, filepath.Join(real, "config.json"))
			symlinkOrSkip(t, real, filepath.Join(home, ".docker"))
			closedDir(t, real)
			saved := folderClosed
			t.Cleanup(func() { folderClosed = saved })
			folderClosed = func(p string, fi os.FileInfo) bool {
				if !fi.IsDir() {
					t.Errorf("the owner of %s is read from the link, not from the folder it leads to (%v)", p, fi.Mode())
				}
				return saved(p, fi)
			}
			return ordinary(t, proj), "SENSITIVE_FILE", "could not be listed"
		}},
		row{"a protected file whose identity cannot be read: refused on its folder's device", func(t *testing.T, _, home, proj string) (string, string, string) {
			mnt := filepath.Join(home, ".aws", "mnt")
			cred := filepath.Join(mnt, "credentials")
			writeSecretFile(t, cred)
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{mnt: 8, nm: 8})
			moved := identityOf
			t.Cleanup(func() { identityOf = moved })
			identityOf = func(p string) (fileKey, error) {
				if p == cred {
					return fileKey{}, errors.New("the identity call failed")
				}
				return moved(p)
			}
			return nm, "SENSITIVE_FILE", "the identity call failed"
		}},
		row{"a link that cannot be followed: refused on any device", func(t *testing.T, _, home, proj string) (string, string, string) {
			closed := filepath.Join(home, "closed")
			writeSecretFile(t, filepath.Join(closed, "sock"))
			closedDir(t, closed)
			symlinkOrSkip(t, filepath.Join(closed, "sock"), filepath.Join(home, ".ssh", "agent.sock"))
			nm := ordinary(t, proj)
			devices(t, map[string]uint64{nm: 32})
			return nm, "SENSITIVE_FILE", "could not be followed"
		}},
		row{"a folder link to the home in other case: not followed", func(t *testing.T, _, home, proj string) (string, string, string) {
			upper := strings.ToUpper(home)
			if !caseFoldFS {
				t.Skip("this file system tells case apart")
			}
			if _, err := os.Stat(upper); err != nil {
				t.Skipf("this volume tells case apart: %v", err)
			}
			if err := os.MkdirAll(filepath.Join(home, ".kube"), 0o700); err != nil {
				t.Fatal(err)
			}
			symlinkOrSkip(t, upper, filepath.Join(home, ".kube", "up"))
			return ordinary(t, proj), "", ""
		}},
	)
	// the caches that hold no secret are left out by name; a credential
	// file beside each, and the token caches of kubectl's login plugins,
	// are still compared
	for _, c := range []struct{ cache, beside string }{
		{".docker/buildx/refs", ".docker/config.json"},
		{".docker/buildx/activity", ".docker/config.json"},
		{".kube/cache/discovery", ".kube/config"},
		{".kube/cache/discovery", ".kube/cache/oidc-login/0123abcd"},
		{".kube/cache/discovery", ".kube/cache/kubelogin/tok.json"},
	} {
		rows = append(rows,
			row{"a full " + c.cache + ": read", func(t *testing.T, _, home, proj string) (string, string, string) {
				lowLimit(t, 10)
				fill(t, filepath.Join(home, filepath.FromSlash(c.cache)), 11)
				return ordinary(t, proj), "", ""
			}},
			row{c.beside + " beside a full " + c.cache + ": refused", func(t *testing.T, _, home, proj string) (string, string, string) {
				lowLimit(t, 10)
				fill(t, filepath.Join(home, filepath.FromSlash(c.cache)), 11)
				cred := filepath.Join(home, filepath.FromSlash(c.beside))
				writeSecretFile(t, cred)
				link := filepath.Join(proj, "copy.txt")
				hardLinkOrSkip(t, cred, link)
				return link, "SENSITIVE_FILE", ""
			}})
	}
	// folders that may hold a token are walked, full or not
	for _, c := range []struct{ folder, token string }{
		{".azure/cliextensions", ".azure/cliextensions/devops/token.json"},
		{".config/gcloud/virtenv", ".config/gcloud/virtenv/lib/token.json"},
		// httpcache keeps response headers, and the request's value of
		// each header named in Vary (Authorization, Cookie)
		{".kube/cache/http", ".kube/cache/http/0a1b2c3d"},
	} {
		rows = append(rows,
			row{"a full " + c.folder + " is walked: refused", func(t *testing.T, _, home, proj string) (string, string, string) {
				lowLimit(t, 10)
				fill(t, filepath.Join(home, filepath.FromSlash(c.folder)), 11)
				return ordinary(t, proj), "SENSITIVE_FILE", "more than 10 entries"
			}},
			row{"a token in " + c.folder + ": refused", func(t *testing.T, _, home, proj string) (string, string, string) {
				cred := filepath.Join(home, filepath.FromSlash(c.token))
				writeSecretFile(t, cred)
				link := filepath.Join(proj, "copy.txt")
				hardLinkOrSkip(t, cred, link)
				return link, "SENSITIVE_FILE", ""
			}})
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			noAgent(t)
			kh, home, proj := agentFiles(t)
			forgetProtectedFiles(t)
			asked, code, says := r.setUp(t, kh, home, proj)
			asAgent(t, true, true)
			_, err := readLocalFile(tcl, asked)
			got := ""
			if e := toErr(err); e != nil {
				got = e.Code
			}
			if got != code {
				t.Fatalf("%s: %q, want %q (%v)", asked, got, code, err)
			}
			if says != "" && !strings.Contains(err.Error(), says) {
				t.Errorf("the refusal does not say %q: %v", says, err)
			}
			if d := checkTool(tcl, "Read", map[string]any{"file_path": asked}, home, ""); d.Deny != (code != "") {
				t.Errorf("guard: deny %t for %s, want %t (%s)", d.Deny, asked, code != "", d.Reason)
			}
		})
	}
}
