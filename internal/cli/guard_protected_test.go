package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// A dry run of a destructive step on a protected conn names every flag the
// real run needs: it reads the second rule after the first one is noted.
func TestDryRunOfADestructiveStepNamesBothFlags(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "database", "postgres", "add", "main", "postgres://app@10.0.0.7:5432/app", "--protected")
	d, e := cliRun(t, "--dry-run", "database", "postgres", "query", "main", "DROP TABLE x", "--write")
	if e != nil {
		t.Fatalf("dry run: %+v", e)
	}
	meta := d["_meta"].(map[string]any)
	if got := fmt.Sprint(meta["would_need"]); got != "[--allow-dangerous --yes]" {
		t.Errorf("a dry run needs %s, want both flags (%v)", got, meta["would_be_blocked"])
	}
}

// hostProtectors without first lists every protected server and conn at the
// address, so the warning of an edit names all of them; with first it stops
// at one.
func TestHostProtectorsListsAll(t *testing.T) {
	st := testConnState()
	for _, n := range []string{"twin-1", "twin-2"} {
		st.Hosts[n] = &store.Host{Name: n, Address: "10.0.0.7", Port: 2222, Protected: true}
	}
	for _, n := range []string{"files-1", "files-2"} {
		st.Conns[n] = &store.Conn{Name: n, Kind: "sftp", URL: "sftp://u@10.0.0.7:2222/srv", Protected: true}
	}
	h := &store.Host{Name: "x", Address: "10.0.0.7", Port: 2222}
	hosts, conns := hostProtectors(st, h, false)
	if !slices.Equal(hosts, []string{"twin-1", "twin-2"}) || !slices.Equal(conns, []string{"files-1", "files-2"}) {
		t.Errorf("all: %v and %v, want both servers and both conns", hosts, conns)
	}
	if hosts, conns = hostProtectors(st, h, true); !slices.Equal(hosts, []string{"twin-1"}) || len(conns) != 0 {
		t.Errorf("first: %v and %v, want one server", hosts, conns)
	}
	delete(st.Hosts, "twin-1")
	delete(st.Hosts, "twin-2")
	if hosts, conns = hostProtectors(st, h, true); len(hosts) != 0 || !slices.Equal(conns, []string{"files-1"}) {
		t.Errorf("first, conns only: %v and %v, want one conn", hosts, conns)
	}
}

// An archive tool that packs, lists or copies, and a plain download, fill no
// folder: a read in the working folder after one goes through.
func TestGuardHookPackingFillsNoFolder(t *testing.T) {
	home := placeHome(t)
	checkLineSets(t, home, t.TempDir(), nil, []string{
		"tar cf /tmp/o.tar src && cat k",
		"tar -tf /tmp/a.tar && cat k",
		"cpio -o < /tmp/list && cat k",
		"7z a /tmp/o.7z src && cat k",
		"7z l /tmp/a.7z && cat k",
		"pax -wf /tmp/o.pax src && cat k",
		"jar cf /tmp/o.jar src && cat k",
		"jar tf /tmp/a.jar && cat k",
		"wget https://h/x && cat k",
	})
}

// After a fill, a < file outside the filled folder is read as usual, and one
// inside it is refused.
func TestGuardHookFillReadsRedirectsByFolder(t *testing.T) {
	home := placeHome(t)
	checkLineSets(t, home, t.TempDir(), []string{
		"tar xf /tmp/a.tar -C t && wc -l < t/k",
	}, []string{
		"tar xf /tmp/a.tar -C t && wc -l < /tmp/y",
		"tar xf /tmp/a.tar -C t && wc -l < k",
	})
}

// A value set outside the inner line is read inside it after a fill.
func TestGuardHookFillReadsOuterValues(t *testing.T) {
	home := placeHome(t)
	checkLineSets(t, home, t.TempDir(), []string{
		"export X=r; bash -c 'git clone https://h/r r && cat $X/k'",
	}, []string{
		"export X=/tmp/other; bash -c 'git clone https://h/r r && cat $X/k'",
	})
}

// The folder a global install writes to is read from what the line says:
// with no npm prefix set, a bin folder where the guard happens to run is not
// that folder; a GOBIN emptied in front of go leaves the GOPATH an earlier
// command exported.
func TestGuardHookInstallFolderIsReadFromTheLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix only: a symbolic link stands for the guard program's folder")
	}
	home := placeHome(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	top := t.TempDir()
	if err := os.Symlink(filepath.Dir(exe), filepath.Join(top, "bin")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(top)
	t.Setenv("npm_config_prefix", "")
	t.Setenv("NPM_CONFIG_PREFIX", "")
	checkLineSets(t, home, t.TempDir(), nil, []string{"npm install -g x"})
	t.Setenv("GOBIN", t.TempDir())
	t.Setenv("GOPATH", t.TempDir())
	checkLineSets(t, home, t.TempDir(),
		[]string{"export GOPATH=" + strings.ReplaceAll(top, " ", "\\ ") + "; GOBIN= go install example.com/x@latest"},
		[]string{"export GOPATH=" + strings.ReplaceAll(top, " ", "\\ ") + "; go install example.com/x@latest"})
}
