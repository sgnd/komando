package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// leftovers lists komando's temporary files in dir (none may stay behind).
func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	var l []string
	_ = filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		if strings.HasPrefix(filepath.Base(p), ".komando-") {
			l = append(l, p)
		}
		return nil
	})
	return l
}

// Ctrl-C cancels the command's context. A copy used to ignore it and run
// to the last byte (a 600 MB upload, download or sync went on for 20 s
// after SIGINT). Now each copy stops, says CANCELLED, and leaves neither
// half a file nor a temporary one.
func TestTransferStopsOnCancel(t *testing.T) {
	sc := localSFTP(t)
	here, there := t.TempDir(), t.TempDir()
	big := filepath.Join(here, "big.bin")
	if err := os.WriteFile(big, make([]byte, 4<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(there, "big.bin")
	if err := os.WriteFile(old, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err %v, want context.Canceled", what, err)
		} else if e := toErr(err); e.Code != "CANCELLED" {
			t.Errorf("%s: code %s", what, e.Code)
		}
	}

	_, err := upload(tcl, ctx, nil, sc, big, old, cpOpts{})
	cancelled("upload", err)
	if read(t, old) != "old" {
		t.Error("upload: the file on the server was changed")
	}

	// one file of a folder upload: written to a temporary name first
	info, _ := os.Stat(big)
	_, err = putFile(tcl, ctx, sc, big, old, info)
	cancelled("folder upload file", err)
	if read(t, old) != "old" {
		t.Error("folder upload: the file on the server was cut")
	}

	dir := filepath.Join(here, "site")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	_, err = upload(tcl, ctx, nil, sc, dir, filepath.Join(there, "site"), cpOpts{recursive: true})
	cancelled("folder upload", err)

	_, err = download(tcl, ctx, nil, sc, old, filepath.Join(here, "got.bin"), cpOpts{})
	cancelled("download", err)
	if _, err := os.Stat(filepath.Join(here, "got.bin")); err == nil {
		t.Error("download: a file was left on this computer")
	}

	_, err = runSync(tcl, ctx, localSide{cl: tcl, root: dir}, sftpSide{sc: sc, root: filepath.Join(there, "synced")}, "src", "dst", syncOpts{})
	cancelled("sync", err)
	if _, err := os.Stat(filepath.Join(there, "synced", "a.txt")); err == nil {
		t.Error("sync: copied after Ctrl-C")
	}

	for _, d := range []string{here, there} {
		if l := leftovers(t, d); len(l) > 0 {
			t.Errorf("temporary files left: %v", l)
		}
	}
}

// A download that stops at a file already here saved nothing: the text
// said "downloaded 1 file (0 B)" above the FILE_EXISTS error.
func TestDownloadExistingCountsNothing(t *testing.T) {
	sc := localSFTP(t)
	src := filepath.Join(t.TempDir(), "a.txt")
	_ = os.WriteFile(src, []byte("new"), 0o644)
	dst := filepath.Join(t.TempDir(), "a.txt")
	_ = os.WriteFile(dst, []byte("mine"), 0o644)
	st, err := download(tcl, context.Background(), nil, sc, src, dst, cpOpts{})
	if e := toErr(err); err == nil || e.Code != "FILE_EXISTS" {
		t.Fatalf("err %v", err)
	}
	if st.Files != 0 || st.Dest != "" {
		t.Errorf("stats %+v, want none", st)
	}
	if got := (xferData{Results: []xferStats{{Host: "web1", Error: toErr(err)}}}).Text(); strings.Contains(got, "downloaded") {
		t.Errorf("text %q", got)
	}
	if read(t, dst) != "mine" {
		t.Error("the file here was replaced")
	}
}

// A folder download keeps the files already here and copies the rest, as
// storage -r does; it used to stop at the first one with FILE_EXISTS.
func TestFolderDownloadKeepsExistingFiles(t *testing.T) {
	sc := localSFTP(t)
	src := filepath.Join(t.TempDir(), "site")
	_ = os.MkdirAll(filepath.Join(src, "css"), 0o755)
	_ = os.MkdirAll(filepath.Join(src, "img"), 0o755)
	for _, f := range []string{"a.txt", "b.txt", "css/c.css", "img/logo"} {
		_ = os.WriteFile(filepath.Join(src, f), []byte("new"), 0o644)
	}
	dst := filepath.Join(t.TempDir(), "site")
	_ = os.MkdirAll(filepath.Join(dst, "img", "logo"), 0o755) // a folder where a file goes
	_ = os.WriteFile(filepath.Join(dst, "a.txt"), []byte("mine"), 0o644)
	st, err := download(tcl, context.Background(), nil, sc, src+"/", dst, cpOpts{recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 2 || st.Kept != 1 || len(st.Errors) != 1 {
		t.Errorf("stats %+v, want 2 files, 1 kept, 1 error", st)
	}
	if read(t, filepath.Join(dst, "a.txt")) != "mine" {
		t.Error("a.txt here was replaced")
	}
	if read(t, filepath.Join(dst, "css", "c.css")) != "new" {
		t.Error("css/c.css not downloaded after the kept file")
	}
	if got := (xferData{Results: []xferStats{st}}).Text(); !strings.Contains(got, "kept 1 file already on this computer (--overwrite replaces them)") {
		t.Errorf("text %q", got)
	}

	st, err = download(tcl, context.Background(), nil, sc, src+"/", dst, cpOpts{recursive: true, overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.Kept != 0 || read(t, filepath.Join(dst, "a.txt")) != "new" {
		t.Errorf("--overwrite: stats %+v, a.txt %q", st, read(t, filepath.Join(dst, "a.txt")))
	}
	if l := leftovers(t, dst); len(l) > 0 {
		t.Errorf("temporary files left: %v", l)
	}
}

// A server folder written as . or ./ (the SSH user's working folder) is
// copied by its own names: .hidden at its top keeps its dot and never
// lands on, or replaces, a local file named hidden.
func TestFolderDownloadDotFolder(t *testing.T) {
	sc := localSFTP(t)
	src := t.TempDir()
	writeTree(t, src, map[string]string{".hidden": "dot", "a.txt": "a", "b/c.txt": "c"})
	t.Chdir(src)
	for _, root := range []string{"./", "./."} {
		dst := t.TempDir()
		writeTree(t, dst, map[string]string{"hidden": "mine"})
		st, err := download(tcl, context.Background(), nil, sc, root, dst, cpOpts{recursive: true, overwrite: true})
		if err != nil || st.Files != 3 {
			t.Errorf("%s: %+v %v", root, st, err)
		}
		if !exists(t, filepath.Join(dst, ".hidden")) || read(t, filepath.Join(dst, "hidden")) != "mine" || read(t, filepath.Join(dst, "b", "c.txt")) != "c" {
			t.Errorf("%s: .hidden missing, or hidden here replaced", root)
		}
	}
}

// A folder given as a symbolic link (./current -> releases/42) is copied
// as the folder it names; it used to send nothing ("skipped 1 file: .")
// and still say ok.
func TestFolderThroughSymlink(t *testing.T) {
	sc := localSFTP(t)
	here, there := t.TempDir(), t.TempDir()
	real := filepath.Join(here, "releases", "42")
	_ = os.MkdirAll(filepath.Join(real, "css"), 0o755)
	_ = os.WriteFile(filepath.Join(real, "index.html"), []byte("i"), 0o644)
	_ = os.WriteFile(filepath.Join(real, "css", "a.css"), []byte("c"), 0o644)
	_ = os.Symlink("/etc/hosts", filepath.Join(real, "hosts"))
	link := filepath.Join(here, "current")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	st, err := upload(tcl, context.Background(), nil, sc, link, filepath.Join(there, "site"), cpOpts{recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != 2 || len(st.Skipped) != 1 || st.Skipped[0] != "hosts" {
		t.Errorf("stats %+v", st)
	}
	if read(t, filepath.Join(there, "site", "css", "a.css")) != "c" {
		t.Error("css/a.css not uploaded")
	}

	files, err := localSide{cl: tcl, root: link}.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 || files["index.html"].Skip || files["css/a.css"].Skip || !files["hosts"].Skip {
		t.Errorf("sync list %+v", files)
	}
}
