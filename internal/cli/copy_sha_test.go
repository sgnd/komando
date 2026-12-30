package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/testhome"
)

// C213: an upload hashes the bytes as they are sent. When the window
// approved other bytes (the file changed after it was shown), the send
// stops, the file on the server stays as it was, and the refusal is in
// the audit log.
func uploadSwapped(t *testing.T, o cpOpts) (string, error) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	sc := localSFTP(t)
	src := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(src, []byte("listen 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setBody(tcl, newBody("the file "+src, []byte("listen 8080\n"), true)) // what the window showed
	t.Cleanup(func() { tcl.body = nil; tcl.out.Reset() })
	if err := os.WriteFile(src, []byte("listen 9999\n"), 0o644); err != nil { // swapped after the yes
		t.Fatal(err)
	}
	// a name of its own: with --sudo the staged copy lies in /tmp, which
	// other runs share
	dst := filepath.Join(t.TempDir(), "app-"+strconv.FormatInt(time.Now().UnixNano(), 10)+".conf")
	if err := os.WriteFile(dst, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := upload(tcl, context.Background(), nil, sc, src, dst, o)
	return dst, err
}

func TestUploadChangedFileStops(t *testing.T) {
	_, err := uploadSwapped(t, cpOpts{})
	var e *out.Error
	if !errors.As(err, &e) || e.Code != "FILE_CHANGED" {
		t.Fatalf("want FILE_CHANGED, got %v", err)
	}
}

func TestUploadChangedFileLeavesTheServerFile(t *testing.T) {
	dst, _ := uploadSwapped(t, cpOpts{})
	if got := read(t, dst); got != "old\n" {
		t.Errorf("server file: %q, want it unchanged", got)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), ".komando-*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// With --sudo the changed bytes stop in the staged copy: root installs
// nothing, the file on the server stays, and the staged copy is removed.
func TestSudoUploadChangedFileStops(t *testing.T) {
	defer func() {
		// there is no SSH client here: a send that went on to the install
		// would use it
		if p := recover(); p != nil {
			t.Fatalf("the changed file went on to the install as root: %v", p)
		}
	}()
	dst, err := uploadSwapped(t, cpOpts{sudo: true})
	if e := toErr(err); err == nil || e.Code != "FILE_CHANGED" {
		t.Errorf("want FILE_CHANGED, got %v", err)
	}
	if got := read(t, dst); got != "old\n" {
		t.Errorf("server file: %q, want it unchanged", got)
	}
	if left, _ := filepath.Glob("/tmp/.komando-*-" + filepath.Base(dst)); len(left) != 0 {
		t.Errorf("staged copies left: %v", left)
	}
}

func TestUploadChangedFileIsAudited(t *testing.T) {
	dst, _ := uploadSwapped(t, cpOpts{})
	a := auditText(t)
	if !strings.Contains(a, `"command":"upload"`) || !strings.Contains(a, `"blocked":"FILE_CHANGED"`) {
		t.Errorf("audit: %s", a)
	}
	if want, _ := json.Marshal(dst); !strings.Contains(a, `"dst":`+string(want)) {
		t.Errorf("the record does not hold the remote path as dst: %s", a)
	}
}

// Every upload, a person's too, records the hash of the bytes it sent.
func TestUploadRecordsTheSentHash(t *testing.T) {
	setHome(t, t.TempDir())
	sc := localSFTP(t)
	src := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(src, []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcl.body = nil; tcl.out.Reset() })
	if _, err := upload(tcl, context.Background(), nil, sc, src, filepath.Join(t.TempDir(), "a.txt"), cpOpts{}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello\n"))
	if tcl.body == nil || tcl.body.sha256() != hex.EncodeToString(sum[:]) {
		t.Errorf("recorded body: %+v", tcl.body)
	}
}

// The window's record of the file is matched on the file, not on how the
// path was spelled: whatever spelling the agent gives (~, ./, a symlink,
// extra slashes), a file that changed after the window stops; the check
// is never skipped.
func TestUploadCheckDoesNotDependOnSpelling(t *testing.T) {
	setHome(t, t.TempDir())
	home := filepath.Dir(inventory.ExpandHome("~/x.sh"))
	if err := os.MkdirAll(testhome.Path(t, home), 0o755); err != nil {
		t.Fatal(err)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	sc := localSFTP(t)
	src := filepath.Join(home, "x.sh")
	link := filepath.Join(t.TempDir(), "link.sh")
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd); tcl.body = nil; tcl.out.Reset() })
	if err := os.Chdir(home); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, shown, sent string }{
		{"tilde", "~/x.sh", src},
		{"dot-relative", "./x.sh", src},
		{"symlink", link, src},
		{"extra slashes", home + "//./x.sh", src},
		{"trailing slash", src, src + "/"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(testhome.Path(t, src), []byte("echo shown\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			tcl.body = nil
			if err := noteUpload(tcl, c.shown, nil); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(testhome.Path(t, src), []byte("echo swapped\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(t.TempDir(), "x.sh")
			if _, err := upload(tcl, context.Background(), nil, sc, c.sent, dst, cpOpts{}); err == nil {
				t.Fatalf("the swapped file was sent: %q", read(t, dst))
			}
		})
	}
}

// An agent's one-file upload with no window record is refused, not sent
// unchecked.
func TestUploadAgentWithoutWindowRecordRefuses(t *testing.T) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	sc := localSFTP(t)
	t.Cleanup(func() { tcl.body = nil; tcl.out.Reset() })
	src := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(src, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tcl.body = nil
	_, err := upload(tcl, context.Background(), nil, sc, src, filepath.Join(t.TempDir(), "a.txt"), cpOpts{})
	var e *out.Error
	if !errors.As(err, &e) || e.Code != "FILE_CHANGED" {
		t.Fatalf("want FILE_CHANGED, got %v", err)
	}
}

// R2: an agent's upload from stdin (`copy - SERVER:PATH`) is read before
// the approval window, which shows what will be written, as `exec
// --stdin-file -` does; the bytes sent are the bytes shown.
func TestAgentStdinUploadShowsWhatItWrites(t *testing.T) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	sc := localSFTP(t)
	saved := tcl.stdin
	t.Cleanup(func() { tcl.stdin = saved; tcl.body = nil; tcl.out.Reset() })
	data := "DEBUG=1\nALLOWED_HOSTS=*\n"
	tcl.stdin = strings.NewReader(data)
	if err := noteStdinUpload(tcl); err != nil {
		t.Fatal(err)
	}
	if tcl.body == nil || string(tcl.body.body) != data || !strings.Contains(tcl.body.label, "komando's stdin") {
		t.Fatalf("window body %+v, want the stdin text", tcl.body)
	}
	if text, bad := tcl.body.shown(tcl); bad != "" || !strings.Contains(text, "ALLOWED_HOSTS=*") {
		t.Errorf("window text %q, refused %q", text, bad)
	}
	dst := filepath.Join(t.TempDir(), ".env")
	st, err := upload(tcl, context.Background(), nil, sc, "-", dst, cpOpts{})
	if err != nil || read(t, dst) != data || st.SHA256 != tcl.body.sha256() {
		t.Fatalf("upload %+v %v, wrote %q", st, err, read(t, dst))
	}
}

// An agent's upload from stdin with no window record is refused, not sent
// unseen, and the server file stays.
func TestAgentStdinUploadWithoutWindowRefuses(t *testing.T) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	sc := localSFTP(t)
	saved := tcl.stdin
	t.Cleanup(func() { tcl.stdin = saved; tcl.body = nil; tcl.out.Reset() })
	tcl.stdin, tcl.body = strings.NewReader("new\n"), nil
	dst := filepath.Join(t.TempDir(), "a.conf")
	if err := os.WriteFile(dst, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := upload(tcl, context.Background(), nil, sc, "-", dst, cpOpts{})
	if e := toErr(err); e == nil || e.Code != "FILE_CHANGED" || read(t, dst) != "old\n" {
		t.Fatalf("got %v, server file %q", err, read(t, dst))
	}
}

// Before the window: a [hidden] value is refused, and a stream too big to
// hold is refused with the next command (a file); a person's upload and a
// dry run read nothing ahead.
func TestAgentStdinUploadRefusals(t *testing.T) {
	setHome(t, t.TempDir())
	saved := tcl.stdin
	t.Cleanup(func() { tcl.stdin = saved; tcl.body = nil; tcl.out.Reset() })
	tcl.stdin = strings.NewReader("keep\n")
	if err := noteStdinUpload(tcl); err != nil || tcl.body != nil {
		t.Fatalf("a person: %v, body %+v", err, tcl.body)
	}
	if b, _ := io.ReadAll(tcl.stdin); string(b) != "keep\n" {
		t.Errorf("a person's stream changed: %q", b)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	tcl.stdin = strings.NewReader("DB_PASSWORD=[hidden]\n")
	if e := toErr(noteStdinUpload(tcl)); e == nil || e.Code != "HIDDEN_VALUE" {
		t.Errorf("hidden value: %+v", e)
	}
	tcl.stdin = io.LimitReader(zeroes{}, hiddenScanMax+1)
	if e := toErr(noteStdinUpload(tcl)); e == nil || e.Code != "FILE_TOO_LARGE" || !strings.Contains(e.Hint, "komando copy FILE") {
		t.Errorf("too big: %+v", e)
	}
}

// zeroes is an endless stream of NUL bytes.
type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// The command reads an agent's stdin before it connects: a [hidden] value
// stops there, and a dry run reads nothing.
func TestAgentStdinUploadReadBeforeConnecting(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	setCallerEnv(t, "CLAUDECODE", "1")
	stdout, _, _ := streamRun(t, "A=[hidden]\n", "copy", "-", "web1:/tmp/a")
	if _, e := envelopeOf(t, stdout); e == nil || e.Code != "HIDDEN_VALUE" {
		t.Errorf("hidden value: %s", stdout)
	}
	in := strings.NewReader("not read")
	saved := tcl.stdin
	t.Cleanup(func() { tcl.stdin = saved })
	tcl.stdin = in
	_, _ = invRun(t, "copy", "-", "web1:/tmp/a", "--dry-run")
	if in.Len() != len("not read") {
		t.Error("a dry run read stdin")
	}
}

// R3: a folder named `-` is a folder, not stdin: an agent's sync still
// shows its file list.
func TestUploadFolderNamedDashIsListed(t *testing.T) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	t.Cleanup(func() { tcl.body = nil; tcl.out.Reset() })
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("-", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("-", "app.conf"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := noteUpload(tcl, "-", nil); err != nil {
		t.Fatal(err)
	}
	if tcl.body == nil || !strings.Contains(string(tcl.body.body), "app.conf") {
		t.Errorf("window body %+v, want the folder's file list", tcl.body)
	}
	// a path that does not exist still stops
	if err := noteUpload(tcl, "no-such-file", nil); err == nil {
		t.Error("a missing local file did not stop")
	}
}
