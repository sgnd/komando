package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// shReads is how /bin/sh reads line: the words of `set -- LINE`. A line
// that a ; or | ends early gives fewer words, or runs what follows.
func shReads(t *testing.T, line string) []string {
	t.Helper()
	c := exec.Command("/bin/sh", "-c", "set -- "+line+"\nprintf '%s\\0' \"$@\"")
	c.Dir = t.TempDir() // a line read wrongly may write files (r>s)
	got, err := c.Output()
	if err != nil {
		return []string{"<sh failed: " + err.Error() + ">"}
	}
	return strings.Split(strings.TrimSuffix(string(got), "\x00"), "\x00")
}

// startWordsServer is the fake server with dev and prod as plain servers
// that run commands on their own (exec on two servers: no session).
func startWordsServer(t *testing.T) *fakeServer {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("reads the line with /bin/sh")
	}
	srv := startFakeServer(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["prod"].Protected = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return srv
}

// received runs exec on both servers and gives the line the first
// exec request carried, and komando's error code ("" when it ran).
func received(t *testing.T, srv *fakeServer, args ...string) (string, string) {
	t.Helper()
	srv.take()
	code := runCode(t, append([]string{"host", "ssh", "exec", "*"}, args...)...)
	execs := srv.take()
	if len(execs) == 0 {
		return "", code
	}
	return execs[0].cmd, code
}

// The words after -- are the command and its arguments as the caller's
// shell gave them: the server's shell reads back the same words.
func TestExecWordsReachTheServerAsTyped(t *testing.T) {
	srv := startWordsServer(t)
	for _, c := range []struct {
		name  string
		words []string
	}{
		{"a word with a space", []string{"grep", "-c", "-F", "a b", "/tmp/n1.txt"}},
		{"a word with a quote", []string{"echo", "it's", `say "hi"`}},
		{"words with ; | > and $", []string{"echo", "x;y", "p|q", "r>s", "$HOME", "`id`"}},
		{"an empty word", []string{"usermod", "--unlock", "--expiredate", "", "alice"}},
		{"the grep of 2026-12-02", []string{"grep", "-c", "-F", "-x", `EMAIL_FROM="Example <noreply@example.com>"`, "/srv/app/.env"}},
		{"the guide's journal recipe", []string{"journalctl", "--no-pager", "-u", "nginx", "--since", "30m ago"}},
		{"a curl format", []string{"curl", "-sS", "-o", "/dev/null", "-w", `%{http_code}\n`, "https://example.com"}},
	} {
		line, code := received(t, srv, append([]string{"--"}, c.words...)...)
		if code != "" {
			t.Errorf("%s: %s", c.name, code)
			continue
		}
		if got := shReads(t, line); !slices.Equal(got, c.words) {
			t.Errorf("%s: the server got %q, its shell reads %q, want %q", c.name, line, got, c.words)
		}
	}
	// with --sudo the words are the command sudo's shell runs
	words := []string{"journalctl", "--no-pager", "-p", "err", "--since", "1h ago"}
	line, _ := received(t, srv, append([]string{"--sudo", "--"}, words...)...)
	if outer := shReads(t, line); len(outer) != 5 || !slices.Equal(shReads(t, outer[4]), words) {
		t.Errorf("--sudo: the server got %q, want sudo's shell to read %q", line, words)
	}
	// one word is a line for the server's shell, as -c is
	for _, args := range [][]string{{"--", "df -h / | tail -1"}, {"-c", "df -h / | tail -1"}} {
		if line, _ := received(t, srv, args...); line != "df -h / | tail -1" {
			t.Errorf("%q: the server got %q", args, line)
		}
	}
}

// The -- form komando's SHARED_FOLDER_CONFLICT hint gave before it named
// -c, run as written, writes the target file and nothing else.
func TestExecSharedFolderHintWritesTheTarget(t *testing.T) {
	srv := startWordsServer(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	srv.answer = func(cmd string) (string, int) {
		c := exec.Command("/bin/sh", "-c", cmd)
		c.Dir, c.Stdin = dir, strings.NewReader("new content\n")
		b, err := c.CombinedOutput()
		if err != nil {
			return string(b), 1
		}
		return string(b), 0
	}
	in := filepath.Join(t.TempDir(), "in.txt")
	if err := os.WriteFile(in, []byte("new content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCode(t, "host", "ssh", "exec", "*", "--stdin-file", in, "--", "sh", "-c", `cat > "$0"`, target); code != "" {
		t.Fatalf("the hint's command: %s", code)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "new content\n" {
		t.Errorf("target: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sh")); err == nil {
		t.Error("the content went to a file named sh")
	}
}

// The checks read the line that runs: a script given to sh -c as one
// word is checked as that script, and a word that only holds text is
// one argument for --read-only too.
func TestExecChecksReadTheLineThatRuns(t *testing.T) {
	srv := startWordsServer(t)
	if line, code := received(t, srv, "--", "sh", "-c", "rm -rf /tmp/n1-dir"); code != "POLICY_BLOCKED" || line != "" {
		t.Errorf("sh -c 'rm -rf ...': %s, the server got %q", code, line)
	}
	words := []string{"cat", "/tmp/n1.txt;touch /tmp/n1-marker"}
	line, code := received(t, srv, append([]string{"--read-only", "--"}, words...)...)
	if code != "" || !slices.Equal(shReads(t, line), words) {
		t.Errorf("--read-only cat of a name with ; in it: %s, the server got %q", code, line)
	}
	words = []string{"cat", "/tmp/n1.txt", ";", "touch", "/tmp/n1-marker"} // cat reads a file named ;
	if line, code := received(t, srv, append([]string{"--read-only", "--"}, words...)...); code != "" || !slices.Equal(shReads(t, line), words) {
		t.Errorf("--read-only cat with a ; word: %s, the server got %q", code, line)
	}
	if _, code := received(t, srv, "--read-only", "--", "sh", "-c", "touch /tmp/n1-marker"); code != "READ_ONLY_VIOLATION" {
		t.Errorf("--read-only sh -c 'touch ...': %s", code)
	}
	// a protected server still asks
	if err := store.Update(store.Save(), func(st *store.State) error { st.Hosts["prod"].Protected = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if line, code := received(t, srv, "--", "touch", "/tmp/a b"); code != "PROTECTED_TARGET" || line != "" {
		t.Errorf("protected: %s, the server got %q", code, line)
	}
}

// A word meant for the server's shell (a glob, $HOME) reaches it as it is;
// when the run fails, the hint names the -c form.
func TestExecWordsFailureNamesTheLineForm(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "ls: cannot access '/var/log/*.gz'\n", 2 }
	var data struct {
		Data struct {
			Results []struct {
				Error *struct{ Code, Hint string } `json:"error"`
			} `json:"results"`
		} `json:"data"`
	}
	got := captureOutput(t, func() error { return runRoot(t, "host", "ssh", "exec", "*", "--", "ls", "/var/log/*.gz") })
	if err := json.Unmarshal([]byte(got), &data); err != nil || len(data.Data.Results) == 0 {
		t.Fatalf("%v: %s", err, got)
	}
	if e := data.Data.Results[0].Error; e == nil || e.Code != "COMMAND_FAILED" || !strings.Contains(e.Hint, "-c 'ls /var/log/*.gz'") {
		t.Errorf("error: %+v", e)
	}
	// plain words keep the plain failure
	got = captureOutput(t, func() error { return runRoot(t, "host", "ssh", "exec", "*", "--", "ls", "/var/log/syslog") })
	if strings.Contains(got, "-c 'ls") {
		t.Errorf("plain words: %s", got)
	}
}

// On a Windows server the words are quoted for PowerShell.
func TestExecWordsOnWindowsArePowerShellWords(t *testing.T) {
	srv := startWindowsServer(t)
	for _, c := range []struct {
		words []string
		want  string
	}{
		{[]string{"Get-ChildItem", `C:\Program Files`, "-Filter", "*.log"}, `Get-ChildItem 'C:\Program Files' -Filter '*.log'`},
		{[]string{`C:\my tools\x.exe`, "--name", "it's", "$env:PATH", "", "a;b"}, `& 'C:\my tools\x.exe' --name 'it''s' '$env:PATH' '' 'a;b'`},
		{[]string{"Get-Content", `C:\app\app.log`, "-Tail", "50"}, `Get-Content C:\app\app.log -Tail 50`},
		{[]string{"Get-Service | Select-Object -First 1"}, "Get-Service | Select-Object -First 1"},
	} {
		srv.take()
		_ = runCode(t, append([]string{"host", "ssh", "exec", "win", "--"}, c.words...)...)
		execs := srv.take()
		if len(execs) == 0 {
			t.Errorf("%q: nothing reached the server", c.words)
			continue
		}
		if s := psScript(t, execs[0]); !strings.HasPrefix(s, c.want+"\n") {
			t.Errorf("%q: the script does not run %q:\n%s", c.words, c.want, s)
		}
	}
}
