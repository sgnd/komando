package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
)

// fakeServer is a loopback SSH server that runs nothing: it records each
// exec (command and input) and answers with chunks, a pause between them,
// so the client reads them as separate reads.
type fakeServer struct {
	port   int
	mu     sync.Mutex
	execs  []fakeExec
	chunks []string
	// answer, when set, gives each exec's whole stdout and exit status
	// instead of chunks
	answer func(cmd string) (string, int)
}

type fakeExec struct{ cmd, stdin string }

// dropMark as a reply chunk breaks the connection there.
const dropMark = "\x00drop"

func (s *fakeServer) take() []fakeExec {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.execs
	s.execs = nil
	return e
}

func (s *fakeServer) reply(chunks ...string) {
	s.mu.Lock()
	s.chunks = chunks
	s.mu.Unlock()
}

// startFakeServer starts the server and a temporary komando home with the
// hosts prod (protected) and dev pointing at it (dev counts as protected
// too: it is the same server).
func startFakeServer(t *testing.T) *fakeServer { t.Helper(); return startFakeServerKex(t, nil) }

// startFakeServerKex is startFakeServer with only the SSH key exchanges kex
// on the server (nil: x/crypto's defaults).
func startFakeServerKex(t *testing.T, kex []string) *fakeServer {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp) // os.UserHomeDir reads USERPROFILE on Windows
	setHome(t, filepath.Join(tmp, ".komando"))
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("KOMANDO_OUTPUT", "json")

	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: kex},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &fakeServer{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()

	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmp, "id_test")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["prod"] = &store.Host{Name: "prod", Address: "127.0.0.1", Port: s.port, User: "deploy", Identity: keyPath, Protected: true}
		st.Hosts["dev"] = &store.Host{Name: "dev", Address: "localhost", Port: s.port, User: "deploy", Identity: keyPath}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	savedW := tcl.out.W
	tcl.out.W = io.Discard
	t.Cleanup(func() { tcl.out.W = savedW })
	return s
}

func (s *fakeServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				if r.WantReply {
					_ = r.Reply(r.Type == "exec" || r.Type == "env" || r.Type == "pty-req", nil)
				}
				if r.Type != "exec" {
					continue
				}
				var p struct{ Cmd string }
				_ = ssh.Unmarshal(r.Payload, &p)
				s.mu.Lock()
				s.execs = append(s.execs, fakeExec{cmd: p.Cmd})
				i, chunks, status := len(s.execs)-1, s.chunks, 0
				if s.answer != nil {
					var o string
					o, status = s.answer(p.Cmd)
					chunks = []string{o}
				}
				s.mu.Unlock()
				go func() {
					read := make(chan struct{})
					go func() {
						b, _ := io.ReadAll(ch)
						s.mu.Lock()
						if i < len(s.execs) {
							s.execs[i].stdin = string(b)
						}
						s.mu.Unlock()
						close(read)
					}()
					for _, c := range chunks {
						if c == dropMark { // the link breaks mid-command
							_ = nc.Close()
							return
						}
						_, _ = ch.Write([]byte(c))
						time.Sleep(40 * time.Millisecond)
					}
					select {
					case <-read:
					case <-time.After(time.Second):
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{uint32(status)}))
					_ = ch.Close()
				}()
			}
		}()
	}
}

func runRoot(t *testing.T, args ...string) error {
	t.Helper()
	root := newRoot(tcl)
	t.Cleanup(endCommand) // the next test starts with none of this command's flags
	root.SetArgs(append([]string{"--host-key-policy", "accept-new"}, args...))
	root.SilenceErrors, root.SilenceUsage = true, true
	_, err := root.ExecuteContextC(withCall(context.Background(), tcl))
	return err
}

// The input of exec --stdin-file and the interpreter of script are
// checked like the command itself.
func TestStdinAndInterpreterChecked(t *testing.T) {
	srv := startSessionServer(t, "", true)
	tmp := t.TempDir()
	evil := filepath.Join(tmp, "evil.sh")
	_ = os.WriteFile(evil, []byte("rm -rf / --no-preserve-root\n"), 0o600)
	writes := filepath.Join(tmp, "writes.sh")
	_ = os.WriteFile(writes, []byte("uptime\necho pwned | tee /etc/motd\n"), 0o600)
	benign := filepath.Join(tmp, "benign.sh")
	_ = os.WriteFile(benign, []byte("uptime\ndf -h /\n"), 0o600)
	file := func(name, body string) string {
		p := filepath.Join(tmp, name)
		_ = os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	const bashScript = "#!/bin/bash\nset -eu\n# it's a check\ndf -h /\n"
	const envScript = "#!/usr/bin/env bash\ncat <<EOF\ndon't panic\nEOF\nuptime\n"
	shebang, envBang := file("check.sh", bashScript), file("check2.sh", envScript)
	positional := file("pos.sh", "find /data \"$1\"\n")
	data := file("data.csv", "id,cmd\n1,rm -rf /x\n2,a > b\n")
	report := file("report.sql", "select count(*) from t where n > 5;\n")
	escape := file("escape.sql", "select 1;\n\\! touch /data/x\n")

	cases := []struct {
		name  string
		args  []string
		code  string // "" = it runs
		stdin string // what the server got, when it runs
	}{
		{"policy reads the input", []string{"host", "ssh", "exec", "dev", "--stdin-file", evil, "--", "bash -s"}, "POLICY_BLOCKED", ""},
		{"read-only input that writes", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", writes, "--", "bash -s"}, "READ_ONLY_VIOLATION", ""},
		{"read-only input, destructive", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", evil, "--", "bash -s"}, "POLICY_BLOCKED", ""},
		{"read-only bash -s with a read-only script", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", benign, "--", "bash -s"}, "", "uptime\ndf -h /\n"},
		{"read-only reader of data", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", data, "--", "wc -l"}, "", "id,cmd\n1,rm -rf /x\n2,a > b\n"},
		{"psql is not a known read (db query is)", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", report, "--", "psql app"}, "READ_ONLY_VIOLATION", ""},
		{"read-only SQL input with a shell escape", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", escape, "--", "psql app"}, "READ_ONLY_VIOLATION", ""},
		{"script arguments after --", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", positional, "--", "bash -s -- -delete"}, "READ_ONLY_VIOLATION", ""},
		{"script --arg", []string{"host", "ssh", "exec", "prod", "--script", positional, "--read-only", "--arg", "-delete"}, "READ_ONLY_VIOLATION", ""},
		{"script with #!/bin/bash", []string{"host", "ssh", "exec", "prod", "--script", shebang, "--read-only"}, "", bashScript},
		{"script with #!/usr/bin/env bash", []string{"host", "ssh", "exec", "prod", "--script", envBang, "--read-only"}, "", envScript},
		{"bash -s with #!/bin/bash", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", shebang, "--", "bash -s"}, "", bashScript},
		{"bash -s with #!/usr/bin/env bash", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", envBang, "--", "bash -s"}, "", envScript},
		{"env value that runs code", []string{"host", "ssh", "exec", "prod", "--read-only", "-e", "PS4=$(rm -rf /data)", "--", "bash -xc :"}, "READ_ONLY_VIOLATION", ""},
		{"env value filled in, read-only", []string{"host", "ssh", "exec", "prod", "--read-only", "-e", "dir=/var/log", "--", "find $dir -name '*.gz'"}, "", "export dir='/var/log'; "},
		{"read-only, input piped into a shell", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", benign, "--", "cat | sh"}, "READ_ONLY_VIOLATION", ""},
		{"no --read-only on protected", []string{"host", "ssh", "exec", "prod", "--stdin-file", benign, "--", "bash -s"}, "PROTECTED_TARGET", ""},
		{"interpreter tee", []string{"host", "ssh", "exec", "prod", "--read-only", "--interpreter", "tee /etc/passwd", "--script", benign}, "READ_ONLY_VIOLATION", ""},
		{"interpreter with -c", []string{"host", "ssh", "exec", "prod", "--read-only", "--interpreter", `sh -c "systemctl stop nginx" #`, "--script", benign}, "READ_ONLY_VIOLATION", ""},
		{"interpreter python", []string{"host", "ssh", "exec", "prod", "--read-only", "--interpreter", "python3", "--script", benign}, "READ_ONLY_VIOLATION", ""},
		{"read-only shell script", []string{"host", "ssh", "exec", "prod", "--read-only", "--interpreter", "bash -eu", "--script", benign}, "", "uptime\ndf -h /\n"},
		{"read-only script that writes", []string{"host", "ssh", "exec", "prod", "--read-only", "--script", writes}, "READ_ONLY_VIOLATION", ""},
		{"env value turns find into a delete", []string{"host", "ssh", "exec", "prod", "--read-only", "-e", "X=-delete", "--", "find /srv $X"}, "READ_ONLY_VIOLATION", ""},
		// --read-only is an allowlist on a protected target: a command
		// komando does not know reads still needs --yes, even though the
		// denylist lets it pass (it changes nothing komando can see)
		{"allowlist: unknown command is refused", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "mytool --status"}, "READ_ONLY_VIOLATION", ""},
		{"allowlist: unknown in a pipe is refused", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "cat /etc/hosts | mytool"}, "READ_ONLY_VIOLATION", ""},
		{"allowlist: unknown in a shell is refused", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "sh -c 'mytool --status'"}, "READ_ONLY_VIOLATION", ""},
		{"allowlist: unknown script command is refused", []string{"host", "ssh", "exec", "prod", "--read-only", "--stdin-file", benign, "--", "bash -s"}, "", "uptime\ndf -h /\n"},
		{"allowlist: known read runs", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "cat /etc/hostname"}, "", ""},
		{"allowlist: ps runs", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "ps aux | grep nginx"}, "", ""},
		{"allowlist: docker ps runs", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "docker ps"}, "", ""},
		{"allowlist: docker rm is a clear write", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "docker rm web"}, "READ_ONLY_VIOLATION", ""},
		{"allowlist: systemctl status runs", []string{"host", "ssh", "exec", "prod", "--read-only", "--", "systemctl status nginx"}, "", ""},
		{"compose file in a folder komando cannot tell", []string{"host", "ssh", "exec", "prod", "--yes", "--", `cd "$APP" && docker compose up -d`}, "POLICY_BLOCKED", ""},
	}
	for _, c := range cases {
		err := runRoot(t, c.args...)
		code := ""
		if err != nil {
			code = toErr(err).Code
		}
		execs := srv.take()
		if code != c.code {
			t.Errorf("%s: error %q, want %q (%v)", c.name, code, c.code, err)
		}
		if c.code != "" && len(execs) != 0 {
			t.Errorf("%s: the server ran %d command(s): %+v", c.name, len(execs), execs)
		}
		if c.code == "" {
			var starts []fakeExec
			for _, x := range execs {
				if strings.Contains(x.cmd, "mkfifo") {
					starts = append(starts, x)
				}
			}
			if len(starts) != 1 || starts[0].stdin != c.stdin {
				t.Errorf("%s: the server got %d session start(s), want one with input %q: %+v", c.name, len(starts), c.stdin, starts)
			}
		}
	}
}

// A --var value cannot turn into an option, and a read-only recipe is
// held to its promise once filled in.
func TestRecipeVarsChecked(t *testing.T) {
	srv := startFakeServer(t)
	cases := []struct {
		args []string
		code string
	}{
		{[]string{"snippet", "exec", "big-files", "prod", "--var", "path=-delete"}, "OPTION_LIKE_VAR"},
		{[]string{"snippet", "exec", "big-dirs", "prod", "--var", "path=--files0-from=/etc/x"}, "OPTION_LIKE_VAR"},
		{[]string{"snippet", "exec", "big-dirs", "prod", "--var", "path=-o/etc/x"}, "OPTION_LIKE_VAR"},
		{[]string{"snippet", "exec", "oom", "prod", "--var", "since=-2h"}, ""}, // a relative time
		{[]string{"snippet", "exec", "big-files", "prod", "--var", "path=./-odd-dir"}, ""},
		{[]string{"snippet", "create", "wipe", "find {{path=/srv}} -delete", "--read-only"}, "READ_ONLY_VIOLATION"},
	}
	for _, c := range cases {
		err := runRoot(t, c.args...)
		code := ""
		if err != nil {
			code = toErr(err).Code
		}
		n := len(srv.take())
		if code != c.code {
			t.Errorf("%v: error %q, want %q (%v)", c.args, code, c.code, err)
		}
		if c.code != "" && n != 0 {
			t.Errorf("%v: the server ran it", c.args)
		}
	}
	// a saved read-only recipe that does not keep the promise once filled
	// in (or under a stricter check than when it was saved) runs as a
	// change: a protected server needs --yes, and then it runs
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Snippets["peek"] = &store.Snippet{Name: "peek", Command: "cat {{f}}", ReadOnly: true}
		st.Snippets["finder"] = &store.Snippet{Name: "finder", Command: "find /data/app -name {{n}} -exec {{x}} {} +", ReadOnly: true}
		st.Snippets["procs"] = &store.Snippet{Name: "procs", Command: "ps aux | python3 -c 'import sys'", ReadOnly: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// finder with x=rm deletes files (rule rm-files): it needs --allow-dangerous too
	for _, name := range []string{"finder", "procs"} {
		args := []string{"snippet", "exec", name, "prod", "--var", "n=x", "--var", "x=rm"}
		want, approve := "POLICY_BLOCKED", []string{"--yes", "--allow-dangerous"}
		if name == "procs" {
			args, want, approve = args[:4], "PROTECTED_TARGET", []string{"--yes"}
		}
		if err := runRoot(t, args...); toErr(err) == nil || toErr(err).Code != want {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(srv.take()); n != 0 {
			t.Errorf("%s ran without --yes", name)
		}
		if err := runRoot(t, append(approve, args...)...); err != nil {
			t.Errorf("%s --yes: %v", name, err)
		}
		if n := len(srv.take()); n != 1 {
			t.Errorf("%s --yes: %d runs", name, n)
		}
	}
	if err := runRoot(t, "snippet", "exec", "peek", "prod", "--var", "f=/etc/hosts"); err != nil {
		t.Errorf("peek: %v", err)
	}
	srv.take()
}

// Every built-in read-only recipe, filled in with its defaults, passes the
// read-only check (snippet exec applies it).
func TestBuiltinRecipesAreReadOnly(t *testing.T) {
	for _, r := range recipes {
		if r.Mutating {
			continue
		}
		vars := map[string]string{}
		for _, m := range tmplRe.FindAllStringSubmatch(r.Cmd, -1) {
			if d, ok := r.Params[m[1]]; ok && d == "" {
				vars[m[1]] = "example.com"
			}
		}
		cmd, err := render(r.Cmd, r.Params, vars)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		if w := readOnlyViolation(cmd); w != "" {
			t.Errorf("%s: %q", r.Name, w)
		}
	}
}

// Streamed output is redacted by whole lines, so a secret split across
// two reads does not reach the agent in pieces.
func TestStreamRedactsSplitSecrets(t *testing.T) {
	srv := startSessionServer(t, "", true)
	asAgent(t, false, true) // agents get masking
	cases := []struct {
		chunks []string
		leaks  []string
	}{
		{[]string{"export DB_PASS", "WORD=hunter2hunter2\n"}, []string{"hunter2hunter2"}},
		{[]string{"line one\nAPI_TOKEN=abcd", "efgh1234ijkl\n"}, []string{"efgh1234ijkl"}},
		{[]string{"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\n", "QyNTUxOQAAACDUMMYBODYKEY\n-----END OPENSSH PRIVATE KEY-----\n"}, []string{"b3BlbnNzaC1rZXkt", "DUMMYBODYKEY"}},
		{[]string{"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\nQyNTUxOQAAACDUMMYBODYKEY\n-----END OPENSSH PRIVATE KEY-----\n"}, []string{"b3BlbnNzaC1rZXkt", "DUMMYBODYKEY"}},
	}
	for i, c := range cases {
		srv.log = strings.Join(c.chunks, "")
		for _, format := range []string{"json", "text"} {
			got := captureOutput(t, func() error {
				return runRoot(t, "-o", format, "host", "ssh", "exec", "prod", "--read-only", "--stream", "--", "tail -f /var/log/app.log")
			})
			for _, l := range c.leaks {
				if strings.Contains(got, l) {
					t.Errorf("case %d, %s: %q leaked:\n%s", i, format, l, got)
				}
			}
			if format == "json" && !strings.Contains(got, `"event":"output"`) {
				t.Errorf("case %d: no output events:\n%s", i, got)
			}
		}
		srv.take()
	}
}

// captureOutput collects what komando prints on the test call's stdout
// and stderr (the text stream).
func captureOutput(t *testing.T, run func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	savedOut, savedErr := tcl.out.W, tcl.out.Err
	tcl.out.W, tcl.out.Err = w, w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err = run()
	_ = w.Close()
	tcl.out.W, tcl.out.Err = savedOut, savedErr
	got := <-done
	if err != nil {
		t.Logf("run: %v", err)
	}
	return got
}

func TestLineBuffer(t *testing.T) {
	p := &out.Printer{Mask: true, Secrets: func() map[string]string { return map[string]string{"DB_PASS": "S3cretVaultValue-9921"} }}
	long := strings.Repeat("x", streamCap+10)
	cases := []struct {
		chunks []string
		leaks  []string
	}{
		{[]string{"db password is S3cretVaul", "tValue-9921 ok\n"}, []string{"S3cretVaul", "tValue-9921"}},
		{[]string{"a\nb S3cret", "VaultValue-9921", " c\nd"}, []string{"S3cretVaultValue-9921", "VaultValue"}},
		{[]string{"-----BEGIN RSA PRIV", "ATE KEY-----\nMIIEdummyKEYbody1\n", "MIIEdummyKEYbody2\n-----END RSA PRIVATE KEY-----\nok\n"}, []string{"dummyKEYbody"}},
		{[]string{"-----BEGIN EC PRIVATE KEY-----\nMIIEdummyKEYbody1\n"}, []string{"dummyKEYbody"}}, // never closed: hidden to the end
		{[]string{long, "S3cretVaultValue-9921\n"}, []string{"S3cretVaultValue-9921"}},
	}
	for i, c := range cases {
		var b lineBuffer
		var got, whole strings.Builder
		for _, ch := range c.chunks {
			got.WriteString(p.Redact(b.add([]byte(ch))))
			whole.WriteString(ch)
		}
		got.WriteString(p.Redact(b.flush()))
		for _, l := range c.leaks {
			if strings.Contains(got.String(), l) {
				t.Errorf("case %d: %q leaked: %.200q", i, l, got.String())
			}
		}
		if want := p.Redact(whole.String()); got.String() != want {
			t.Errorf("case %d: got %.200q, want %.200q", i, got.String(), want)
		}
	}
	var b lineBuffer
	if s := b.add([]byte("one\ntw")); s != "one\n" {
		t.Errorf("add = %q", s)
	}
	if s := b.add([]byte("o\n")); s != "two\n" {
		t.Errorf("add = %q", s)
	}
	if s := b.add([]byte(strings.Repeat("y", streamCap+1))); len(s) != streamCap+1-streamKeep {
		t.Errorf("a long line: %d bytes out", len(s))
	}
}

// A custom deny pattern that does not compile fails doctor and is marked in
// policy list, and every command is blocked until it is fixed.
func TestInvalidDenyPatternReported(t *testing.T) {
	startFakeServer(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Settings.ExtraDenyPattern = []string{`kubectl\s+delete(`}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range securityChecks(tcl, st) {
		if c.Name == "security:deny_rule:"+policy.CustomID(`kubectl\s+delete(`) {
			found = !c.OK && strings.Contains(c.Detail, "not a regular expression komando can read")
		}
	}
	if !found {
		t.Error("doctor does not report the broken deny rule")
	}
	got := captureOutput(t, func() error { return runRoot(t, "policy", "list") })
	if !strings.Contains(got, `"error":"matches every command: your deny rule`) {
		t.Errorf("policy list: %s", got)
	}
	if err := runRoot(t, "host", "ssh", "exec", "prod", "--read-only", "--", "uptime"); toErr(err) == nil || toErr(err).Code != "POLICY_BLOCKED" {
		t.Errorf("exec with a broken rule: %v", err)
	}
}

// Forms that slipped past the read-only check, and everyday reads that
// must stay read-only.
func TestReadOnlyBypassesClosed(t *testing.T) {
	writes := []string{
		// options and arguments around -c
		`bash -c -- 'rm -rf /data'`,
		`bash -c -e 'rm -rf /data'`,
		`bash -o pipefail -c -- 'rm -rf /data'`,
		`sh -c 'find /data "$0"' -delete`,
		`bash -c 'find /data $1' x -delete`,
		`bash -c 'r"$1" -rf /data' x m`,
		// values komando cannot see, in a command whose arguments decide
		`X=-delete; find /data $X`,
		`find /data $(echo -delete)`,
		"find /data `echo -delete`",
		`set -- -delete; find /data "$1"`,
		`echo -delete | xargs find /data`,
		`printf -- '-exec\nrm\n{}\n;' | xargs find /data`,
		`ls | xargs sh -c 'rm $0'`,
		`kubectl -n "$NS" delete pod x`,
		// comments, here-documents and case in $( )
		"echo hi # it's\nrm -rf /data\n#'",
		"cat <<EOF\nit's\nEOF\nrm -rf /data",
		"cat <<-'EOF'\n\tit's\n\tEOF\nrm -rf /data",
		"cat <<EOF\n$(rm -rf /data)\nEOF",
		`echo $(case 1 in *) rm -rf /data;; esac)`,
		`echo 'unclosed`,
		`echo "unclosed`,
		`echo $(ls`,
		// brace expansion
		`{rm,-rf,/data}`,
		// variables that run code
		`PS4='$(rm -rf /data)' bash -xc :`,
		`echo 'rm -rf /data' | BASH_ENV=/dev/stdin bash -c :`,
		`env 'BASH_FUNC_x%%=() { rm -rf /data; }' bash -c x`,
		`LD_PRELOAD=/tmp/x.so ls`,
		`export PROMPT_COMMAND='rm -rf /data'`,
		`sudo GIT_SSH_COMMAND='rm -rf /data' git ls-remote x`,
		// builtins and tools that run commands or write
		`hash -p /bin/rm cat; cat /data/x`,
		`git -c alias.zz='!rm -rf /data' zz`,
		`git --config-env=core.pager=X log`,
		`echo x | sed 'e rm -rf /data'`,
		`sed -n 'w /etc/cron.d/x' f`,
		`sed 's/a/b/w /etc/x' f`,
		`sed '1e id' f`,
		`sed -e 's/x/rm -rf \/data/e' f`,
		`sed -f prog.sed f`,
		`gawk --source='BEGIN{system("rm")}'`,
		`gawk -e 'BEGIN{system("rm")}'`,
		`gawk 'BEGIN{f="sys" "tem"; @f("rm -rf /data")}'`,
		`awk '{print | "sh"}' f`,
		`awk 'BEGIN{"rm x" | getline}'`,
		`tar -cf /dev/null /etc --checkpoint=1 --checkpoint-action=exec='rm -rf /data'`,
		`tar xzf a.tgz`,
		`tar -xf a.tar`,
		`tar -cf /tmp/backup.tar /etc`,
		`tar -I 'sh -c x' -tf a`,
		`vim -es -c '!rm -rf /data' -c q`,
		`script -qc 'rm -rf /data' /dev/null`,
		`sg root -c 'rm -rf /data'`,
		`psql -c '\! rm -rf /data'`,
		`psql -Atc '\o /tmp/x'`,
		`psql -f report.sql`,
		`echo '\! rm' | psql app`,
		`psql app < q.sql`,
		`mysql -e 'system rm -rf /data'`,
		`psql -c 'DROP TABLE users'`,
		`psql -Atc "delete from users where id = 1"`,
		`psql -c 'select 1; update t set a = 1'`,
		`psql -c 'with x as (delete from t returning *) select * from x'`,
		`psql -c 'select * into t2 from t'`,
		`psql -c 'select pg_terminate_backend(42)'`,
		`mysql -e 'TRUNCATE t'`,
		`mysql -e "SET GLOBAL max_connections = 10"`,
		`mysql -e $'select 1 # comment\n; insert into t values (1)'`,
		`mariadb --execute='insert into t values (1)'`,
		`psql -c "select 'a\\'; delete from t; select '"`,
		`sort -o /etc/hosts /etc/hosts`,
		`sort -uo out.txt in.txt`,
		`uniq a /tmp/out`,
		`split -l 1 f /tmp/p`,
		`openssl rand -out /tmp/x 8`,
		`openssl req -new -keyout k.pem -nodes`,
		`date -s 2020-01-01`,
		`date --set='2020-01-01'`,
		`date 010100002020`,
		`hostname newname`,
		`hostname -F /etc/hostname`,
		`dmesg -C`,
		`dmesg -c`,
		`dmesg -n 1`,
		`less +'!rm x' f`,
		`less -o /tmp/copy f`,
		`redis-cli flushall`,
		`redis-cli -h r1 -n 2 del session:1`,
		`redis-cli config set maxmemory 1mb`,
		`redis-cli --pipe < cmds.txt`,
		`valkey-cli -a pw set k v`,
		`redis-cli --cluster reshard r1:6379`,
		`echo 'del k' | redis-cli`,
		`mysql --pager='rm -rf /data'`,
		`chrt -o 0 rm /data/x`,
		`taskset 1 rm /data/x`,
		`taskset 0x3 rm /data/x`,
		`numactl -N 0 rm /data/x`,
		`faketime '2020-01-01' rm /data/x`,
		// global options before the subcommand
		`kubectl -n prod delete pod x`,
		`systemctl -H db1 restart nginx`,
		`docker --context prod rm -f x`,
		`apt-get -o Dpkg::Options::=x install evil`,
		`iptables -t nat -A PREROUTING -j DROP`,
		// commands that write files
		`gzip /data/db.sql`,
		`gunzip /data/db.sql.gz`,
		`xz -T0 /data/x`,
		`unzip a.zip`,
		`patch -p1 < x.diff`,
		`curl -o /etc/x http://h/`,
		`curl -O http://h/x`,
		`curl -sSLo /etc/x http://h/`,
		`curl -X DELETE http://localhost:9200/idx`,
		`curl -d '{}' http://h/`,
		`curl -T f ftp://h/`,
		`wget http://h/x`,
		`wget -O /etc/x http://h/`,
		`sqlite3 app.db 'DELETE FROM t'`,
		`crontab file`,
		`crontab`,
		`docker exec c rm /x`,
		`kubectl exec pod -- rm /x`,
		`git branch -D main`,
		`git tag v1`,
		`git config user.name x`,
		`git stash`,
		`git diff --output=/etc/x`,
		`npm run build`,
		// not known to only read: the strict allowlist refuses these too
		// psql and mysql run in no read-only transaction; FOO may be a setting
		`psql -Atc 'select 1'`,
		`mysql -e 'SHOW PROCESSLIST'`,
		`psql -c "select 'drop table x; delete' as note, comment, role from t"`,
		`psql -c 'select replace(name, $$a$$, $$b$$) from t -- update later'`,
		`psql -c 'explain select * from t'`,
		`psql -c 'set statement_timeout = 1000; select 1'`,
		`FOO=1 ls`,
		`psql -c '\dt'`,
		`mysql -e $'select a # delete\n from t'`,
		// git runs what the repository's own config names (core.fsmonitor ...)
		`git log --oneline -5`,
		`git -C /srv/app status`,
		`git branch -a`,
		`git branch`,
		`git tag -l 'v*'`,
		`git config --get user.name`,
		`git config user.name`,
		`git remote -v`,
		`git stash list`,
		`curl -s http://localhost/health`,
		`curl -fsS -o /dev/null -w '%{http_code}' http://h/`,
		`curl -H 'Accept: x' -X GET http://h/`,
		`wget -qO- http://h/`,
		`wget --spider http://h/`,
		`patch --dry-run -p1 < x.diff`,
		`systemctl -H db1 status nginx`,
		`docker --context prod ps`,
		`psql -c "select E'it\\'s' as a"`,
		`less -R f`,
		`chrt -p 1234`,
		`taskset -c 0 ls`,
		`ls {a,b}`,
	}
	for _, c := range writes {
		if w := readOnlyViolation(c); w == "" {
			t.Errorf("%q: read-only, want a violation", c)
		}
	}
	reads := []string{
		"#!/bin/bash\nset -eu\ndf -h\n",
		"#!/bin/sh\nls\n",
		"#!/usr/bin/env bash\n# check disk\ndf -h / # root\n",
		"cat <<EOF\nit's fine, don't worry\nEOF\nuptime",
		"cat <<'EOF'\n$(rm -rf /data)\nEOF",
		`echo $(case x in a) echo a;; esac)`,
		`ps aux | awk '/systemd/'`,
		`awk '/filesystem/' f`,
		`awk '/ERROR|WARN/' log`,
		`awk '$1 == "a" || $2 == "b"' f`,
		`awk '{print "a > b"}' f`,
		`node -v`,
		`php -v`,
		`perl -v`,
		`bash --version`,
		"exec 2>&1; ls",
		`bash -c 'ls $1' x /etc`,
		`sed -n '1,5p' f`,
		`sed 's/a/b/g' f`,
		`sed -e '/^#/d' -e 's/x/y/' f`,
		`sed -n '/start/,/end/p' f`,
		`tar -tzf a.tgz`,
		`tar tzf a.tgz`,
		`tar -czf - /etc | wc -c`,
		`gzip -dc x.gz | head`,
		`zcat x.gz`,
		`cat x | gzip | wc -c`,
		`unzip -l a.zip`,
		`crontab -l`,
		`crontab -u bob -l`,
		`kubectl -n prod get pods`,
		`sort -n -k2 f`,
		`sort -u f | head`,
		`uniq -c f`,
		`uniq -f 2 f`,
		`openssl x509 -in c.pem -noout -text`,
		`date +%s`,
		`date -d @1700000000 -u`,
		`date --date='yesterday' +%F`,
		`date --date tomorrow`,
		`hostname`,
		`hostname -I`,
		`dmesg -T --level=err,warn`,
		`dmesg -H -x`,
		`redis-cli -h r1 -p 6380 info memory`,
		`redis-cli --scan --pattern 'sess:*' --count 100`,
		`redis-cli -n 2 get k`,
		`redis-cli --bigkeys`,
		`redis-cli config get maxmemory`,
		`redis-cli --cluster check r1:6379`,
		`echo it\'s`,
		`grep "it's" f`,
		`find /var/log -name '*.log' -mtime +7`,
		`for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u"; done`,
	}
	for _, c := range reads {
		if w := readOnlyViolation(c); w != "" {
			t.Errorf("%q: %q, want read-only", c, w)
		}
	}
}

// --dry-run is never blocked by the check of the input or of the
// read-only promise; it says what the real run would need.
func TestDryRunReportsInputStops(t *testing.T) {
	srv := startFakeServer(t)
	tmp := t.TempDir()
	evil := filepath.Join(tmp, "evil.sh")
	_ = os.WriteFile(evil, []byte("rm -rf / --no-preserve-root\n"), 0o600)
	writes := filepath.Join(tmp, "writes.sh")
	_ = os.WriteFile(writes, []byte("echo x | tee /etc/motd\n"), 0o600)
	cases := []struct {
		args       []string
		code, rule string
	}{
		{[]string{"--dry-run", "host", "ssh", "exec", "dev", "--stdin-file", evil, "--", "bash -s"}, "POLICY_BLOCKED", ""},
		{[]string{"--dry-run", "host", "ssh", "exec", "dev", "--script", evil}, "POLICY_BLOCKED", ""},
		{[]string{"--dry-run", "host", "ssh", "exec", "prod", "--read-only", "--stdin-file", writes, "--", "bash -s"}, "READ_ONLY_VIOLATION", ""},
		// user lock and user add --shell stopped here before the cut (D1)
		{[]string{"--dry-run", "host", "ssh", "exec", "dev", "--", "usermod", "-L", "-e", "1", "root"}, "POLICY_BLOCKED", "account-lock"},
		{[]string{"--dry-run", "host", "ssh", "exec", "dev", "--", "passwd", "-l", "root"}, "POLICY_BLOCKED", "account-lock"},
		{[]string{"--dry-run", "host", "ssh", "exec", "dev", "--", "usermod", "-s", "/sbin/nologin", "root"}, "POLICY_BLOCKED", "account-lock"},
	}
	for _, c := range cases {
		tcl.out.Reset()
		var err error
		got := captureOutput(t, func() error { err = runRoot(t, c.args...); return err })
		if err != nil {
			t.Errorf("%v: %v", c.args, err)
		}
		if !strings.Contains(got, `"would_be_blocked"`) || !strings.Contains(got, c.code) {
			t.Errorf("%v: no would_be_blocked %s:\n%s", c.args, c.code, got)
		}
		if !strings.Contains(got, c.rule) {
			t.Errorf("%v: would_be_blocked names no %s:\n%s", c.args, c.rule, got)
		}
		if n := len(srv.take()); n != 0 {
			t.Errorf("%v: the server ran it", c.args)
		}
	}
	tcl.out.Reset()
}

// A line that only mentions a key header (a log, a grep) holds the
// stream for at most pemHold; then the lines after it come out, and the
// key-like lines right after the header stay hidden.
func TestLineBufferPEMMention(t *testing.T) {
	var b lineBuffer
	var got strings.Builder
	got.WriteString(b.add([]byte("before\naudit: found -----BEGIN RSA PRIVATE KEY----- in /tmp/x\nMIIEdummyKEYbody1\n")))
	if got.String() != "before\n" {
		t.Errorf("held too little: %q", got.String())
	}
	line := "2026-11-05 GET /health 200 ok\n"
	for i := 0; i < 2*pemHold/len(line); i++ {
		got.WriteString(b.add([]byte(line)))
	}
	s := got.String()
	if !strings.Contains(s, "[hidden: private key]\n"+line) || strings.Count(s, line) < pemHold/len(line) {
		t.Errorf("the lines after the mention did not come out (%d bytes): %.300q", len(s), s)
	}
	if strings.Contains(s, "dummyKEYbody") || strings.Contains(s, "BEGIN RSA") {
		t.Errorf("key-like text leaked: %.300q", s)
	}
	// a real key, even a long one, is still held to its END line
	var k lineBuffer
	body := strings.Repeat("MIIEdummyKEYbodyMIIEdummyKEYbodyMIIEdummyKEYbodyMIIEdummyKEYbody\n", 100)
	if s := k.add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + body)); s != "" {
		t.Errorf("a key was let out: %.100q", s)
	}
	if s := k.add([]byte("-----END OPENSSH PRIVATE KEY-----\n")); !strings.Contains(s, "END OPENSSH") {
		t.Errorf("the key did not come out whole: %.100q", s)
	}
}

// A forced cut of a long line must not split a hidden value longer than
// streamKeep into two halves that each pass the masker.
func TestLineBufferLongValueAtCut(t *testing.T) {
	secret := strings.Repeat("Q7", streamKeep) // 8 KiB, longer than streamKeep
	p := &out.Printer{Secrets: func() map[string]string { return map[string]string{"big": secret} }}
	b := lineBuffer{mask: p}
	var got strings.Builder
	got.WriteString(p.Redact(b.add([]byte(strings.Repeat("x", streamCap-len(secret)/2)))))
	got.WriteString(p.Redact(b.add([]byte(secret))))
	got.WriteString(p.Redact(b.add([]byte("\n"))))
	got.WriteString(p.Redact(b.flush()))
	if strings.Contains(got.String(), secret[:len(secret)/2]) || strings.Contains(got.String(), secret[len(secret)/2:]) || !strings.Contains(got.String(), "[credential:big]") {
		t.Errorf("value split at the cut: %d bytes out, marker %v", got.Len(), strings.Contains(got.String(), "[credential:big]"))
	}
}

// A forced cut must not split a pattern mask so its value shows in the tail.
func TestLineBufferPatternAtCut(t *testing.T) {
	p := &out.Printer{Mask: true}
	b := lineBuffer{mask: p}
	value := strings.Repeat("h2", 2500) // the cut falls inside it
	var got strings.Builder
	got.WriteString(p.Redact(b.add([]byte(strings.Repeat("x ", streamCap/2) + "password=" + value[:10]))))
	got.WriteString(p.Redact(b.add([]byte(value[10:]))))
	got.WriteString(p.Redact(b.add([]byte(" done\n"))))
	got.WriteString(p.Redact(b.flush()))
	if s := got.String(); strings.Contains(s, "h2h2") || !strings.HasSuffix(s, " done\n") {
		t.Errorf("the value showed after the cut: %.200q", s[streamCap-100:])
	}
}

// A private key open at a forced cut is hidden whole, through its END line,
// and the stream goes on after it.
func TestLineBufferPEMAtCut(t *testing.T) {
	for _, p := range []*out.Printer{nil, {Mask: true}} {
		b := lineBuffer{mask: p}
		var got strings.Builder
		got.WriteString(b.add([]byte("start\n-----BEGIN RSA PRIVATE KEY-----\n")))
		got.WriteString(b.add([]byte(strings.Repeat("MIIEsecretKEYbody", streamCap/16+10))))
		got.WriteString(b.add([]byte("MIIEsecretKEYbody\n-----END RSA PRIVATE KEY-----\nafter\n")))
		got.WriteString(b.flush())
		s := got.String()
		if strings.Contains(s, "secretKEY") || !strings.Contains(s, "[hidden: private key]") || !strings.Contains(s, "after\n") || !strings.HasPrefix(s, "start\n") {
			t.Errorf("mask %v: %.200q", p != nil, s)
		}
	}
}

// A vault value inside a long line with no spaces (JSON, base64) is not
// split at a forced cut, wherever the cut falls in it.
func TestLineBufferValueAtCutNoSpaces(t *testing.T) {
	value := "Zq9" + strings.Repeat("vAlUe", 40) + "9qZ"
	for _, at := range []int{4, len(value) / 2, len(value) - 4} {
		p := &out.Printer{Mask: true}
		p.AddValue(value)
		b := lineBuffer{mask: p}
		total := streamCap + 100 // one read past the cap: the cut is at total-streamKeep
		cut := total - streamKeep
		line := strings.Repeat("a", cut-at) + value
		line += strings.Repeat("b", total-len(line))
		var got strings.Builder
		got.WriteString(p.Redact(b.add([]byte(line))))
		got.WriteString(p.Redact(b.add([]byte("\n"))))
		got.WriteString(p.Redact(b.flush()))
		if s := got.String(); strings.Contains(s, "vAlUevAlUe") || strings.Contains(s, "Zq9v") || strings.Contains(s, "e9qZ") {
			t.Errorf("cut %d bytes into the value: part of it showed", at)
		}
	}
}
