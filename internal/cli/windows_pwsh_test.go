package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/testhome"
)

// These tests run komando's PowerShell for real: a loopback SSH server
// hands each command to pwsh in a Docker container, the way Windows
// OpenSSH hands it to powershell.exe. They are skipped unless
// KOMANDO_PWSH_CONTAINER names a running container with PowerShell 7, e.g.
//
//	docker run -d --rm --name komando-pwsh --entrypoint /bin/sh mcr.microsoft.com/powershell -c 'sleep 3600'
//	KOMANDO_PWSH_CONTAINER=komando-pwsh go test ./internal/cli -run PwshReal
//
// PowerShell 7 on Linux is not Windows PowerShell 5.1 on Windows: this
// checks the bootstrap, quoting, exit codes and the file scripts, not
// Windows itself (services, CIM, the registry).

// pwshServer starts the bridge and a host "win" that points at it.
func pwshServer(t *testing.T) {
	t.Helper()
	box := os.Getenv("KOMANDO_PWSH_CONTAINER")
	if box == "" {
		t.Skip("set KOMANDO_PWSH_CONTAINER to a container with pwsh to run this")
	}
	realHome := testhome.Real() // the docker command finds its settings there
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp) // os.UserHomeDir reads USERPROFILE on Windows
	setHome(t, filepath.Join(tmp, ".komando"))
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("KOMANDO_OUTPUT", "json")
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hostKey)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go bridgePwsh(nc, cfg, box, realHome)
		}
	}()
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKey(clientKey, "")
	keyPath := filepath.Join(tmp, "id_test")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(blk), 0o600)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["win"] = &store.Host{Name: "win", Address: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "u", Identity: keyPath, OS: store.OSWindows}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	savedW := tcl.out.W
	tcl.out.W = io.Discard
	t.Cleanup(func() { tcl.out.W = savedW })
}

// bridgePwsh runs each exec as `docker exec -i BOX pwsh ARGS`.
func bridgePwsh(nc net.Conn, cfg *ssh.ServerConfig, box, home string) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				_ = r.Reply(r.Type == "exec", nil)
				if r.Type != "exec" {
					continue
				}
				var p struct{ Cmd string }
				_ = ssh.Unmarshal(r.Payload, &p)
				args, ok := strings.CutPrefix(p.Cmd, "powershell ")
				code := 127
				if ok {
					cmd := exec.Command("docker", append([]string{"host", "ssh", "exec", "-i", "-e", "DOTNET_GCHeapHardLimit=0x10000000", box, "/opt/microsoft/powershell/7/pwsh"}, strings.Fields(args)...)...)
					cmd.Env = append(os.Environ(), "HOME="+home)
					cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
					err := cmd.Run()
					code = 0
					if ee, ok := err.(*exec.ExitError); ok {
						code = ee.ExitCode()
					} else if err != nil {
						code = 126
					}
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{uint32(code)}))
				_ = ch.Close()
			}
		}()
	}
}

func TestPwshRealExec(t *testing.T) {
	pwshServer(t)
	cases := []struct {
		cmd, want string
		code      string
	}{
		{`Write-Output "a'b $env:MODE"`, `a'b it's`, ""},
		{`cmd-that-does-not-exist`, "", "COMMAND_FAILED"},
		{`exit 7`, "", "COMMAND_FAILED"},
		{`Get-Location`, "/tmp", ""},
		{`[Console]::In.ReadToEnd()`, "from stdin", ""},
	}
	in := filepath.Join(t.TempDir(), "in.txt")
	_ = os.WriteFile(in, []byte("from stdin"), 0o600)
	for _, c := range cases {
		var err error
		got := captureOutput(t, func() error {
			err = runRoot(t, "host", "ssh", "exec", "win", "-e", "MODE=it's", "-C", "/tmp", "--stdin-file", in, "--", c.cmd)
			return err
		})
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: output %s", c.cmd, got)
		}
		if (c.code == "") != (err == nil) {
			t.Errorf("%s: err %v, output %s", c.cmd, err, got)
		}
	}
	got := captureOutput(t, func() error { return runRoot(t, "host", "ssh", "exec", "win", "--", "exit 7") })
	if !strings.Contains(got, `"exit_code":7`) {
		t.Errorf("exit 7: %s", got)
	}
	// test asks Windows who logs in, which PowerShell on Linux cannot say:
	// it must report that clearly, not as a broken connection
	got = captureOutput(t, func() error { return runRoot(t, "test", "win") })
	if !strings.Contains(got, `"POWERSHELL_FAILED"`) {
		t.Errorf("test: %s", got)
	}
}

func TestPwshRealFiles(t *testing.T) {
	pwshServer(t)
	dir := "/tmp/komando-" + strings.ReplaceAll(t.Name(), "/", "-") + "-it's"
	p := dir + "/app.conf"
	run := func(args ...string) (string, error) {
		var err error
		got := captureOutput(t, func() error { err = runRoot(t, args...); return err })
		return got, err
	}
	_, _ = run("host", "ssh", "exec", "win", "--", "Remove-Item -Recurse -Force -LiteralPath '"+strings.ReplaceAll(dir, "'", "''")+"' -ErrorAction SilentlyContinue")
	local := filepath.Join(t.TempDir(), "app.conf")
	_ = os.WriteFile(local, []byte("one\n"), 0o600)
	if got, err := run("copy", local, "win:"+p, "-p"); err != nil || !strings.Contains(got, `"bytes":4`) {
		t.Fatalf("copy up: %v %s", err, got)
	}
	_ = os.WriteFile(local, []byte("two\n"), 0o600)
	if got, err := run("copy", local, "win:"+p); err != nil || !strings.Contains(got, `"bytes":4`) {
		t.Fatalf("copy up over a file: %v %s", err, got)
	}
	back := filepath.Join(t.TempDir(), "back.conf")
	if _, err := run("copy", "win:"+p, back); err != nil {
		t.Fatalf("copy down: %v", err)
	}
	if b, _ := os.ReadFile(back); string(b) != "two\n" {
		t.Errorf("copy down = %q", b)
	}
	if _, err := run("copy", "win:"+dir+"/nope", filepath.Join(t.TempDir(), "x")); errCode(err) != "PATH_NOT_FOUND" {
		t.Errorf("copy down of a missing file: %v", err)
	}
	if _, err := run("copy", local, "win:"+dir+"/no/such/x"); errCode(err) != "FOLDER_NOT_FOUND" {
		t.Errorf("copy up without -p: %v", err)
	}
	body := strings.Repeat("0123456789abcdef", 20000) // 320 KB: several input lines
	src := filepath.Join(t.TempDir(), "big.bin")
	_ = os.WriteFile(src, []byte(body), 0o600)
	if got, err := run("copy", src, "win:"+dir+"/"); err != nil || !strings.Contains(got, `"bytes":320000`) {
		t.Fatalf("upload: %v %s", err, got)
	}
	to := t.TempDir()
	if got, err := run("copy", "win:"+dir+"/big.bin", to); err != nil {
		t.Fatalf("download: %v %s", err, got)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "big.bin")); string(b) != body {
		t.Errorf("download: %d bytes back", len(b))
	}
	_, _ = run("host", "ssh", "exec", "win", "--", "Remove-Item -Recurse -Force -LiteralPath '"+strings.ReplaceAll(dir, "'", "''")+"'")
}

// TestPwshRealParse has PowerShell parse every script komando sends to
// Windows, also those that need Windows itself to run (services, facts).
func TestPwshRealParse(t *testing.T) {
	box := os.Getenv("KOMANDO_PWSH_CONTAINER")
	if box == "" {
		t.Skip("set KOMANDO_PWSH_CONTAINER to a container with pwsh to run this")
	}
	scripts := map[string]string{
		"facts":    winFactsScript,
		"svc list": winSvcListScript,
		"write":    winWriteScript(`C:\a b\it's.txt`, winWriteOpts{mkdirs: true, intoDir: "x.txt"}),
		"ls":       winPath("~/x") + winCatch("Get-ChildItem -LiteralPath $p"),
	}
	for name, s := range scripts {
		check := `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
		// the lab's own docker program, not a komando command
		inBox := []string{"exec", "-i", "-e", "DOTNET_GCHeapHardLimit=0x10000000", box, "/opt/microsoft/powershell/7/pwsh", "-NoProfile", "-NonInteractive", "-Command", check}
		cmd := exec.Command("docker", inBox...)
		cmd.Stdin = strings.NewReader(s)
		cmd.Env = append(os.Environ(), "HOME="+testhome.Real()) // the docker command finds its settings there
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s does not parse: %s\n%s", name, b, s)
		}
	}
}
