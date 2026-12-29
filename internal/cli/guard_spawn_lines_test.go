package cli

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/store"
)

// A ticket comes first on the child's stdin, before what the child already
// had there, and a ticket that cannot be made or kept is an error.
func TestSpawnTicketStdinAndErrors(t *testing.T) {
	invHome(t)
	cmd := []string{"vpn", "serve", "x"}
	if _, err := ticketLine(cmd); err == nil {
		t.Error("a ticket without a store to take its key from was made")
	}
	mustRun(t, "vpn", "socks", "add", "x", "--proxy-address", "127.0.0.1:1")

	c := exec.Command("komando", cmd...)
	c.Stdin = strings.NewReader("passphrase\n")
	if err := sealTicket(c); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c.Stdin)
	if first, rest, _ := strings.Cut(string(b), "\n"); !strings.HasPrefix(first, "TICKET ") || rest != "passphrase\n" {
		t.Errorf("the child's stdin: %q", b)
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // a folder without write permission stops no one there
	}
	spawn := store.Path("spawn")
	if err := os.Chmod(spawn, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(spawn, 0o700) })
	if _, err := ticketLine(cmd); err == nil {
		t.Error("a ticket whose nonce file cannot be written was made")
	}
	c = exec.Command("komando", cmd...)
	if err := sealTicket(c); err == nil || c.Stdin != nil {
		t.Errorf("sealing without a ticket: err=%v, stdin set=%v", err, c.Stdin != nil)
	}
}

// The texts a value gives git or a shell, and the git settings the guard
// refuses to take unread.
func TestSpawnValueScripts(t *testing.T) {
	for _, line := range []string{`git --config-env=core.pager=PAGER log`, `git --config-env core.pager=PAGER log`, `git -c includeIf.onbranch:x.path=/tmp/c log`, `git -cinclude.path=/tmp/c log`} {
		if _, why := valueScripts(line); why == "" {
			t.Errorf("%s: no refusal", line)
		}
	}
	if texts, why := valueScripts(`git -c alias.x='!touch .zshrc' x`); why != "" || !slices.Contains(texts, "touch .zshrc") {
		t.Errorf("a git alias that runs a line: texts=%q why=%q", texts, why)
	}
}

func TestSpawnParamsClose(t *testing.T) {
	for s, want := range map[string]bool{
		`${x}`:           true,
		`'${ x; }' ${y}`: true,
		`${ cmd; }`:      false,
		`'a' ${ cmd; }`:  false,
		`${`:             false,
	} {
		if got := paramsClose(s); got != want {
			t.Errorf("paramsClose(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestSpawnDriveLen(t *testing.T) {
	for w, want := range map[string]int{`C:/x`: 2, `d:\x`: 2, `C:x`: 0, `/x`: 0, `C:`: 0} {
		if got := driveLen(w); got != want {
			t.Errorf("driveLen(%q) = %d, want %d", w, got, want)
		}
	}
}

func TestSpawnPlainPrograms(t *testing.T) {
	cwd := t.TempDir()
	for line, want := range map[string]bool{
		`echo a`:           true,
		`echo a; >/tmp/x`:  true,
		`echo $(cd /)`:     false,
		`X='a b'`:          false,
		`echo "$(eval x)"`: false,
	} {
		if got := plainPrograms(tcl, line, cwd); got != want {
			t.Errorf("plainPrograms(%q) = %v, want %v", line, got, want)
		}
	}
}

// A program word runs a command when it is a builtin or a program file
// found at its path or in a full PATH folder, with Windows' endings there.
func TestSpawnKnownProgram(t *testing.T) {
	bin, empty, cwd := t.TempDir(), t.TempDir(), t.TempDir()
	tool := "tool"
	if runtime.GOOS == "windows" {
		tool = "tool.EXE"
	}
	for _, f := range []string{tool, "other.exe"} {
		if err := os.WriteFile(filepath.Join(bin, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sep := string(os.PathListSeparator)
	with := func(env map[string]string) *call {
		return newCall(engine.Call{Program: "komando", LookupEnv: envOf(env, &sync.Map{})}, nil)
	}
	if !knownProgram(with(map[string]string{"PATH": empty}), "echo", cwd) {
		t.Error("echo, a builtin, is not known with no program on PATH")
	}
	if knownProgram(with(map[string]string{"PATH": "rel" + sep + bin}), "tool", cwd) {
		t.Error("a PATH with a relative folder before the program's is trusted")
	}
	if !knownProgram(with(map[string]string{"PATH": bin}), "tool", cwd) {
		t.Error("a program on PATH is not known")
	}
	if runtime.GOOS == "windows" {
		if !knownProgram(with(map[string]string{"PATH": bin, "PATHEXT": ""}), "other", cwd) {
			t.Error("with no PATHEXT, other.exe is not found by the default endings")
		}
		return
	}
	if !knownProgram(with(map[string]string{"PATH": empty}), filepath.Join(bin, "tool"), cwd) {
		t.Error("a program named by its full path is not known")
	}
	if knownProgram(with(map[string]string{"PATH": bin, "PATHEXT": ".EXE"}), "other", cwd) {
		t.Error("other.exe runs as other outside Windows")
	}
}
