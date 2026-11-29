//go:build !windows

package execsession

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// C686 W1: sudo relays a TERM sent to it from outside its process group to
// the guard, which hands it to the run: the run ends with its code (143)
// and the output up to then.
func TestSudoRelaysTERMToTheRun(t *testing.T) {
	if os.Getuid() == 0 || exec.Command("sudo", "-n", "true").Run() != nil {
		t.Skip("needs a login user with sudo without a password")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid: the run has no group of its own")
	}
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: sudoRun("echo started; exec sleep 318", 0), SudoGuard: true, LogMax: 1 << 20}, "")
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "sh", "-c", `kill -KILL -"$1" 2>/dev/null`, "sh", strconv.Itoa(f.PGID)).Run()
	})
	sudo := childNamed(t, f.PID, "sudo")
	childNamed(t, childNamed(t, sudo, "sh"), "sleep") // the run is up inside the guard
	if err := syscall.Kill(sudo, syscall.SIGTERM); err != nil {
		t.Fatalf("TERM to sudo %d: %v", sudo, err)
	}
	if e := strings.TrimSpace(waitFile(t, home, "exit")); e != "143" {
		t.Errorf("exit %q, want 143 (the run ended of the relayed TERM)", e)
	}
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "started\n" {
		t.Errorf("out.log %q", o)
	}
}

// childNamed is the PID of parent's child whose command is name.
func childNamed(t *testing.T, parent int, name string) int {
	t.Helper()
	for range 50 {
		b, err := exec.Command("ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "comm=").Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && f[1] == strconv.Itoa(parent) && filepath.Base(f[2]) == name {
				p, _ := strconv.Atoi(f[0])
				return p
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no %s below %d", name, parent)
	return 0
}
