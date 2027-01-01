//go:build !windows

package execsession

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

// startRun is Start for a plain command: its feed piped into sh -c, as
// exec builds it for a run without sudo.
func startRun(inner string) string { return Feed(false) + " | sh -c " + sshx.Q(inner) + " & w=$!" }

// runStart runs the start script under sh (umask 022, as a login has)
// with HOME home and stdin in, and gives its output and exit code.
func runStart(t *testing.T, home string, s Start, in string, path ...string) (string, int) {
	t.Helper()
	text, err := StartScript(s)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "umask 022; "+text)
	cmd.Env = []string{"HOME=" + home, "PATH=" + strings.Join(append(path, os.Getenv("PATH")), ":")}
	cmd.Stdin = strings.NewReader(in)
	b, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(b), ee.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), 0
}

func sessionDir(home string) string { return filepath.Join(home, ".komando", "sessions", testID) }

// waitFile waits up to 15 s for the session's file name, and gives its text.
func waitFile(t *testing.T, home, name string) string {
	t.Helper()
	p := filepath.Join(sessionDir(home), name)
	for range 150 {
		if b, err := os.ReadFile(p); err == nil {
			return string(b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no %s after 15 s", name)
	return ""
}

func TestStartScriptChecksTheID(t *testing.T) {
	if _, err := StartScript(Start{ID: "../x", Run: startRun("true"), LogMax: 1 << 20}); err == nil {
		t.Fatal("a bad ID made shell text")
	}
	if _, err := StartScript(Start{ID: testID, Run: startRun("true")}); err == nil {
		t.Fatal("a start with no log cap made shell text")
	}
}

// The start prints the facts the record keeps, the run's output lands in
// out.log, and its exit code in exit. On a server with setsid the run
// leads its own process group, so a stop reaches all of it.
func TestStartScriptPrintsFacts(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Shown: "echo hi", Run: startRun("echo hi"), LogMax: 1 << 20}, "")
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatalf("%v: %q", err, got)
	}
	if _, err := exec.LookPath("setsid"); err == nil && f.PGID != f.PID {
		t.Errorf("setsid is here, and the run does not lead its group: %+v", f)
	}
	if e := waitFile(t, home, "exit"); strings.TrimSpace(e) != "0" {
		t.Errorf("exit %q", e)
	}
	if o := waitFile(t, home, "out.log"); o != "hi\n" {
		t.Errorf("out.log %q", o)
	}
}

// U5: the folder is 0700 and every file in it 0600, whatever the login's
// umask; nothing of the plumbing is left after the run.
func TestStartScriptFilesPrivate(t *testing.T) {
	home := t.TempDir()
	if _, code := runStart(t, home, Start{ID: testID, Shown: "true", Run: startRun("echo x"), LogMax: 1 << 20}, ""); code != 0 {
		t.Fatalf("exit %d", code)
	}
	waitFile(t, home, "exit")
	d := sessionDir(home)
	if m := mode(t, d).Perm(); m != 0o700 {
		t.Errorf("folder mode %o", m)
	}
	entries, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		if m := mode(t, filepath.Join(d, e.Name())); !m.IsRegular() || m.Perm() != 0o600 {
			t.Errorf("%s: mode %v, want a 0600 file", e.Name(), m)
		}
	}
	if got := strings.Join(names, " "); got != ".done cmd exit out.log pid started" {
		t.Errorf("files: %s", got)
	}
}

// cmd holds the command as shown, never what was filled in for it.
func TestStartScriptCmdHoldsShownForm(t *testing.T) {
	home := t.TempDir()
	if _, code := runStart(t, home, Start{ID: testID, Shown: "deploy --token credential:api", Run: startRun("echo filled-value"), LogMax: 1 << 20}, ""); code != 0 {
		t.Fatalf("exit %d", code)
	}
	waitFile(t, home, "exit")
	b, err := os.ReadFile(filepath.Join(sessionDir(home), "cmd"))
	if err != nil || string(b) != "deploy --token credential:api\n" {
		t.Fatalf("cmd %q, %v", b, err)
	}
}

// The env exports and the input reach the command through files that are
// gone once the run ends.
func TestStartScriptFeedsAndDeletesInput(t *testing.T) {
	home := t.TempDir()
	env := "export K='vault-value'\n"
	inner := `eval "$(dd bs=1 count=` + strconv.Itoa(len(env)) + ` 2>/dev/null)"; printf '%s|' "$K"; cat`
	s := Start{ID: testID, Shown: "x", Run: startRun(inner), Env: len(env), Input: true, LogMax: 1 << 20}
	if _, code := runStart(t, home, s, env+"the input"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	waitFile(t, home, "exit")
	if o := waitFile(t, home, "out.log"); o != "vault-value|the input" {
		t.Errorf("out.log %q", o)
	}
	for _, n := range []string{"env", "in", "pw"} {
		if _, err := os.Lstat(filepath.Join(sessionDir(home), n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", n, err)
		}
	}
}

// headIsExact says whether this system's head leaves everything past its
// count in the pipe, as GNU head does.
func headIsExact(t *testing.T) bool {
	t.Helper()
	b, err := exec.Command("sh", "-c", `head -c 200000 /dev/zero | { head -c 1024 >/dev/null; wc -c; }`).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)) == "198976"
}

// U16 (unit size): past the cap, output is dropped and counted, and the
// run goes on to its own end.
func TestStartScriptCapsTheLog(t *testing.T) {
	home := t.TempDir()
	const total, capBytes = 200000, 1024
	inner := `head -c ` + strconv.Itoa(total) + ` /dev/zero | tr '\0' a; exit 3`
	if _, code := runStart(t, home, Start{ID: testID, Shown: "x", Run: startRun(inner), LogMax: capBytes}, ""); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if e := waitFile(t, home, "exit"); strings.TrimSpace(e) != "3" {
		t.Errorf("exit %q, want the run's own 3", e)
	}
	if o := waitFile(t, home, "out.log"); len(o) != capBytes {
		t.Errorf("out.log holds %d bytes, want %d", len(o), capBytes)
	}
	n, err := strconv.Atoi(strings.TrimSpace(waitFile(t, home, "truncated")))
	if err != nil || n <= 0 || n > total-capBytes {
		t.Fatalf("truncated %d, %v; want 1 to %d", n, err, total-capBytes)
	}
	// the count is a floor (TruncatedNote says "at least"): a head that reads
	// ahead of what it writes (busybox, macOS) takes those bytes out of it
	if headIsExact(t) && n != total-capBytes {
		t.Errorf("truncated %d, want %d", n, total-capBytes)
	}
}

// U17: below the cap plus 5% of the disk the start refuses and makes no
// folder; a df that cannot tell does not stop it.
func TestStartScriptLowSpace(t *testing.T) {
	stub := t.TempDir()
	df := "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted'\necho '/dev/x 1000000 990000 10000 99% /'\n"
	if err := os.WriteFile(filepath.Join(stub, "df"), []byte(df), 0o755); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	// 10000 KiB free; 5% of the disk alone is 50000 KiB
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("true"), LogMax: 1 << 20}, "", stub)
	if code != ExitNoSpace {
		t.Fatalf("exit %d, %q; want %d", code, got, ExitNoSpace)
	}
	if _, err := os.Lstat(sessionDir(home)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder was made: %v", err)
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "df"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, code := runStart(t, t.TempDir(), Start{ID: testID, Run: startRun("true"), LogMax: 1 << 20}, "", broken); code != 0 {
		t.Errorf("a df that fails stopped the start: exit %d, %q", code, got)
	}
}

// --timeout stops the run's whole group and says why; the root still writes
// the run's exit code (T3), and killed decides how a read shows it.
func TestStartScriptTimeout(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("sleep 30"), Timeout: time.Second, LogMax: 1 << 20}, "")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	if k := waitFile(t, home, "killed"); strings.TrimSpace(k) != "TERM timeout" {
		t.Errorf("killed %q", k)
	}
	if !gone(f.PID) {
		t.Error("the run is still there")
	}
	if e := strings.TrimSpace(waitFile(t, home, "exit")); e == "" || e == "0" {
		t.Errorf("exit %q after the timeout's TERM, want the run's code", e)
	}
}

// sudoRun is Start for a run under sudo, as exec builds it for --sudo.
func sudoRun(inner string, timeout time.Duration) string {
	return Feed(false) + " | sudo -n " + SudoGuard(inner, timeout) + " & w=$!"
}

// C686 F1b: --timeout on a --sudo run stops what the login user cannot
// signal too: the root-owned child of the run's root-owned shell.
func TestStartScriptTimeoutSudo(t *testing.T) {
	if os.Getuid() == 0 || exec.Command("sudo", "-n", "true").Run() != nil {
		t.Skip("needs a login user with sudo without a password")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid: the run has no group of its own")
	}
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: sudoRun("echo started; sleep 317; echo late", time.Second), SudoGuard: true, Timeout: time.Second, LogMax: 1 << 20}, "")
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	group := func(sig string) error {
		return exec.Command("sudo", "-n", "sh", "-c", `kill -`+sig+` -"$1" 2>/dev/null`, "sh", strconv.Itoa(f.PGID)).Run()
	}
	t.Cleanup(func() { _ = group("KILL") })
	if k := strings.TrimSpace(waitFile(t, home, "killed")); k != "TERM timeout" {
		t.Errorf("killed %q", k)
	}
	waitFile(t, home, "exit")
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "started\n" {
		t.Errorf("out.log %q", o)
	}
	for range 30 {
		if group("0") != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("a process of the run lives on after its timeout")
}

// guardRun is Start for a run inside SudoGuard, without sudo.
func guardRun(inner string, timeout time.Duration) string {
	return Feed(false) + " | " + SudoGuard(inner, timeout) + " & w=$!"
}

// The guard hands the run its input and gives back its exit code, and
// prints nothing of its own.
func TestGuardKeepsInputAndExit(t *testing.T) {
	home := t.TempDir()
	if got, code := runStart(t, home, Start{ID: testID, Run: guardRun("cat; exit 7", 0), Input: true, SudoGuard: true, LogMax: 1 << 20}, "hi\n"); code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	if e := strings.TrimSpace(waitFile(t, home, "exit")); e != "7" {
		t.Errorf("exit %q, want 7", e)
	}
	if o := waitFile(t, home, "out.log"); o != "hi\n" {
		t.Errorf("out.log %q", o)
	}
}

// The timeout of a guarded run fires the guard's own timer (USR1), which
// TERMs the whole group: the run's background child too, and no line of its
// own. The watcher only writes the mark.
func TestStartScriptTimeoutGuarded(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: guardRun("echo started; sleep 31 & sleep 32; echo late", time.Second), SudoGuard: true, Timeout: time.Second, LogMax: 1 << 20}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
	if k := strings.TrimSpace(waitFile(t, home, "killed")); k != "TERM timeout" {
		t.Errorf("killed %q", k)
	}
	if e := strings.TrimSpace(waitFile(t, home, "exit")); e != "143" {
		t.Errorf("exit %q, want 143", e)
	}
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "started\n" {
		t.Errorf("out.log %q", o)
	}
	for range 30 {
		if syscall.Kill(-f.PGID, 0) != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("a process of the run lives on after its timeout")
}

// startGuard starts SudoGuard's script for inner with a timeout of secs,
// in a group of its own, with stdout out (nil: /dev/null). It runs under
// bash with the builtin kill turned off, so every kill of the guard and its
// timer goes through a kill on PATH that writes its words into the file it
// gives back. The guard's group argument names no group: it stops a tree.
// It returns once the run has started, and with it the timer (macOS can
// take a second over the first start of a new script).
func startGuard(t *testing.T, inner string, secs int, out *os.File) (*exec.Cmd, string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash to turn the builtin kill off")
	}
	dir := t.TempDir()
	kills := filepath.Join(dir, "kills")
	fake := "#!/bin/sh\necho \"$*\" >> " + sshx.Q(kills) + "\nexec sh -c 'kill \"$@\"' sh \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "kill"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "ready")
	inner = "sleep 0.2; : > " + sshx.Q(ready) + "; " + inner
	cmd := exec.Command("bash", "-c", "enable -n kill; "+guardScript, "sh", "999999999", inner, strconv.Itoa(secs))
	cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
	if out != nil {
		cmd.Stdout = out
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); _ = cmd.Wait() })
	for range 150 {
		if _, err := os.Stat(ready); err == nil {
			return cmd, kills
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the guard's run did not start in 15 s")
	return nil, ""
}

// The guard's timer sends USR1 only to its own guard: while the guard
// lives it fires; once the guard died alone (its PID may then be another
// process's) it signals nothing.
func TestGuardTimerSignalsOnlyItsGuard(t *testing.T) {
	t.Run("guard lives", func(t *testing.T) {
		g, kills := startGuard(t, "sleep 6", 1, nil)
		want := "-USR1 " + strconv.Itoa(g.Process.Pid)
		for range 100 {
			if b, _ := os.ReadFile(kills); strings.Contains(string(b), want) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		b, _ := os.ReadFile(kills)
		t.Errorf("no %q after 10 s; kills:\n%s", want, b)
	})
	t.Run("guard died alone", func(t *testing.T) {
		g, kills := startGuard(t, "sleep 6", 1, nil)
		_ = g.Process.Kill()
		_, _ = g.Process.Wait()
		// the timer fires 2 s after the start
		time.Sleep(4 * time.Second)
		if b, _ := os.ReadFile(kills); strings.Contains(string(b), "-USR1") {
			t.Errorf("the timer of a dead guard sent USR1; kills:\n%s", b)
		}
	})
}

// The guard's timer does not hold the run's output: when the guard died
// alone, the output ends with the run, not with the timer's sleep.
func TestGuardTimerLeavesTheOutput(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	g, _ := startGuard(t, "sleep 1", 30, w)
	w.Close()
	done := make(chan struct{})
	go func() {
		b := make([]byte, 512)
		for {
			if _, err := r.Read(b); err != nil {
				close(done)
				return
			}
		}
	}()
	_ = g.Process.Kill()
	_, _ = g.Process.Wait()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Error("the output was still open 8 s after the run ended")
	}
}

// C686 F3: without setsid the timeout TERMs the run and every process below
// it, never the group the run shares with others; a guarded run's guard
// does the same as sudo's user.
func TestStartScriptTimeoutWithoutGroup(t *testing.T) {
	for name, s := range map[string]Start{
		"plain":   {Run: startRun(treeRun), Timeout: time.Second},
		"guarded": {Run: guardRun(treeRun, time.Second), SudoGuard: true, Timeout: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			_, run, kid := startNoSetsid(t, home, s)
			if k := strings.TrimSpace(waitFile(t, home, "killed")); k != "TERM timeout" {
				t.Errorf("killed %q", k)
			}
			if e := strings.TrimSpace(waitFile(t, home, "exit")); e != "143" {
				t.Errorf("exit %q, want 143", e)
			}
			if !gone(run) || !gone(kid) {
				t.Errorf("run gone %v, its child gone %v; want both", gone(run), gone(kid))
			}
		})
	}
}

// The timer of --timeout (every exec has one, 5 minutes by default) ends with
// the run, also when the run is over before the timer got to its sleep: no
// process stays in the run's group. The race is lost now and then, so
// many short runs are tried.
func TestTimersEndWithTheRun(t *testing.T) {
	watch, end := watcher(317*time.Second, false)
	// the trap is the wrapper's: the timer's subshell starts with a caught TERM
	for name, run := range map[string]string{
		"watcher": `( trap '[ -z "$w" ] || kill -TERM $w 2>/dev/null' TERM; ` + startRun("true") + "; " + watch + end + "); ",
		"guard":   "sh -c " + sshx.Q(guardScript) + " sh 999999999 true 317; ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("sh", "-c", `n=0; while [ $n -lt 150 ]; do n=$((n+1)); `+run+`done`)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "d=" + t.TempDir()}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			said, err := os.Create(filepath.Join(t.TempDir(), "said"))
			if err != nil {
				t.Fatal(err)
			}
			defer said.Close()
			cmd.Stdout, cmd.Stderr = said, said
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			group := -cmd.Process.Pid
			t.Cleanup(func() { _ = syscall.Kill(group, syscall.SIGKILL) })
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			// what the shell says about an ended timer would be in the run's output
			if b, err := os.ReadFile(said.Name()); err != nil || len(b) > 0 {
				t.Errorf("the timers printed %.300q, %v", b, err)
			}
			for range 50 {
				if errors.Is(syscall.Kill(group, 0), syscall.ESRCH) {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Error("a timer lives on 5 s after the last run ended")
		})
	}
}

// Short runs with a timeout, many at once: each gives its whole output and
// no partial mark, since nothing of the session's own holds the output.
func TestStartScriptShortRunsAreWhole(t *testing.T) {
	setsid := fakeSetsid(t, "0", true)
	for i := range 40 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo hi"), Timeout: 317 * time.Second, LogMax: 1 << 20}, "", setsid)
			if code != 0 {
				t.Fatalf("exit %d, %q", code, got)
			}
			f, err := ParseFacts(got, testID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
			waitFile(t, home, "exit")
			if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "hi\n" {
				t.Errorf("out.log %q when exit was written, want the whole output", o)
			}
			if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a partial mark for a run that left nothing behind: %v", err)
			}
		})
	}
}

// C652: a run its --timeout stopped keeps the output it printed before:
// the capper outlives the group's TERM and empties what it holds.
func TestStartScriptTimeoutKeepsOutput(t *testing.T) {
	home := t.TempDir()
	if got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo a; sleep 30"), Timeout: time.Second, LogMax: 1 << 20}, "", fakeSetsid(t, "0", true)); code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	waitFile(t, home, "killed")
	// exit is the root's last write; the folder's cleanup must not race it (C734)
	waitFile(t, home, "exit")
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "a\n" {
		t.Errorf("out.log %q, want the output before the timeout", o)
	}
}

// C734: once exit is there after a timeout, nothing of the session writes
// into its folder, also when a process of the run ignores the TERM and
// still prints into the output.
func TestStartScriptTimeoutLeavesNoWriter(t *testing.T) {
	home := t.TempDir()
	// 8 KiB a line: BSD head buffers what it writes to out.log by 4 KiB
	run := startRun("(trap '' TERM; while :; do printf '%8192s\\n' x; sleep 0.1; done) & sleep 30")
	got, code := runStart(t, home, Start{ID: testID, Run: run, Timeout: time.Second, LogMax: 1 << 20}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
	waitFile(t, home, "exit")
	before := folderSizes(t, home)
	time.Sleep(time.Second)
	if after := folderSizes(t, home); after != before {
		t.Errorf("the folder changed after exit:\n%s\nthen\n%s", before, after)
	}
}

// C734: when the stop's KILL ends the capper after head reached the cap
// (wc still counts, a process of the run holds the output), the cap is
// still noted.
func TestStartScriptTimeoutNotesTheCap(t *testing.T) {
	home := t.TempDir()
	run := startRun("printf abcdefgh; (trap '' TERM; exec sleep 30) & sleep 30")
	got, code := runStart(t, home, Start{ID: testID, Run: run, Timeout: time.Second, LogMax: 4}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
	waitFile(t, home, "exit")
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "abcd" {
		t.Errorf("out.log %q, want the first 4 bytes", o)
	}
	if _, err := os.Stat(filepath.Join(sessionDir(home), "truncated")); err != nil {
		t.Errorf("no truncated after the cap: %v", err)
	}
}

// C734: a run that ends on its own never reaches the stop's KILL: a writer
// it left still fills out.log after exit.
func TestStartScriptNormalEndKeepsTheCapper(t *testing.T) {
	home := t.TempDir()
	// 8 KiB a line: head buffers what it writes to out.log by 4 KiB
	run := startRun("(while :; do printf '%8192s\\n' x; sleep 0.1; done) & exit 0")
	got, code := runStart(t, home, Start{ID: testID, Run: run, LogMax: 1 << 20}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
	waitFile(t, home, "exit")
	size := func() int64 {
		i, err := os.Stat(filepath.Join(sessionDir(home), "out.log"))
		if err != nil {
			t.Fatal(err)
		}
		return i.Size()
	}
	before := size()
	time.Sleep(time.Second)
	if after := size(); after <= before {
		t.Errorf("out.log stayed at %d bytes after exit: the capper of a normal end was ended", before)
	}
	// the output goes on after exit, so a reader is told it may be incomplete
	if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); err != nil {
		t.Errorf("no partial mark while a writer the run left still fills out.log: %v", err)
	}
}

// A capper slower than 3 s (a busy disk) after a run that left nothing
// behind: exit comes only once out.log holds the whole output, and there
// is no partial mark. A reader that sees exit takes out.log as complete.
func TestStartScriptWaitsForASlowCapper(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo hi"), LogMax: 1 << 20}, "", fakeSetsid(t, "0", true), slowHead(t, "5"))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	waitFile(t, home, "exit")
	if o, _ := os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) != "hi\n" {
		t.Errorf("out.log %q when exit was written, want the whole output", o)
	}
	if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a partial mark for a run that left nothing behind: %v", err)
	}
}

// Without a group of its own (no setsid) the root cannot tell a slow
// capper from a process the run left: it writes exit after 3 s as before,
// and the partial mark before it, so a reader does not take the empty
// out.log as the whole output. The output still arrives later.
func TestStartScriptSlowCapperWithoutGroupIsPartial(t *testing.T) {
	home := t.TempDir()
	text, err := StartScript(Start{ID: testID, Shown: "x", Run: startRun("echo hi"), LogMax: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "umask 022; "+text)
	cmd.Env = []string{"HOME=" + home, "PATH=" + slowHead(t, "8") + ":" + noSetsidPath(t)}
	got, err := cmd.Output()
	f, _, ferr := ReadStart("dev", exitOf(err), string(got), testID)
	if ferr != nil {
		t.Fatalf("start: %v (%v) %q", ferr, err, got)
	}
	if f.PGID == f.PID {
		t.Fatalf("the run leads a group without setsid: %+v", f)
	}
	waitFile(t, home, "exit")
	if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); err != nil {
		t.Errorf("exit without the partial mark while the capper still runs: %v", err)
	}
	if o := waitOut(t, home, "hi\n"); o != "hi\n" {
		t.Errorf("out.log %q, want the output once the capper is done", o)
	}
}

// waitOut waits up to 20 s for out.log to hold want, and gives its text.
func waitOut(t *testing.T, home, want string) string {
	t.Helper()
	var o []byte
	for range 200 {
		if o, _ = os.ReadFile(filepath.Join(sessionDir(home), "out.log")); string(o) == want {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return string(o)
}

// A stop's mark ends the wait for a slow capper: the run reads as stopped
// in seconds, not after the whole wait, and a stop does not say that the
// run still runs.
func TestStartScriptStopEndsTheCapperWait(t *testing.T) {
	home := t.TempDir()
	start := time.Now()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo hi"), LogMax: 1 << 20}, "", fakeSetsid(t, "0", true), slowHead(t, "15"))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	time.Sleep(4500 * time.Millisecond) // the root waits for the capper now
	if err := os.WriteFile(filepath.Join(sessionDir(home), "killed"), []byte("TERM stop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFile(t, home, "exit")
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("exit after %v: the stop's mark did not end the wait", d)
	}
}

// The capper removes the partial mark when it is done: once the writer the
// run left has ended, a read finds the output whole.
func TestStartScriptPartialMarkGoesWhenTheWriterEnds(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("(sleep 10; echo late) & echo early"), LogMax: 1 << 20}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	waitFile(t, home, "exit")
	if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); err != nil {
		t.Fatalf("no partial mark while the writer the run left still runs: %v", err)
	}
	if o := waitOut(t, home, "early\nlate\n"); o != "early\nlate\n" {
		t.Fatalf("out.log %q", o)
	}
	for range 100 {
		if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the partial mark stayed after the capper was done")
}

// The capper may run its removal of the mark before the root writes it,
// and still be alive when the root looks (between its rm and its exit, or
// not yet reaped): the capper's .done tells the root, so no mark stays on
// a whole log. A slow head lets the root find the capper alive; a slow rm
// of the root's input files lets the capper end first; a slow rm of the
// mark keeps the capper alive after it.
func TestStartScriptCapperDoneBeforeTheMark(t *testing.T) {
	home := t.TempDir()
	text, err := StartScript(Start{ID: testID, Shown: "x", Run: startRun("echo hi"), LogMax: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	real, err := exec.LookPath("rm")
	if err != nil {
		t.Skip("no rm")
	}
	dir := t.TempDir()
	rm := "#!/bin/sh\n" + sshx.Q(real) + " \"$@\"; c=$?\ncase \"$*\" in *\"/env\"*) sleep 3 ;; *\"/partial\"*) sleep 4 ;; esac\nexit $c\n"
	if err := os.WriteFile(filepath.Join(dir, "rm"), []byte(rm), 0o755); err != nil {
		t.Fatal(err)
	}
	// without setsid the root does not wait for the capper: it reaches the
	// mark at 3 s, while the slow head (4 s) still runs
	cmd := exec.Command("sh", "-c", "umask 022; "+text)
	cmd.Env = []string{"HOME=" + home, "PATH=" + dir + ":" + slowHead(t, "4") + ":" + noSetsidPath(t)}
	got, err := cmd.Output()
	if _, _, ferr := ReadStart("dev", exitOf(err), string(got), testID); ferr != nil {
		t.Fatalf("start: %v (%v) %q", ferr, err, got)
	}
	waitFile(t, home, "exit")
	if o := waitOut(t, home, "hi\n"); o != "hi\n" {
		t.Fatalf("out.log %q", o)
	}
	time.Sleep(5 * time.Second) // the capper's slow rm ends
	if _, err := os.Stat(filepath.Join(sessionDir(home), "partial")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a partial mark stayed on a whole log: %v", err)
	}
}

// When the partial mark cannot be written (here a folder of that name; on a
// server, no free inode), the root writes no exit: the run never reads as
// ended with a log that may be short.
func TestStartScriptNoMarkNoExit(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun(`mkdir "$d/partial"; (sleep 30) & echo early`), LogMax: 1 << 20}, "", fakeSetsid(t, "0", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-f.PGID, syscall.SIGKILL) })
	time.Sleep(6 * time.Second)
	if _, err := os.Stat(filepath.Join(sessionDir(home), "exit")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("exit written although the partial mark could not be: %v", err)
	}
}

// slowHead is a folder with a head that waits secs seconds before it
// starts: the session's capper, slowed the way a busy disk slows it.
func slowHead(t *testing.T, secs string) string {
	t.Helper()
	real, err := exec.LookPath("head")
	if err != nil {
		t.Skip("no head")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nsleep " + secs + "\nexec " + sshx.Q(real) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "head"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// folderSizes lists the session folder's names and sizes, one per line.
func folderSizes(t *testing.T, home string) string {
	t.Helper()
	es, err := os.ReadDir(sessionDir(home))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range es {
		i, err := e.Info()
		if err != nil {
			continue
		}
		b.WriteString(e.Name() + " " + strconv.FormatInt(i.Size(), 10) + "\n")
	}
	return b.String()
}

// An unsafe folder refuses before anything is written or started.
func TestStartScriptUnsafeFolder(t *testing.T) {
	home := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(home, ".komando")); err != nil {
		t.Fatal(err)
	}
	if got, code := runStart(t, home, Start{ID: testID, Run: startRun("touch ran"), LogMax: 1 << 20}, ""); code != ExitUnsafe {
		t.Fatalf("exit %d, %q; want %d", code, got, ExitUnsafe)
	}
}

// fakeSetsid writes a setsid onto a new folder for PATH: body runs before it
// gives the command a new session (or, with group false, runs it in the
// caller's group, as a broken setsid would).
func fakeSetsid(t *testing.T, delay string, group bool) string {
	t.Helper()
	if _, err := exec.LookPath("perl"); group && err != nil {
		t.Skip("no perl to make a new session")
	}
	run := `exec "$@"`
	if group {
		run = `exec perl -e 'use POSIX qw(setsid); setsid() or die "setsid"; exec @ARGV or die "exec"' "$@"`
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nsleep " + delay + "\n" + run + "\n"
	if err := os.WriteFile(filepath.Join(dir, "setsid"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakeBusyboxPs is a folder with a ps that, like busybox's, has no -p.
func fakeBusyboxPs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a; do case $a in -p) echo 'ps: unrecognized option: p' >&2; exit 1;; esac; done\nexec /bin/ps \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ps"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// C653: where ps has no -p (busybox: Alpine, docker:dind) the run's group
// comes from /proc: the start does not fail, and the facts name the group.
func TestStartScriptBusyboxPs(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc here: ps -p is the only way to read a group")
	}
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo hi"), LogMax: 1 << 20}, "", fakeBusyboxPs(t))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil || f.PGID != f.PID {
		t.Fatalf("%+v, %v: want the run to lead its own group", f, err)
	}
	waitFile(t, home, "exit")
	if o := waitFile(t, home, "out.log"); o != "hi\n" {
		t.Errorf("out.log %q", o)
	}
}

// A setsid that is slow to make the group still gives a run that leads
// its own group: the start waits for it.
func TestStartScriptSlowSetsid(t *testing.T) {
	home := t.TempDir()
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("echo hi"), LogMax: 1 << 20}, "", fakeSetsid(t, "0.3", true))
	if code != 0 {
		t.Fatalf("exit %d, %q", code, got)
	}
	f, err := ParseFacts(got, testID)
	if err != nil || f.PGID != f.PID {
		t.Fatalf("%+v, %v: want the run to lead its own group", f, err)
	}
	waitFile(t, home, "exit")
	if o := waitFile(t, home, "out.log"); o != "hi\n" {
		t.Errorf("out.log %q", o)
	}
}

// A setsid that gives no group of its own fails the start: no stop could
// reach the whole run. Nothing of the command runs, and no folder stays.
func TestStartScriptNoGroupFails(t *testing.T) {
	home := t.TempDir()
	mark := filepath.Join(home, "ran")
	got, code := runStart(t, home, Start{ID: testID, Run: startRun("touch " + sshx.Q(mark)), LogMax: 1 << 20}, "", fakeSetsid(t, "0", false))
	if code != ExitNoGroup {
		t.Fatalf("exit %d, %q; want %d", code, got, ExitNoGroup)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Lstat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the command ran: %v", err)
	}
	if _, err := os.Lstat(sessionDir(home)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the session folder stayed: %v", err)
	}
}

// The root process runs nothing unless the start script let it go (.go):
// a start script cut off before that leaves a folder, never a run.
func TestWrapperWaitsForGo(t *testing.T) {
	home := session(t, nil)
	d := sessionDir(home)
	if err := exec.Command("mkfifo", filepath.Join(d, ".o")).Run(); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(home, "ran")
	cmd := exec.Command("sh", "-c", wrapper(Start{Run: startRun("touch " + sshx.Q(mark)), LogMax: 1 << 20}), "sh", "022")
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "d=" + d}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if _, err := os.Lstat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the command ran without .go: %v", err)
	}
}

func TestReadStart(t *testing.T) {
	facts := "warning ~/.komando was mode 755; now 700; earlier logs may have been read\n" +
		"facts-begin " + testID + "\npid 4242\npgid 4242\nstart proc 99\nfacts-end " + testID + "\n"
	f, warns, err := ReadStart("web1", 0, facts, testID)
	if err != nil || f.PID != 4242 || len(warns) != 1 || warns[0] != "~/.komando was mode 755; now 700; earlier logs may have been read" {
		t.Fatalf("got %+v %q %v", f, warns, err)
	}
	for _, tc := range []struct {
		name string
		exit int
		code string
	}{
		{"unsafe folder", ExitUnsafe, "SESSION_FOLDER_DENIED"},
		{"no space", ExitNoSpace, "SESSION_SPACE_DENIED"},
		{"no group", ExitNoGroup, "SESSION_START_FAILED"},
		{"anything else", 1, "SESSION_START_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ReadStart("web1", tc.exit, "", testID)
			var oe *out.Error
			if !errors.As(err, &oe) || oe.Code != tc.code {
				t.Fatalf("exit %d gave %v, want %s", tc.exit, err, tc.code)
			}
		})
	}
	if _, _, err := ReadStart("web1", ExitNoFolder, "", testID); !errors.Is(err, ErrNoFolder) {
		t.Fatalf("exit %d gave %v, want ErrNoFolder", ExitNoFolder, err)
	}
	if _, _, err := ReadStart("web1", 0, "pid 1\n", testID); err == nil {
		t.Fatal("a start without facts was taken")
	}
}
