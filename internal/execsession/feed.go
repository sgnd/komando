package execsession

import (
	"strconv"
	"time"

	"github.com/sgnd/komando/internal/sshx"
)

// Feed sends a run's env and input to its command, in that order,
// deleting each file once it is sent; a sudo password goes first (pw).
// The files are in $d.
func Feed(pw bool) string {
	f := `{ `
	if pw {
		f += `cat "$d/pw"; rm -f "$d/pw"; `
	}
	return f + `[ ! -f "$d/env" ] || { cat "$d/env"; rm -f "$d/env"; }; [ ! -f "$d/in" ] || { cat "$d/in"; rm -f "$d/in"; }; }`
}

// SudoGuard is the command that runs inner under sudo (Start.SudoGuard): a shell
// of sudo's user around the run, which the login user reaches only through
// sudo's relay. It passes TERM on to the run. With a timeout it owns the
// timer: sudo before 1.9.13 drops a signal sent from its own process group,
// where the watcher is. A second after the watcher wrote its mark it TERMs
// the root process's whole group as that user when the root leads one
// (setsid), else the run and every process below it. "$$" is the root
// process's PID.
func SudoGuard(inner string, timeout time.Duration) string {
	return "sh -c " + sshx.Q(guardScript) + ` sh "$$" ` + sshx.Q(inner) + ` ` + strconv.Itoa(timeoutSecs(timeout))
}

// guardScript decides at its start whether the group exists: later a dead
// root's PID could lead another group. It ignores its own group TERM (in
// a trap, macOS's bash 3.2 crashes on it). The input reaches the run on fd
// 3, since a background command's stdin is /dev/null. Its timer sends the
// guard USR1 and ends with the guard or a TERM. It signals only while it is
// still the guard's child: a guard that died alone left its PID free for
// another process, which the timer, as root, could end. It holds none of
// the run's output, so a guard that died alone does not keep the output
// open. ks_ppid reads the parent like ks_pgid the group. A trap can end a
// wait after the shell reaped the run: the last wait reads the code it
// keeps (127 where it keeps none).
var guardScript = TreeScript + `; ` +
	`ks_ppid() { if [ -r "/proc/$1/stat" ]; then sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f2; ` +
	`else ps -o ppid= -p "$1" 2>/dev/null | tr -d ' '; fi; }; ` +
	`g=$1; l=; if kill -0 -"$g" 2>/dev/null; then l=1; fi; c=; s=; ` +
	`t() { [ -z "$c" ] || kill -TERM $c 2>/dev/null; }; ` +
	`u() { if [ -n "$l" ]; then trap '' TERM; kill -TERM -$g 2>/dev/null; trap t TERM; else k=$(ks_tree $c); kill -TERM $c $k 2>/dev/null; fi; }; ` +
	`trap t TERM; trap u USR1; ` +
	`exec 3<&0; sh -c "$2" sh <&3 3<&- & c=$!; exec 3<&-; ` +
	`if [ "$3" -gt 0 ]; then ( p=$(exec sh -c 'echo $PPID'); ` + timerSleep("$(($3 + 1))") + `[ "$(ks_ppid "$p")" != "$$" ] || kill -USR1 $$ ) </dev/null >/dev/null 2>&1 & s=$!; fi; ` +
	`wait $c 2>/dev/null; e=$?; while kill -0 $c 2>/dev/null; do wait $c 2>/dev/null; e=$?; done; ` +
	`wait $c 2>/dev/null; r=$?; [ $r -eq 127 ] || e=$r; [ -z "$s" ] || { ` + timerEnd + `}; exit $e`

// timerSleep is the sleep of a timer that runs in a subshell beside the
// run. timerEnd TERMs the timer once the run is gone, often before the timer
// got this far, and no sleep may outlive it: it would stay in the run's
// group for the whole timeout. So the trap takes the sleep from $!, which
// the shell sets with the fork (after "sleep & t=$!" a TERM can come between
// the two), and gives it KILL, since a TERM can be lost in the fork before
// the sleep runs. y is $! before the sleep (the run, or in bash the timer
// itself), which the trap leaves alone.
func timerSleep(secs string) string {
	return `y=$!; trap '[ "$!" = "$y" ] || { kill -KILL $!; wait $!; } 2>/dev/null; exit 0' TERM; sleep ` + secs + ` & wait $!; `
}

// timerEnd ends the timer s, after the run's last output. It TERMs it until
// it is gone, for 2 s at most: a TERM can be lost in the timer's fork, before
// its own trap, and in macOS's bash 3.2 also as its wait begins. The shell's
// own word about an ended job goes nowhere.
const timerEnd = `exec >/dev/null 2>&1; i=0; while kill $s && [ $i -lt 20 ]; do sleep 0.1 || sleep 1; i=$((i+1)); done; `

// timeoutSecs is a timeout in whole seconds, rounded up; 0 for none.
func timeoutSecs(timeout time.Duration) int {
	if timeout <= 0 {
		return 0
	}
	return int((timeout + time.Second - 1) / time.Second)
}

// watcher is the wait for the run (w) that sets c to its exit code. A
// trapped signal ends a wait early, so it waits again while the run lives.
// With a timeout, a watcher stops the run after it, the whole process group
// (setsid) or else the command and every process below it, and notes "TERM
// timeout" in killed. A guarded run (SudoGuard) is stopped by its guard's
// own timer a second later, as sudo's user, which reaches what the login
// user cannot signal: the watcher only writes the mark. Once it fired the
// watcher ignores TERM, waits up to 5 s like a stop, and takes its mark
// back when the run goes on. It holds none of the run's output.
func watcher(timeout time.Duration, guard bool) (watch, end string) {
	end = `wait $w 2>/dev/null; c=$?; while kill -0 $w 2>/dev/null; do wait $w 2>/dev/null; c=$?; done; `
	if timeout > 0 {
		secs := strconv.Itoa(timeoutSecs(timeout))
		stop := `kill -TERM -$$ 2>/dev/null || { k=$(ks_tree $w); kill -TERM $w $k 2>/dev/null; };`
		if guard {
			stop = `:;`
		}
		watch = `( ` + TreeScript + `; ` + timerSleep(secs) +
			`kill -0 $w 2>/dev/null && { printf 'TERM timeout\n' > "$d/killed"; trap '' TERM; ` + stop + ` ` +
			`i=0; while kill -0 $w 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1 2>/dev/null || { sleep 1; i=$((i+9)); }; i=$((i+1)); done; ` +
			`! kill -0 $w 2>/dev/null || rm -f "$d/killed"; } ) </dev/null >/dev/null 2>&1 & s=$!; `
		end += timerEnd
	}
	return watch, end
}
