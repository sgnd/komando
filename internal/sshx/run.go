package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/postquantum"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

type RunRequest struct {
	Command   string
	Sudo      bool
	SudoUser  string
	Env       map[string]string
	NoEnv     bool // leave out the exports (a session writes them to a private file instead)
	Dir       string
	Stdin     []byte
	Timeout   time.Duration
	MaxOutput int
	PTY       bool
	// Stream, when set, receives output chunks as they arrive (follow mode).
	Stream func(stream string, chunk []byte)
}

type RunResult struct {
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	TimedOut        bool   `json:"timed_out,omitempty"`
	Signal          string `json:"signal,omitempty"`
	DurationMS      int64  `json:"duration_ms"`
	// KeyExchange is the key exchange of the connection the command ran
	// on, for the answers that show it (the facts); not part of exec's JSON
	KeyExchange *postquantum.KeyExchange `json:"-"`
}

// Q single-quotes s for POSIX sh.
func Q(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvKey reports whether k can be exported as a shell variable. The key
// goes into the command line unquoted, so anything else could inject a command.
func ValidEnvKey(k string) bool { return envKeyRe.MatchString(k) }

// envVar is one variable for a remote command: its value, and whether it
// came from the vault.
type envVar struct {
	key, value string
	secret     bool
}

// HostSecretEnv says whether the host's own env values that come from the
// vault go into this command's environment; nil is yes. The cli says no for
// an AI agent until a person has said yes: in the command's environment
// the agent could read the value back in a form masking does not know
// (printenv X | rev). extra (a command's --env) is checked where it is
// given.
var HostSecretEnv func(c *Client) bool

// commandEnv is the host's env and extra, sorted by name. A value written
// credential:NAME is read from the vault here, so it never passes through the
// agent (and output hides vault values too).
func commandEnv(c *Client, extra map[string]string) ([]envVar, error) {
	env := map[string]string{}
	if c != nil && c.Host != nil {
		keep := HostSecretEnv == nil || HostSecretEnv(c)
		for k, v := range c.Host.Env {
			if !keep && strings.HasPrefix(v, "credential:") {
				continue
			}
			env[k] = v
		}
	}
	for k, v := range extra {
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	vars := make([]envVar, 0, len(keys))
	for _, k := range keys {
		if !ValidEnvKey(k) {
			return nil, fmt.Errorf("environment variable name %q is not valid (use letters, digits and _)", k)
		}
		ev := envVar{key: k, value: env[k]}
		if strings.HasPrefix(ev.value, "credential:") {
			s, err := vault.Resolve(ev.value)
			if err != nil {
				return nil, err
			}
			ev.value, ev.secret = s, true
		}
		vars = append(vars, ev)
	}
	return vars, nil
}

// EnvExports is the "export K='v'; " prefix for the host's env and extra,
// secret values included: for a private file only (a session's start), never for
// a command line.
func EnvExports(c *Client, extra map[string]string) (string, error) {
	vars, err := commandEnv(c, extra)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, v := range vars {
		sb.WriteString("export " + v.key + "=" + Q(v.value) + "; ")
	}
	return sb.String(), nil
}

// envPrologue is how a command gets the host's env and extra. Plain values
// are exports on the command line. A value from the vault goes on the
// command's input instead, one line each, and the command line only reads
// it: a command line can be read by every user on the server (ps,
// /proc/PID/cmdline) and lands in sudo's log, its input cannot.
func envPrologue(c *Client, extra map[string]string) (prefix string, input []byte, err error) {
	vars, err := commandEnv(c, extra)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	for _, v := range vars {
		if !v.secret {
			sb.WriteString("export " + v.key + "=" + Q(v.value) + "; ")
			continue
		}
		k := v.key
		// printf %b turns the escapes back into the value; the x keeps
		// the trailing line breaks $( ) would drop
		sb.WriteString("IFS= read -r " + k + " || { echo " + Q("komando: "+k+" did not arrive on input") + " >&2; exit 125; }; " +
			k + "=$(printf '%bx' \"$" + k + "\"); export " + k + "=\"${" + k + "%x}\"; ")
		input = append(input, envLine(v.value)...)
	}
	return sb.String(), input, nil
}

// SaveInput is a shell step that saves the next n bytes of the command's
// input in path (a shell word, such as "$d/env"), readable by the user
// only. dd reads one byte at a time, so what follows on the input stays
// for the next step: secrets go to a file without being on a command line.
func SaveInput(n int, path string) string {
	return "(umask 077; dd bs=1 count=" + strconv.Itoa(n) + " of=" + path + " 2>/dev/null)"
}

// maxTerminalLine is the longest line a terminal in line mode is sure to
// pass on whole (Linux keeps 4095 characters of a line).
const maxTerminalLine = 4000

// envLine writes a value as one line that printf %b reads back: a
// backslash doubled, other control characters (line breaks too) as
// \0NNN octal escapes, so a terminal (--pty) does not act on them either.
func envLine(v string) []byte {
	b := make([]byte, 0, len(v)+1)
	for i := 0; i < len(v); i++ {
		switch ch := v[i]; {
		case ch == '\\':
			b = append(b, '\\', '\\')
		case ch < 0x20 || ch == 0x7f:
			b = append(b, fmt.Sprintf("\\0%03o", ch)...)
		default:
			b = append(b, ch)
		}
	}
	return append(b, '\n')
}

// sudoPrompt and sudoReady let Run tell, from stderr, whether sudo asks for
// the password and when the command itself has started. The password is
// written only after the prompt, and the command's stdin only after the
// ready mark, so neither ends up in the other.
const (
	sudoPrompt = "[komando-sudo-password]"
	sudoReady  = "\x1ekomando-sudo-ok"
)

// BuildCommand assembles the final remote shell line: env exports, cd,
// sudo wrapping. Exposed so --dry-run can show exactly what would run.
// sudoPass is the sudo password Run feeds on request, or nil. Values from
// the vault are not in it: Run sends them on the command's input.
// On a Windows server cmd is the PowerShell script (docs/features/windows.md).
func BuildCommand(c *Client, r RunRequest) (cmd string, sudoPass []byte, err error) {
	if isWindows(c) {
		cmd, _, err = windowsScript(c, r)
		return cmd, nil, err
	}
	cmd, sudoPass, _, err = buildCommand(c, r)
	return cmd, sudoPass, err
}

// buildCommand is BuildCommand, and also returns the input that must
// reach the command before r.Stdin: the vault values it reads.
func buildCommand(c *Client, r RunRequest) (cmd string, sudoPass, envIn []byte, err error) {
	var sb strings.Builder
	if !r.NoEnv {
		prefix, in, err := envPrologue(c, r.Env)
		if err != nil {
			return "", nil, nil, err
		}
		if r.PTY && slices.ContainsFunc(bytes.Split(in, []byte("\n")), func(l []byte) bool { return len(l) > maxTerminalLine }) {
			// a terminal cuts longer lines: the command would get a wrong value
			return "", nil, nil, errors.New("an environment value from the vault is too long to pass through a terminal (--pty); run the command without --pty")
		}
		sb.WriteString(prefix)
		envIn = in
	}
	if r.Dir != "" {
		sb.WriteString("cd " + Q(r.Dir) + " && ")
	}
	sb.WriteString(r.Command)
	inner := sb.String()
	if !r.Sudo {
		return inner, nil, envIn, nil
	}
	userPart := ""
	if r.SudoUser != "" {
		userPart = "-u " + Q(r.SudoUser) + " "
	}
	if c != nil && c.Host != nil && c.Host.SudoRef != "" {
		pw, err := vault.Resolve(c.Host.SudoRef)
		if err != nil {
			return "", nil, nil, err
		}
		inner = `printf '\036komando-sudo-ok\n' >&2; ` + inner
		return "sudo -S -p " + Q(sudoPrompt) + " " + userPart + "sh -c " + Q(inner), []byte(pw + "\n"), envIn, nil
	}
	return "sudo -n " + userPart + "sh -c " + Q(inner), nil, envIn, nil
}

// runCommand is buildCommand with all the input Run sends: the vault
// values the command line reads first, then r.Stdin.
func runCommand(c *Client, r RunRequest) (cmd string, sudoPass, stdin []byte, err error) {
	cmd, sudoPass, envIn, err := buildCommand(c, r)
	if err != nil || envIn == nil {
		return cmd, sudoPass, r.Stdin, err
	}
	return cmd, sudoPass, append(envIn, r.Stdin...), nil
}

type limitedBuf struct {
	buf       bytes.Buffer
	max       int
	truncated bool
	name      string
	stream    func(string, []byte)
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if l.stream != nil {
		cp := append([]byte(nil), p...)
		l.stream(l.name, cp)
	}
	if l.max <= 0 {
		l.buf.Write(p)
		return len(p), nil
	}
	room := l.max - l.buf.Len()
	if room <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		l.buf.Write(p[:room])
		l.truncated = true
		return len(p), nil
	}
	l.buf.Write(p)
	return len(p), nil
}

// streamUntil hands each chunk to stream until stop is called. stop waits
// for a chunk being handed over and returns once no more can come: the
// session's copy goroutines may still read output after Run gave up on
// the command (Ctrl-C, a timeout), and what the command shows must never
// reach its caller after Run returned.
func streamUntil(stream func(string, []byte)) (fn func(string, []byte), stop func()) {
	if stream == nil {
		return nil, func() {}
	}
	var mu sync.Mutex
	stopped := false
	return func(name string, chunk []byte) {
			mu.Lock()
			defer mu.Unlock()
			if !stopped {
				stream(name, chunk)
			}
		}, func() {
			mu.Lock()
			stopped = true
			mu.Unlock()
		}
}

// outputOf is where a command's stdout and stderr go, each kept up to
// r.MaxOutput and handed to r.Stream until stop is called (streamUntil).
func outputOf(r RunRequest) (stdout, stderr *limitedBuf, stop func()) {
	stream, stop := streamUntil(r.Stream)
	return &limitedBuf{max: r.MaxOutput, name: "stdout", stream: stream},
		&limitedBuf{max: r.MaxOutput, name: "stderr", stream: stream}, stop
}

// Run executes a command and never returns an error for a non-zero exit:
// that is reported in RunResult.ExitCode. err is for transport failures.
// On a Windows server the command is PowerShell.
func Run(ctx context.Context, c *Client, r RunRequest) (*RunResult, error) {
	if isWindows(c) {
		return runWindows(ctx, c, r)
	}
	return runPOSIX(ctx, c, r)
}

// runPOSIX is Run on a server whose shell is sh.
func runPOSIX(ctx context.Context, c *Client, r RunRequest) (*RunResult, error) {
	start := time.Now()
	cmd, sudoPass, stdin, err := runCommand(c, r)
	if err != nil {
		return nil, err
	}
	sess, err := c.Session()
	if err != nil {
		if c.lost() {
			return nil, lostError(c, false)
		}
		return nil, err
	}
	defer sess.Close()
	if r.PTY {
		_ = sess.RequestPty("xterm", 40, 200, ssh.TerminalModes{ssh.ECHO: 0})
	}
	stdout, stderr, stop := outputOf(r)
	defer stop()
	sess.Stdout, sess.Stderr = stdout, stderr
	var gate *sudoGate
	switch {
	case sudoPass != nil:
		if r.PTY { // a terminal merges stderr into stdout
			gate = newSudoGate(stdout, sudoPass, stdin)
			sess.Stdout = gate
		} else {
			gate = newSudoGate(stderr, sudoPass, stdin)
			sess.Stderr = gate
		}
		defer gate.close()
		sess.Stdin = gate.stdin
	case stdin != nil:
		sess.Stdin = bytes.NewReader(stdin)
	}
	if err := sess.Start(cmd); err != nil {
		if c.lost() {
			// the request to start it went out: it may have started
			return res0(start, stdout, stderr), lostError(c, true)
		}
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	var timeoutC <-chan time.Time
	if r.Timeout > 0 {
		t := time.NewTimer(r.Timeout)
		defer t.Stop()
		timeoutC = t.C
	}
	res := &RunResult{KeyExchange: c.KeyExchange()}
	select {
	case err = <-done:
	case <-timeoutC:
		res.TimedOut = true
		_ = sess.Signal(ssh.SIGKILL)
		sess.Close()
		err = nil
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		res.ExitCode = 124
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		sess.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		var ee *ssh.ExitError
		var me *ssh.ExitMissingError
		switch {
		case errors.As(err, &ee):
			res.ExitCode = ee.ExitStatus()
			res.Signal = ee.Signal()
		case c.lost():
			// the connection broke before the exit code came: what the
			// command printed so far goes with the error
			if gate != nil {
				gate.flush()
			}
			return res0(start, stdout, stderr), lostError(c, true)
		case errors.As(err, &me):
			res.ExitCode = -1
		default:
			return nil, err
		}
	}
	if gate != nil {
		gate.flush()
	}
	res.Stdout, res.Stderr = stdout.buf.String(), stderr.buf.String()
	res.Stderr = withSudoHint(c.Host, res.ExitCode, r.PTY, res.Stdout, res.Stderr)
	res.StdoutTruncated, res.StderrTruncated = stdout.truncated, stderr.truncated
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// lost reports a connection that broke: closed for silence by keepalive,
// or no longer answering.
func (c *Client) lost() bool {
	if c == nil || c.Client == nil {
		return false
	}
	return c.silent.Load() || !answers(c.Client, 5*time.Second)
}

// lostError is CONNECTION_LOST. started: the command may have run (or
// still runs) on the server; else it never started.
func lostError(c *Client, started bool) error {
	name := "the server"
	if c.Host != nil && c.Host.Name != "" {
		name = c.Host.Name
	}
	why := ""
	if c.silent.Load() {
		why = fmt.Sprintf(" (no answer from the server for about %s)", 2*keepaliveEvery())
	}
	if !started {
		return out.Errf(out.ExitConnect, "CONNECTION_LOST", "check the link with `komando test "+name+"`, then run it again",
			"the connection to %s was lost before the command started%s; it did not run", name, why)
	}
	return out.Errf(out.ExitConnect, "CONNECTION_LOST",
		"do not just run it again: first check on the server with a read-only command whether it finished (its log, `ps`, the change it makes), for example `komando host ssh exec "+name+" --read-only -- 'ps -ef'`; for long tasks over a shaky link run `komando host ssh exec` on one server: its session survives a dropped connection and `--attach ID` reads it on",
		"the connection to %s was lost while the command was running%s; the command may still be running there, or it may have finished: komando cannot tell", name, why)
}

// res0 is what came before the connection broke. The exit code is not
// known: -1.
func res0(start time.Time, stdout, stderr *limitedBuf) *RunResult {
	return &RunResult{ExitCode: -1, Stdout: stdout.buf.String(), Stderr: stderr.buf.String(),
		StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated, DurationMS: time.Since(start).Milliseconds()}
}

// sudoGate sits on the stderr of a "sudo -S" session. It answers the first
// password prompt, releases the command's stdin once the ready mark shows
// that sudo let the command start, and removes both markers from stderr.
type sudoGate struct {
	mu      sync.Mutex
	out     io.Writer
	pending []byte
	ready   bool
	prompts int
	events  chan bool // true = ready, false = prompt
	done    chan struct{}
	stdin   *io.PipeReader
	pw      *io.PipeWriter
}

func newSudoGate(out io.Writer, pass, stdin []byte) *sudoGate {
	pr, pw := io.Pipe()
	g := &sudoGate{out: out, events: make(chan bool, 4), done: make(chan struct{}), stdin: pr, pw: pw}
	go func() {
		defer pw.Close()
		for {
			select {
			case <-g.done:
				return
			case ready := <-g.events:
				if ready {
					_, _ = pw.Write(stdin)
					return
				}
				if _, err := pw.Write(pass); err != nil {
					return
				}
			}
		}
	}()
	return g
}

func (g *sudoGate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ready {
		return g.out.Write(p)
	}
	g.pending = append(g.pending, p...)
	for {
		if i := bytes.Index(g.pending, []byte(sudoPrompt)); i >= 0 {
			g.pending = append(g.pending[:i], g.pending[i+len(sudoPrompt):]...)
			g.prompts++
			if g.prompts > 1 {
				// the password was wrong: give sudo end of input instead of a hang
				g.pw.Close()
			} else {
				g.signal(false)
			}
			continue
		}
		if i := bytes.Index(g.pending, []byte(sudoReady)); i >= 0 {
			j := i + len(sudoReady)
			if j < len(g.pending) && g.pending[j] == '\r' {
				j++
			}
			if j == len(g.pending) {
				return len(p), nil // the line break may still come
			}
			if g.pending[j] == '\n' {
				j++
			}
			g.pending = append(g.pending[:i], g.pending[j:]...)
			g.ready = true
			g.signal(true)
			rest := g.pending
			g.pending = nil
			if _, err := g.out.Write(rest); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}
}

func (g *sudoGate) signal(ready bool) {
	select {
	case g.events <- ready:
	default:
	}
}

// flush passes on what sudo wrote when the command never started.
func (g *sudoGate) flush() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if i := bytes.Index(g.pending, []byte(sudoReady)); i >= 0 {
		g.pending = g.pending[:i] // only a "\r" can follow the mark here
	}
	if len(g.pending) > 0 {
		_, _ = g.out.Write(g.pending)
		g.pending = nil
	}
}

func (g *sudoGate) close() {
	close(g.done)
	g.stdin.Close()
}

// Output is a convenience for internal probes: run and return trimmed stdout.
func Output(ctx context.Context, c *Client, cmd string, timeout time.Duration) (string, int, error) {
	r, err := Run(ctx, c, RunRequest{Command: cmd, Timeout: timeout, MaxOutput: 4 << 20})
	if err != nil {
		return "", -1, err
	}
	return strings.TrimRight(r.Stdout, "\n"), r.ExitCode, nil
}

// Pipe runs cmd and streams stdin and stdout without buffering them, for
// transfers too large for Run (database dumps). stderr is kept up to 64 KiB
// for error messages. It returns the remote exit code.
func Pipe(ctx context.Context, c *Client, cmd string, stdin io.Reader, stdout io.Writer) (int, string, error) {
	if isWindows(c) { // cmd is sh; Windows streams use RunPS
		return -1, "", fmt.Errorf("%s is a Windows server: this command needs a Linux shell there", c.Host.Name)
	}
	sess, err := c.Session()
	if err != nil {
		return -1, "", err
	}
	defer sess.Close()
	stderr := &limitedBuf{max: 64 << 10, name: "stderr"}
	sess.Stdin, sess.Stdout, sess.Stderr = stdin, stdout, stderr
	if err := sess.Start(cmd); err != nil {
		return -1, "", err
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		sess.Close()
		return -1, stderr.buf.String(), ctx.Err()
	}
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return 0, stderr.buf.String(), nil
	case errors.As(err, &ee):
		return ee.ExitStatus(), stderr.buf.String(), nil
	}
	return -1, stderr.buf.String(), err
}

// withSudoHint is stderr of a failed command with sudo's hint after it,
// when sudo's refusal is in what the command printed where sudo's words
// land: stderr, or with a terminal (pty) stdout and stderr together.
func withSudoHint(h *store.Host, exit int, pty bool, stdout, stderr string) string {
	said := stderr
	if pty { // a terminal sends stderr down stdout: sudo's words are there
		said = stdout + stderr
	}
	line := SudoHintLine(h, exit, said)
	switch {
	case line == "":
		return stderr
	case stderr == "":
		return line
	}
	return stderr + "\n" + line
}

// SudoHintLine is the line komando adds after the output of a command
// that sudo refused ("[komando] hint: ..."), or "": the command ended with
// exit 0, or sudo did not refuse it. output is what the command printed on
// stderr, or all it printed when stdout and stderr are one stream (a run
// in a session). Every exec path adds its hint from here.
func SudoHintLine(h *store.Host, exit int, output string) string {
	if exit == 0 {
		return ""
	}
	if hint := sudoStderrHint(h, output); hint != "" {
		return "[komando] hint: " + hint
	}
	return ""
}

// SudoCause is why sudo refused to run a command, from what it printed.
type SudoCause int

const (
	SudoRan           SudoCause = iota // sudo did not refuse
	SudoNeedsPassword                  // sudo wants a password komando does not have
	SudoNotAllowed                     // the login user may not use sudo
)

// SudoRefusal reads why sudo refused, from what it printed. It looks in
// the whole text and ignores case: sudo may print a line before its own
// (unable to resolve host).
func SudoRefusal(text string) SudoCause {
	switch e := strings.ToLower(text); {
	case strings.Contains(e, "sudo: a password is required"), strings.Contains(e, "sudo: a terminal is required"),
		strings.Contains(e, "no tty present and no askpass"):
		return SudoNeedsPassword
	case strings.Contains(e, "is not in the sudoers file"), strings.Contains(e, "is not allowed to run sudo"),
		strings.Contains(e, "may not run sudo"):
		return SudoNotAllowed
	}
	return SudoRan
}

// sudoStderrHint is the hint for what sudo said on stderr, or "".
func sudoStderrHint(h *store.Host, stderr string) string {
	switch SudoRefusal(stderr) {
	case SudoNeedsPassword:
		return SudoPasswordHint(h)
	case SudoNotAllowed:
		return "the login user may not use sudo; " + SudoUserHint(h)
	}
	return ""
}

// SudoUserHint says what to do when the login user may not use sudo.
func SudoUserHint(h *store.Host) string {
	name := "NAME"
	if h != nil && h.Name != "" && !strings.ContainsAny(h.Name, "@:") {
		name = h.Name
	}
	return "log in as a user who may use sudo (`komando host ssh edit " + name + " --user OTHER`), or add the login user to the sudo (Debian) or wheel (RHEL) group"
}

// SudoPasswordHint says how to give the server its sudo password.
func SudoPasswordHint(h *store.Host) string {
	if h == nil || h.Name == "" || strings.ContainsAny(h.Name, "@:") {
		return "sudo needs a password; save the server with `komando host ssh add NAME ADDRESS --sudo-credential NAME` to give it one"
	}
	sec := secretName(h.Name, "sudo")
	return fmt.Sprintf("sudo needs a password; store it with `komando credential password add %s`, then run `komando host ssh edit %s --sudo-credential %s`", sec, h.Name, sec)
}
