package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

func readAllStdin(cl *call) ([]byte, error) { return io.ReadAll(cl.stdin) }

type execHostResult struct {
	Host string `json:"host"`
	// Session: the run's session ID, null when it ran without one; absent
	// when sessions are off or not for this run
	Session  json.RawMessage `json:"session,omitempty"`
	NextFrom *int64          `json:"next_from,omitempty"` // where --attach reads on: a session that runs, or one whose output may still grow
	OK       bool            `json:"ok"`
	*sshx.RunResult
	Error *out.Error `json:"error,omitempty"`
}

type execData struct {
	Recipe string `json:"recipe,omitempty"` // snippet exec: which recipe
	// the record of what ran (out.StoreRun): its text, secrets hidden; the
	// program names; the hash of the line, absent when the text hid any of it
	Command       string           `json:"command"`
	Commands      []string         `json:"commands,omitempty"`
	CommandSHA256 string           `json:"command_sha256,omitempty"`
	Results       []execHostResult `json:"results"`
	Summary       runSummary       `json:"summary"`
	// streamed: the output was printed live (--stream, follow), so the
	// final text does not repeat it
	streamed bool
}

// Text is the output the way ssh shows it: one server prints its stdout
// and stderr as they are; several get a "=== host [status]" block each,
// with their stderr inside, marked [stderr].
func (d execData) TextFor(pr *out.Printer) string {
	var sb strings.Builder
	multi := len(d.Results) > 1
	for _, r := range d.Results {
		if multi {
			fmt.Fprintf(&sb, "=== %s [%s]\n", r.Host, hostStatus(r))
		}
		if r.RunResult != nil && !d.streamed {
			sb.WriteString(r.Stdout)
			if r.Stdout != "" && !strings.HasSuffix(r.Stdout, "\n") && multi {
				sb.WriteString("\n")
			}
			if r.Stderr != "" {
				if multi {
					for _, line := range strings.SplitAfter(strings.TrimRight(r.Stderr, "\n"), "\n") {
						sb.WriteString("[stderr] " + strings.TrimRight(line, "\n") + "\n")
					}
				} else if r.Error == nil || r.Error.Message != strings.TrimSpace(r.Stderr) { // else the closing line says it
					fmt.Fprint(pr.Stderr(), out.SafeText(pr.Redact(r.Stderr)))
				}
			}
		}
		if r.Error != nil && multi && r.Error.Code != "SKIPPED" {
			fmt.Fprintf(&sb, "  Error: %s (code %s)\n", r.Error.Message, r.Error.Code)
			if r.Error.Hint != "" {
				fmt.Fprintf(&sb, "  Hint: %s\n", r.Error.Hint)
			}
		}
	}
	return sb.String()
}

type execOpts struct {
	sudo      bool
	sudoUser  string
	env       []string
	dir       string
	stdinFile string
	pty       bool
	stream    bool
	failFast  bool
	display   string // what output and the audit log show instead of a long generated script
	// rec: the record komando stores and sends of exec's command, built
	// from its words (out.StoreRun); zero for a line komando built, whose
	// record runFleet builds (record)
	rec    out.StoredRun
	recipe string // snippet exec: the recipe's name, in the result and the audit log
	// scriptFlags: exec --script's flags (--script FILE ...), so a timeout
	// can name the exec that runs the same script
	scriptFlags []string
	// exitMap turns a failed run into a typed error (for example a sudo
	// refusal); nil keeps the plain "exit N".
	exitMap func(rr *sshx.RunResult) *out.Error
	// session: exec's session flags; with sessions on, a run on one Unix
	// server goes in a session (sessionFor)
	session *sessionOpts
}

func (o *execOpts) bind(c *cobra.Command) {
	f := c.Flags()
	f.BoolVarP(&o.sudo, "sudo", "s", false, "run with sudo (never prompts; uses the server's --sudo-credential password if set)")
	f.StringVar(&o.sudoUser, "sudo-user", "", "run as this user with sudo -u")
	f.StringArrayVarP(&o.env, "env", "e", nil, "export KEY=VALUE before the command (repeatable)")
	f.StringVarP(&o.dir, "dir", "C", "", "working folder on the server")
	f.BoolVar(&o.stream, "stream", false, "stream output as NDJSON events while it runs")
	f.BoolVar(&o.failFast, "fail-fast", false, "start no more servers after the first failure")
}

// bindInput adds exec's input flags. script has none: its file is the input.
func (o *execOpts) bindInput(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&o.stdinFile, "stdin-file", "", "send this file on this computer as stdin ('-' = komando's stdin)")
	f.BoolVar(&o.pty, "pty", false, "allocate a pseudo-terminal (some tools need one)")
}

func execCmd() *cobra.Command {
	var o execOpts
	var so scriptOpts
	var cmdStr string
	var readOnly bool
	var sess sessionOpts
	c := &cobra.Command{
		Use:   "exec TARGET [-- COMMAND...]",
		Short: "Run a shell command on one or many servers in parallel",
		Long: `Runs COMMAND through the login shell on every server TARGET picks
(PowerShell on Windows servers). One word after -- is a line for that
shell, as -c is ('df -h / | tail -1'). Two or more words are the command
and its arguments: each is quoted for the server's shell, so the server
gets the words your shell gave komando, and a *, ~, $ or | in them is
text there. Each server's result has its stdout,
stderr, exit_code and duration. A non-zero exit on any server makes
komando exit 5. A refused connection or login exits 4; a server that does
not answer within --connect-timeout exits 7 (CONNECT_TIMEOUT).

If the connection breaks while the command runs, that server's result has
error code CONNECTION_LOST (exit 4) and the output that came so far: the
command may still be running there, or may have finished. Check with a
read-only command before running it again.

On one Linux or Unix server (no --pty) the command runs in a session on the
server, so it survives a drop: exec prints the session ID first (the first
JSON line), waits --wait for the end and returns the output and the exit
code, or exit 7 with next_from when the run goes on, and next_from with a
warning when the run ended but its output may still grow. Read the rest with
` + "`komando host ssh exec TARGET --attach ID`" + `, stop it with ` + "`--attach ID --stop`" + `, and
delete a finished one with ` + "`--attach ID --remove`" + `.

Commands that destroy things (rm -rf /, mkfs, reboot, DROP DATABASE, ...)
and any change on a production server: at a terminal komando asks you
first. --yes and --allow-dangerous answer that question in advance, for
scripts. --read-only says the command only looks: it runs only commands
komando knows only read (cat, grep, df, systemctl status ...) and refuses
any other, so a production server does not ask.

--script FILE runs a script from this computer instead: it is sent to the
interpreter (from its #! line, else sh; --interpreter to choose) as input,
so nothing is left on the server. --arg values become $1, $2 ... .`,
		Example: `  komando host ssh exec web1 -- uptime
  komando host ssh exec @web -P 20 -- 'df -h / | tail -1'
  komando host ssh exec tag:prod --sudo -- systemctl is-active nginx
  komando host ssh exec db1 --read-only -- df -h
  komando host ssh exec @web --script ./deploy.sh --arg v1.2.3 --sudo
  komando host ssh exec db1 --script ./backup.py --interpreter python3
  cat deploy.sh | komando host ssh exec web1 --stdin-file - -- 'bash -s'
  komando host ssh exec web1 --attach ID --offset 4096
  komando host ssh exec web1 --attach ID --stop
  komando host ssh exec web1 --attach ID --remove`,
		Args: cobra.MinimumNArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if sess.wants(cmd) {
				return sess.attachCall(cl, cmd.Context(), cmd, args, cmdStr != "" || so.file != "", readOnly)
			}
			o.session = &sess
			if so.file != "" {
				if cmdStr != "" || len(args) > 1 {
					return out.Usage("give a command or --script FILE, not both")
				}
				return runScript(cl, cmd.Context(), args[0], so, o, readOnly)
			}
			if so.interpreter != "" || len(so.args) > 0 {
				return out.Usage("--interpreter and --arg go with --script FILE")
			}
			command, rec, exit, err := execCommand(cl, cmdStr, args)
			if err != nil {
				return err
			}
			o.exitMap, o.rec = exit, rec
			if strings.TrimSpace(command) == "" {
				return out.Usage("no command given: komando host ssh exec TARGET -- COMMAND")
			}
			stdin, err := execInput(cl, o)
			if err != nil {
				return err
			}
			mutating, err := execReadOnly(cl, args[0], command, stdin, o, readOnly)
			if err != nil {
				return err
			}
			return runFleet(cl, cmd.Context(), "exec", args[0], command, stdin, o, mutating)
		}),
	}
	o.bind(c)
	o.bindInput(c)
	c.Flags().StringVarP(&cmdStr, "cmd", "c", "", "the command as one string (instead of words after --)")
	c.Flags().StringVar(&so.file, "script", "", "run this script from this computer ('-' = komando's stdin); nothing is left on the server")
	so.bind(c)
	c.Flags().BoolVar(&readOnly, "read-only", false, "declare that the command only looks: only commands komando knows only read run (protected servers: no --yes)")
	sess.bind(c)
	return c
}

// execReadOnly is exec's --read-only check: a command that changes
// something is refused, and mutating says whether a protected target still
// needs --yes. A Windows target is checked as PowerShell.
func execReadOnly(cl *call, target, command string, stdin []byte, o execOpts, readOnly bool) (mutating bool, err error) {
	if !readOnly {
		return true, nil
	}
	if win, err := targetWindows(cl, target); err != nil || win {
		if err != nil {
			return true, err
		}
		return psReadOnlyCheck(cl, command)
	}
	// bash -s alone runs its input, so the input is checked as its script;
	// any other command is checked itself, and its input is data (a CSV
	// for wc)
	checked := command
	if o.stdinFile != "" && stdinShell(command) {
		checked = string(stdin)
		if err := checkReadOnlyEnv(cl, checked, o.env); err != nil {
			return true, err
		}
	} else if err := checkReadOnlyEnv(cl, command, o.env); err != nil {
		return true, err
	}
	// komando knows the command only reads: no change, so no --yes
	return false, nil
}

// fleetDryRun is runFleet's --dry-run: what would run on each host. A
// command that cannot be built (a secret that is not in the vault) fails
// the dry run, as it would fail the real one. JSON and an AI agent's
// output get the plan built from the record (rec), with every value of
// --env and of the server's own env masked as a NAME=value word; a
// person's text output shows it whole.
func fleetDryRun(cl *call, name string, hosts []*store.Host, req sshx.RunRequest, rec out.StoredRun, o execOpts, stdinBytes int, guardErr error) error {
	masked := cl.copiesMasked()
	if masked {
		req.Command, req.Env = rec.Through(cl.out.Stored).Text(), maskedEnv(req.Env)
	}
	plans := []map[string]any{}
	for _, h := range hosts {
		c := &sshx.Client{Host: h}
		if masked {
			hc := *h
			hc.Env = maskedEnv(h.Env)
			c.Host = &hc
		}
		full, _, err := sshx.BuildCommand(c, req)
		if err != nil {
			return err
		}
		if o.display != "" {
			full = o.display
		}
		plans = append(plans, map[string]any{"host": h.Name, "address": h.Address, "remote_command": full, "stdin_bytes": stdinBytes})
	}
	res := map[string]any{"would_run": plans}
	if o.recipe != "" {
		res["recipe"] = o.recipe
	}
	if guardErr != nil {
		res["would_be_blocked"] = toErr(guardErr)
	} else if b := cl.out.Blocked(); b != nil {
		res["would_be_blocked"] = b
	}
	cl.out.Print(name, res, nil)
	return nil
}

// maskedEnv is env as a plan for a copy shows it: each plain value masked
// as the word NAME=value is in a record (out.StoreRun), hidden whole when
// that word changes; a vault reference (credential:NAME) stays, as its
// value goes on the command's input, never on its line.
func maskedEnv(env map[string]string) map[string]string {
	if env == nil {
		return nil
	}
	m := make(map[string]string, len(env))
	for k, v := range env {
		if w := k + "=" + v; !strings.HasPrefix(v, "credential:") && out.StoreRun([]string{w}, out.RunArgv).Words()[0] != w {
			v = out.Hidden
		}
		m[k] = v
	}
	return m
}

// record is the record komando stores and sends of the remote line
// command run on hosts (the audit log, a session's record, a JSON result):
// exec's, built from its words (o.rec); any other line komando runs (a
// snippet's, a module's, an interpreter line) built here, as PowerShell
// when any of hosts is a Windows server (the stricter rule). Never a mask
// over the line exec sends.
func (o execOpts) record(command string, hosts []*store.Host) out.StoredRun {
	if !o.rec.IsZero() {
		return o.rec
	}
	kind := out.RunSh
	if slices.ContainsFunc(hosts, (*store.Host).Windows) {
		kind = out.RunPowerShell
	}
	return out.StoreRun([]string{command}, kind)
}

// copiesMasked says that this call's output is not a person's own text:
// an AI agent's output or JSON (a script, CI). Such output carries the
// record of a command, never the command as typed; a person's text output
// shows it whole, as the approval window does.
func (cl *call) copiesMasked() bool { return cl.out.Mask || cl.out.Format != "text" }

// withRecipe adds a snippet exec's recipe name to its audit record.
func withRecipe(rec map[string]any, recipe string) map[string]any {
	if recipe != "" {
		rec["recipe"] = recipe
	}
	return rec
}

// runFleet executes command on all hosts matching target and prints results.
func runFleet(cl *call, ctx context.Context, name, target, command string, stdin []byte, o execOpts, mutating bool) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	hosts, err := resolveTargets(cl, st, target)
	if err != nil {
		return err
	}
	if ctx, err = windowsRunCheck(ctx, name, hosts, o); err != nil {
		return err
	}
	rec := o.record(command, hosts)
	guardErr := Guard(cl, st, hosts, command, mutating)
	if guardErr != nil && !cl.dryRun() {
		auditRun(cl, st, name, hostNames(hosts), rec, false, withRecipe(map[string]any{"blocked": toErr(guardErr).Code}, o.recipe))
		return guardErr
	}
	env, err := parseEnvTo(cl, o.env, hosts)
	if err != nil {
		return err
	}
	req := sshx.RunRequest{Command: command, Sudo: o.sudo || o.sudoUser != "", SudoUser: o.sudoUser, Env: env, Dir: o.dir,
		Stdin: stdin, Timeout: cmdTimeout(cl, st), MaxOutput: maxOutput(cl, st), PTY: o.pty}

	if cl.dryRun() {
		return fleetDryRun(cl, name, hosts, req, rec, o, len(stdin), guardErr)
	}

	sess := sessionFor(st, name, hosts, o, rec) // the record on the server is read back into output
	var mu sync.Mutex
	var failed bool
	run := func(ctx context.Context, c *sshx.Client) (any, error) {
		if o.failFast {
			mu.Lock()
			f := failed
			mu.Unlock()
			if f {
				return nil, out.Errf(out.ExitError, "SKIPPED", "run without --fail-fast to reach every server", "skipped: another server failed first, and --fail-fast is on")
			}
		}
		r := req
		host := c.Host.Name
		// output is shown by whole lines: a secret split across two reads
		// is still one piece when it is redacted
		bufs := map[string]*lineBuffer{"stdout": {mask: cl.out}, "stderr": {mask: cl.out}}
		show := func(stream, text string) { // mu held
			if text == "" {
				return
			}
			if cl.out.Format == "text" { // a person: plain lines, marked by server when there are several
				w := cl.out.W
				if stream == "stderr" {
					w = cl.out.Err
				}
				for _, line := range strings.SplitAfter(cl.out.Redact(text), "\n") {
					if line == "" {
						continue
					}
					if len(hosts) > 1 {
						line = "[" + host + "] " + out.NoCR(line) // no \r back over the name
					}
					fmt.Fprint(w, out.SafeText(line))
				}
				return
			}
			cl.out.Event(map[string]any{"event": "output", "host": host, "stream": stream, "data": text})
		}
		if o.stream {
			r.Stream = func(stream string, chunk []byte) {
				mu.Lock()
				defer mu.Unlock()
				if b := bufs[stream]; b != nil {
					show(stream, b.add(chunk))
				}
			}
		}
		res, err := sess.run(cl, ctx, c, r)
		if o.stream {
			mu.Lock()
			show("stdout", bufs["stdout"].flush())
			show("stderr", bufs["stderr"].flush())
			mu.Unlock()
		}
		if o.failFast && (err != nil || res.ExitCode != 0) {
			mu.Lock()
			failed = true
			mu.Unlock()
		}
		return res, err
	}
	var results []outcome
	if o.failFast && parallelism(cl, st) <= 1 {
		// one at a time, in name order, and nobody is dialled after a failure
		ordered := append([]*store.Host(nil), hosts...)
		sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
		for _, h := range ordered {
			if failed {
				results = append(results, outcome{Host: h, Err: out.Errf(out.ExitError, "SKIPPED", "run without --fail-fast to reach every server", "skipped: another server failed first, and --fail-fast is on")})
				continue
			}
			results = append(results, fanout(cl, ctx, st, []*store.Host{h}, run)...)
			if r := results[len(results)-1]; r.Err != nil {
				failed = true
			}
		}
	} else {
		results = fanout(cl, ctx, st, hosts, run)
	}

	sent := rec.Through(cl.out.Stored)
	data := execData{Recipe: o.recipe, Command: sent.Text(), Commands: sent.Names(), CommandSHA256: sent.SHA256(),
		Results: make([]execHostResult, 0, len(results)), streamed: o.stream && cl.out.Format == "text"}
	worst := 0
	var fails []hostFail
	for _, r := range results {
		hr := execHostResult{Host: r.Host.Name}
		sess.fill(&hr)
		if r.Err != nil {
			hr.Error = toErr(r.Err)
			if hr.Error.Code == "SKIPPED" {
				data.Summary.Skipped++
				data.Summary.SkippedHosts = append(data.Summary.SkippedHosts, hr.Host)
				data.Results = append(data.Results, hr)
				continue
			}
			// a lost connection keeps what the command printed before it broke
			hr.RunResult, _ = r.Value.(*sshx.RunResult)
			lostHint(hr.Error, sess, hr.Host, execLine(cl, name, r.Host, command, rec, stdin, o))
			worst = worse(worst, hr.Error.Exit)
			fails = append(fails, hostFail{host: hr.Host, reason: failReason(0, hr.Error), err: hr.Error})
		} else {
			hr.RunResult = r.Value.(*sshx.RunResult)
			hr.OK = hr.ExitCode == 0 && !hr.TimedOut
			switch {
			case hr.TimedOut:
				line := ""
				if sess == nil || sess.id == "" {
					line = execLine(cl, name, r.Host, command, rec, stdin, o)
				}
				hr.Error = execTimeoutErr(line, req.Timeout)
				worst = worse(worst, out.ExitTimeout)
				fails = append(fails, hostFail{host: hr.Host, reason: "timed out", err: hr.Error})
			case !hr.OK && o.exitMap != nil && o.exitMap(hr.RunResult) != nil:
				hr.Error = o.exitMap(hr.RunResult)
				worst = worse(worst, hr.Error.Exit)
				fails = append(fails, hostFail{host: hr.Host, reason: failReason(hr.ExitCode, hr.Error), err: hr.Error})
			case !hr.OK:
				worst = worse(worst, out.ExitRemote)
				fails = append(fails, hostFail{host: hr.Host, reason: fmt.Sprintf("exit %d", hr.ExitCode)})
			}
		}
		if hr.OK {
			data.Summary.OK++
		} else {
			data.Summary.Failed++
			data.Summary.FailedHosts = append(data.Summary.FailedHosts, hr.Host)
		}
		data.Results = append(data.Results, hr)
	}
	data.Summary.Total = len(results)
	auditRun(cl, st, name, hostNames(hosts), rec, data.Summary.Failed == 0, sess.note(withRecipe(map[string]any{"exit_codes": exitCodes(data.Results), "sudo": req.Sudo}, o.recipe)))
	if o.stream && cl.out.Format != "text" {
		cl.out.Event(map[string]any{"event": "done", "summary": data.Summary})
	}
	err = finishFleet(cl, name, data, data.Summary, worst, fails)
	truncationNotes(cl, data.Results, req.MaxOutput, len(results) > 1)
	return err
}

// lineBuffer holds streamed output until a line is complete, so that a
// secret split across two reads is redacted as one piece. A private key
// waits for its END line, up to pemHold: a real key is far shorter, so
// past that the BEGIN line was only a mention (a log line, a grep). Then
// the key-like lines after it are hidden and the rest goes out. Past
// streamCap without a line end, all but the last streamKeep bytes go out
// (or the longest hidden value, if longer, up to streamHold). Before that
// cut the held text goes through mask, when set, and the cut moves back
// until no vault value or pattern mask (password=...) changes across it. An open private
// key at a forced cut is hidden from its BEGIN line, and what follows is
// dropped up to its END line or pemHold bytes.
type lineBuffer struct {
	buf  []byte
	mask *out.Printer
	drop int // bytes still to drop of a key hidden at a forced cut
}

const (
	streamCap  = 256 << 10
	streamKeep = 4 << 10
	pemHold    = 16 << 10
	// streamHold bounds the tail kept at a forced cut: a vault value
	// longer than this can be split there and show in part.
	streamHold = 1 << 20
	cutWindow  = 1 << 10 // text each side of a cut that the pattern check reads
)

var (
	pemBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)
	pemEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)
	// pemBody is a line a key can have: base64, or a header (Proc-Type: ...)
	pemBody = regexp.MustCompile(`^([A-Za-z0-9+/=]{0,100}|[A-Za-z-]+: .*)\r?$`)
)

// add takes a chunk and returns the text that is ready to show.
func (l *lineBuffer) add(chunk []byte) string {
	l.buf = append(l.buf, chunk...)
	if l.drop > 0 && !l.dropKey() {
		return ""
	}
	var ready strings.Builder
	for {
		cut := bytes.LastIndexByte(l.buf, '\n') + 1
		open := -1 // where the line of an open key starts
		if locs := pemBegin.FindAllIndex(l.buf[:cut], -1); len(locs) > 0 {
			last := locs[len(locs)-1]
			if !pemEnd.Match(l.buf[last[1]:cut]) {
				open = bytes.LastIndexByte(l.buf[:last[0]], '\n') + 1
			}
		}
		if open >= 0 && cut-open > pemHold { // a mention, not a key
			ready.Write(l.buf[:open])
			ready.WriteString("[hidden: private key]\n")
			rest := l.buf[open:]
			rest = rest[bytes.IndexByte(rest, '\n')+1:] // the BEGIN line
			for {
				nl := bytes.IndexByte(rest, '\n')
				if nl < 0 || !pemBody.Match(rest[:nl]) {
					break
				}
				rest = rest[nl+1:]
			}
			l.buf = append(l.buf[:0], rest...)
			continue
		}
		if open >= 0 {
			cut = open
		}
		if len(l.buf) > streamCap && cut < len(l.buf)-streamKeep {
			l.forcedCut(&ready)
			return ready.String()
		}
		ready.Write(l.buf[:cut])
		l.buf = append(l.buf[:0], l.buf[cut:]...)
		return ready.String()
	}
}

// flush returns what is left, at the end of the run.
func (l *lineBuffer) flush() string {
	if l.drop > 0 {
		l.buf = nil
		return ""
	}
	s := string(l.buf)
	l.buf = nil
	return s
}

// forcedCut sends out all but the tail of a held text past streamCap.
func (l *lineBuffer) forcedCut(ready *strings.Builder) {
	if locs := pemBegin.FindAllIndex(l.buf, -1); len(locs) > 0 {
		if last := locs[len(locs)-1]; !pemEnd.Match(l.buf[last[1]:]) {
			before := string(l.buf[:last[0]])
			if l.mask != nil {
				before = l.mask.Redact(before)
			}
			ready.WriteString(before + "[hidden: private key]\n")
			l.buf, l.drop = l.buf[:0], pemHold
			return
		}
	}
	keep := streamKeep
	if l.mask != nil {
		keep = min(max(keep, l.mask.Longest()), streamHold)
	}
	cut := len(l.buf) - keep
	if cut <= 0 {
		return
	}
	if l.mask == nil {
		ready.Write(l.buf[:cut])
	} else {
		cut = l.maskSafeCut(cut)
		ready.WriteString(l.mask.Redact(string(l.buf[:cut])))
	}
	l.buf = append(l.buf[:0], l.buf[cut:]...)
}

// maskSafeCut moves cut back to a place where masking the two sides apart
// gives what masking them together does, so no vault value or pattern
// (password=value) is split there and shown in part. It tries the spaces
// and line ends before cut, then steps back through text without them
// (JSON, base64). The held tail stays unmasked, so a value that goes on in
// the next read is still seen whole. With no safe place behind cut, all
// held text up to the next safe place after it is hidden; with none
// there either, all of it.
func (l *lineBuffer) maskSafeCut(cut int) int {
	s := string(l.buf)
	win := min(max(cutWindow, l.mask.Longest()), streamHold)
	safe := func(c int) bool {
		lo, hi := max(0, c-win), min(len(s), c+win)
		return l.mask.Redact(s[lo:c])+l.mask.Redact(s[c:hi]) == l.mask.Redact(s[lo:hi])
	}
	for c, try := cut, 0; c > 0 && try < 32; try++ {
		if safe(c) {
			return c
		}
		c = strings.LastIndexAny(s[:c-1], " \t\n,\"}") + 1
	}
	step := max(1, win/16)
	for c := cut - step; c > 0 && c > cut-64*step; c -= step {
		if safe(c) {
			return c
		}
	}
	end := len(s)
	// a place closer to the end than the longest value can look safe only
	// because the rest of a value has not arrived yet
	for c := cut + step; c <= len(s)-l.mask.Longest() && c < cut+64*step; c += step {
		if safe(c) {
			end = c
			break
		}
	}
	l.buf = []byte(out.Hidden + s[end:])
	return len(out.Hidden)
}

// dropKey drops held text of a key hidden at a forced cut, through its END
// line or until pemHold bytes are gone, and reports whether the stream
// goes on (false: still dropping, nothing left to show).
func (l *lineBuffer) dropKey() bool {
	if loc := pemEnd.FindIndex(l.buf); loc != nil && loc[0] <= l.drop {
		l.buf = append(l.buf[:0], l.buf[loc[1]:]...)
		l.drop = 0
		return true
	}
	// keep a short tail: an END line may arrive split across two reads
	n := max(0, len(l.buf)-64)
	if n >= l.drop {
		l.buf = append(l.buf[:0], l.buf[l.drop:]...)
		l.drop = 0
		return true
	}
	l.drop -= n
	l.buf = append(l.buf[:0], l.buf[n:]...)
	return false
}

// exitCodes is each server's exit code for the audit log; -1 when the
// command did not run there.
func exitCodes(rs []execHostResult) map[string]int {
	codes := map[string]int{}
	for _, r := range rs {
		codes[r.Host] = -1
		if r.RunResult != nil {
			codes[r.Host] = r.ExitCode
		}
	}
	return codes
}

// runOne is the building block for module commands (svc, docker, pkg ...):
// run a fixed command on a target, honouring policy and dry-run.
func runOne(cl *call, ctx context.Context, name, target, command string, sudo, mutating bool) error {
	o := execOpts{sudo: sudo}
	return runFleet(cl, ctx, name, target, command, nil, o, mutating)
}
