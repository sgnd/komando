package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

func loadState() (*store.State, error) { return store.Load() }

// rmAliases are the other words people type for rm. Every rm command
// accepts them (docs/design/command-standard.md, S-3.1).
var rmAliases = []string{"remove", "delete", "del"}

// groupOnly marks a group of commands (`komando host`): run on its own it
// prints its help or a usage error.
const groupOnly = "komando-group"

// exampleFromTable marks a command whose Example comes from help_examples.go.
const exampleFromTable = "example_from_table"

// applyConventions applies the rules every command shares to c, so a new
// command cannot forget them; the tree runs it on each command it lists
// (listNode, cmdid.go). TestConventions checks the rest.
func applyConventions(c *cobra.Command) {
	if c.Name() == "rm" {
		c.Aliases = rmAliases
	}
	// list and ls are each other's other name (ux.md, section 1)
	if other, ok := map[string]string{"list": "ls", "ls": "list"}[c.Name()]; ok && !slices.Contains(c.Aliases, other) {
		c.Aliases = append(c.Aliases, other)
	}
	if c.Example == "" {
		if ex, ok := examples[c.CommandPath()]; ok {
			c.Example = ex
			if c.Annotations == nil {
				c.Annotations = map[string]string{}
			}
			c.Annotations[exampleFromTable] = "true"
		}
	}
	if n := passthroughFixed(c.Use); n >= 0 && c.Runnable() {
		needDash(c, n) // words for the other program only after -- (args_passthrough.go)
	}
	if c.Long == "" {
		c.Long = details[c.CommandPath()]
	}
	if c.HasParent() && c.HasSubCommands() && c.Run == nil && c.RunE == nil {
		// `komando host lst`: a typo must fail (exit 2) with a suggestion,
		// not print the help and exit 0 as if it had worked
		// the typo fails in Args, which cobra checks before PersistentPreRunE:
		// it opens no store and runs no start check
		c.Args = func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}
			e := unknownCommandErr(callOf(cmd), cmd, args[0], args[1:])
			if e.Suggestion == "" {
				e.Hint = groupHas(cmd)
			}
			return e
		}
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[groupOnly] = "true" // it runs nothing (ssh-gate counts on it)
		c.RunE = func(cmd *cobra.Command, _ []string) error {
			if callOf(cmd).out.Format == "json" {
				// piped: one JSON envelope, never help text (ux.md, section 4)
				return out.Usage("%s needs a command", cmd.CommandPath()).WithHint(groupHas(cmd))
			}
			return cmd.Help()
		}
	}
}

// groupHas is the hint that lists a group's commands.
func groupHas(cmd *cobra.Command) string {
	names := []string{}
	for _, sub := range cmd.Commands() {
		if sub.IsAvailableCommand() {
			names = append(names, sub.Name())
		}
	}
	return "`" + cmd.CommandPath() + "` has: " + strings.Join(names, ", ")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// aliasOf is the annotation that names the command an alias stands for.
const aliasOf = "alias_of"

// alias marks c as the per-area spelling of a shared command (`host list`
// for `list kind:host`), with short as what it does. It keeps working and
// says so in its help, so there is one implementation and one name to
// learn (docs/design/principles.md, section 12).
func alias(c *cobra.Command, shared, short string) *cobra.Command {
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[aliasOf] = strings.Fields(shared)[0]
	// the action in Short, the other spelling in Long's first line (S-6.3)
	c.Short = short
	c.Long = "Same as `komando " + shared + "`."
	c.Example = ""
	return c
}

func dur(flag time.Duration, setting string, def time.Duration) time.Duration {
	if flag > 0 {
		return flag
	}
	if d, err := time.ParseDuration(setting); err == nil && d > 0 {
		return d
	}
	return def
}

func cmdTimeout(cl *call, st *store.State) time.Duration {
	return dur(cl.flags.timeout, st.Settings.DefaultTimeout, 5*time.Minute)
}

func sshOpts(cl *call, st *store.State) sshx.Options {
	p := cl.flags.hostKeyPolicy
	if p == "" {
		p = st.Settings.HostKeyPolicy
	}
	o := sshx.Options{ConnectTimeout: dur(cl.flags.connectTimeout, st.Settings.ConnectTimeout, 15*time.Second), HostKeyPolicy: p}
	o.Dial = gateDialFor(cl, o.ConnectTimeout)
	return o
}

func maxOutput(cl *call, st *store.State) int {
	if cl.flags.maxOutput > 0 {
		return cl.flags.maxOutput
	}
	return st.Settings.MaxOutputBytes
}

func parallelism(cl *call, st *store.State) int {
	if cl.flags.parallel > 0 {
		return cl.flags.parallel
	}
	return st.Settings.Parallel
}

// sayLine writes one message of komando's own on the call's stderr as one line:
// a pipe, a script or an AI agent reads it whole, and a person at a
// terminal sees it wrapped (out.Wrap at the call's width), as errors,
// hints and warnings are. Never put a line break in msg to fit a width.
func sayLine(cl *call, msg string) {
	_, _ = fmt.Fprintln(cl.out.Err, out.Wrap(msg, 0, cl.width()))
}

func toErr(err error) *out.Error {
	if err == nil {
		return nil
	}
	var e *out.Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, store.ErrDryRun) {
		// should not happen: every change previews under --dry-run (S-7.5),
		// and a step that cannot be tried says so in meta.not_simulated; a
		// write that reaches the store in a dry run still changes nothing
		return &out.Error{Code: "DRY_RUN_UNSUPPORTED", Message: err.Error(), Hint: "run it again without --dry-run to make the change", Exit: out.ExitUsage}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &out.Error{Code: "TIMEOUT", Message: err.Error(), Exit: out.ExitTimeout,
			Hint: "give it more time with --timeout (for example --timeout 30m), or run long work in a session: `komando host ssh exec TARGET -- COMMAND` returns after --wait and goes on there"}
	}
	if errors.Is(err, context.Canceled) {
		return term.Interrupted()
	}
	if e := store.PolicyErr(err); e != nil {
		return e // a step of sshx or the vault found it, not a load
	}
	switch {
	case errors.Is(err, vault.ErrLocked):
		return &out.Error{Code: "VAULT_LOCKED", Message: err.Error(), Exit: out.ExitError,
			Hint: "a person runs it in a terminal no AI agent uses, with KOMANDO_VAULT_PASS set only there (not in a shell profile, which every shell reads, an agent's too); an AI agent asks the user to run it and never asks for the passphrase"}
	case errors.Is(err, vault.ErrKey):
		return &out.Error{Code: "VAULT_KEY", Message: err.Error(), Exit: out.ExitError,
			Hint: "restore ~/.komando/store.key from a backup, or move the key back with `komando config vault keychain` on the computer whose keychain holds it; `komando doctor` checks the vault"}
	case errors.Is(err, vault.ErrNotFound):
		return &out.Error{Code: "SECRET_NOT_FOUND", Message: err.Error(), Exit: out.ExitNotFound,
			Hint: "check the name with `komando credential list`; a person stores a missing one with `komando credential password add NAME`"}
	case errors.Is(err, vault.ErrDecrypt):
		return &out.Error{Code: "VAULT_DECRYPT", Message: err.Error() + "; nothing was lost", Exit: out.ExitError,
			Hint: "KOMANDO_VAULT_PASS is not the passphrase this vault was saved with: set the right one (`komando doctor` says which vault mode is in use)"}
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return fileError(err)
	}
	return &out.Error{Code: "REMOTE_ERROR", Message: err.Error(), Exit: out.ExitError,
		Hint: "run it again with -o json for the details; `komando doctor` checks this computer's setup"}
}

// fileError is localFileErr's words as a FILE_ERROR (the exit is not "not
// found" here); its refusal of a private key's text keeps its own code.
func fileError(err error) *out.Error {
	e := localFileErr("", err, "")
	if e.Code == "SECRET_IN_ARGS" {
		return e
	}
	return out.Errf(out.ExitError, "FILE_ERROR", e.Hint, "%s", e.Message)
}

// localFileErr says in plain words why a file on this computer cannot be
// used, instead of Go's "open X: no such file or directory". hint, when
// given, replaces the default next step.
func localFileErr(code string, err error, hint string) *out.Error {
	if isSensitive(err) {
		return toErr(err) // komando refused to read it (guardLocalRead): say so as it is
	}
	path, why := "the file", err.Error()
	var pe *os.PathError
	if errors.As(err, &pe) {
		path, why = pe.Path, pe.Err.Error()
	}
	if e := keyTextAsPath(path + " " + why); e != nil {
		return e
	}
	var msg, next string
	switch {
	case errors.Is(err, os.ErrNotExist):
		msg = path + " does not exist on this computer"
		next = "check the path; a relative path starts in the folder you run komando from"
	case errors.Is(err, os.ErrPermission):
		msg = "no permission to read " + path + " on this computer"
		next = "check the file's owner and permissions: ls -l " + path
	default:
		msg = "cannot read " + path + ": " + why
		next = "check that " + path + " is a readable file"
	}
	if hint == "" {
		hint = next
	}
	return &out.Error{Code: code, Message: msg, Hint: hint, Exit: out.ExitNotFound}
}

type outcome struct {
	Host  *store.Host
	Value any
	Err   error
}

// fanout dials each host (parallel, bounded) and runs fn on it. A Windows
// server is dialed only for a command that allowed it (allowWindows).
func fanout(cl *call, ctx context.Context, st *store.State, hosts []*store.Host, fn func(ctx context.Context, c *sshx.Client) (any, error)) []outcome {
	res := make([]outcome, len(hosts))
	sem := make(chan struct{}, max(1, parallelism(cl, st)))
	var wg sync.WaitGroup
	opts := sshOpts(cl, st)
	opts.WinRM = windowsAllowed(ctx) // the command runs only PowerShell there
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h *store.Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res[i].Host = h
			if err := refuseWindows(ctx, h); err != nil {
				res[i].Err = err
				return
			}
			c, err := sshx.Dial(ctx, st, h, opts)
			if err != nil {
				res[i].Err = err
				return
			}
			defer c.Close()
			res[i].Value, res[i].Err = fn(ctx, c)
		}(i, h)
	}
	wg.Wait()
	return res
}

func withClient(cl *call, ctx context.Context, st *store.State, h *store.Host, fn func(c *sshx.Client) error) error {
	if err := refuseWindows(ctx, h); err != nil {
		return err
	}
	o := sshOpts(cl, st)
	o.WinRM = windowsAllowed(ctx)
	c, err := sshx.Dial(ctx, st, h, o)
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

// Guard enforces the safety policy before anything mutating runs.
func Guard(cl *call, st *store.State, hosts []*store.Host, command string, mutating bool) error {
	names := hostNames(hosts)
	var prot []string
	if mutating {
		for _, h := range hosts {
			if protectedHost(st, h) {
				prot = append(prot, h.Name)
			}
		}
	}
	if err := refuseEncodedSecret(command); err != nil {
		return err
	}
	if command != "" {
		hits := withoutRulesOff(st, hosts, policy.Check(command, st.Settings.ExtraDenyPattern))
		ids := make([]string, len(hits))
		reasons := make([]string, len(hits))
		at := make([]string, len(hits)) // the reasons with the line; the window shows the script itself, numbered
		for i, h := range hits {
			ids[i], reasons[i] = h.ID, h.Reason
			at[i] = h.Reason + ruleLine(command, h.ID, st.Settings.ExtraDenyPattern)
		}
		if command == cl.pinnedCompose {
			// rated before the line was built; "-" is those bytes (C121)
		} else if why := execComposeReason(cl, st, hosts, command); why != "" {
			ids, reasons, at = append(ids, "compose-file"), append(reasons, why), append(at, why)
		}
		// one window for both stops: it names the protected servers too
		if len(ids) > 0 && !cl.dangerAndYesOK(protWhy(prot), cl.withWordsNote(fmt.Sprintf("[%s] %s", strings.Join(ids, ","), strings.Join(reasons, "; ")), targetsWhy(st, hosts))...) && !confirmDangerousOn(cl, names, prot, strings.Join(at, "; ")) {
			// a dry run goes on to the protection check, so meta.would_need names both flags
			if err := cl.policyStop(approvalErr(cl, "POLICY_BLOCKED",
				fmt.Sprintf("the command matches destructive rules [%s]: %s", strings.Join(ids, ","), strings.Join(at, "; ")), protNeed(prot)...).Say(dangerSay(at), dangerHint)); err != nil {
				return err
			}
		}
	}
	if len(prot) > 0 && !cl.yesOK(cl.withWordsNote(protWhy(prot), targetsWhy(st, hosts))...) && !confirmProtected(cl, prot) {
		return cl.policyStop(approvalErr(cl, "PROTECTED_TARGET",
			fmt.Sprintf("this changes protected %s: %s", nouns(len(prot), "server"), strings.Join(prot, ", "))).Say(protectedSay(prot, "server"), protectedHint))
	}
	return nil
}

// withWordsNote is why with exec's note on its words (wordsNote) after
// it, for the approval window: it says what the terminal says.
func (cl *call) withWordsNote(why ...string) []string {
	if cl.wordsNote != "" {
		why = append(why, cl.wordsNote)
	}
	return why
}

// targetsWhy names the hosts a command runs on, for the approval window.
func targetsWhy(st *store.State, hosts []*store.Host) string {
	if len(hosts) == 0 {
		return ""
	}
	names := make([]string, 0, len(hosts))
	for i, h := range hosts {
		if i == 20 {
			names = append(names, fmt.Sprintf("and %d more", len(hosts)-i))
			break
		}
		n := h.Name
		if protectedHost(st, h) {
			n += protectedMark
		}
		names = append(names, n)
	}
	return "it runs on " + strings.Join(names, ", ")
}

func connsWhy(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return "it runs on " + strings.Join(names, ", ")
}

// sameHostName compares host names the way DNS does: case does not matter,
// and "db.example." (the fully qualified form) is "db.example".
func sameHostName(a, b string) bool {
	return normHost(a) == normHost(b)
}

// sameServer: the same name, or names (and addresses) that lead to the same
// IP address on this computer, so "db.internal" is the protected "10.0.0.5".
// A name this computer cannot look up (one only a jump host knows) is
// compared by its text only.
func sameServer(a, b string) bool {
	if sameHostName(a, b) {
		return true
	}
	ia, ib := cachedIPs(a), cachedIPs(b)
	for _, x := range ia {
		for _, y := range ib {
			if x == y {
				return true
			}
		}
	}
	return false
}

var dnsCache sync.Map // normalised name -> []string

// cachedIPs is inventory.LookupIPs (2s at most) once per name per command.
func cachedIPs(host string) []string {
	h := normHost(host)
	if v, ok := dnsCache.Load(h); ok {
		return v.([]string)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips := inventory.LookupIPs(ctx, h)
	dnsCache.Store(h, ips)
	return ips
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// sameConnServer compares two conn keys ("family host:port") whose host
// names differ but may lead to the same address.
func sameConnServer(a, b string) bool {
	fa, aa, ok1 := strings.Cut(a, " ")
	fb, ab, ok2 := strings.Cut(b, " ")
	if !ok1 || !ok2 || fa != fb || fa == "file" || fa == "bucket" {
		return false
	}
	ha, pa, err1 := net.SplitHostPort(aa)
	hb, pb, err2 := net.SplitHostPort(ab)
	return err1 == nil && err2 == nil && pa == pb && sameServer(ha, hb)
}

// normHostPort is host:port with the host normalised.
func normHostPort(addr string) string {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return normHost(addr)
	}
	return net.JoinHostPort(normHost(h), p)
}

// protectedConn is protectedHost for conns: a conn pointing at the same
// server, file or bucket as a protected conn is protected too.
func protectedConn(st *store.State, c *store.Conn) bool {
	if c.Protected {
		return true
	}
	if st == nil {
		return false
	}
	conns, hosts := connProtectors(st, c, true)
	return len(conns)+len(hosts) > 0
}

// connProtectors names what makes c protected besides its own mark, by
// protectedConn's rule: the protected conns at the same file, bucket or
// server (by name or IP, sameConnServer), and for an sftp:// conn what
// protects its SSH server (hostProtectors). With first it stops at the
// first one.
func connProtectors(st *store.State, c *store.Conn, first bool) (conns, hosts []string) {
	key := func(c *store.Conn) string {
		t, err := driver.Parse(c.URL)
		if err != nil {
			return ""
		}
		switch {
		case t.Kind.File:
			return "file " + t.Path
		case t.Bucket != "":
			return "bucket " + normHostPort(t.Address) + "/" + t.Bucket
		}
		return t.Kind.Family + " " + normHostPort(t.Address)
	}
	if k := key(c); k != "" {
		for _, o := range st.SortedConns() {
			if !o.Protected {
				continue
			}
			if ko := key(o); ko == k || sameConnServer(ko, k) {
				if conns = append(conns, o.Name); first {
					return conns, nil
				}
			}
		}
	}
	// an SFTP conn is an SSH server: protected when a protected host is it
	if h := sftpHost(c); h != nil {
		hs, cs := hostProtectors(st, h, first)
		hosts = hs
		for _, n := range cs {
			if n != c.Name && !slices.Contains(conns, n) {
				conns = append(conns, n)
			}
		}
	}
	return conns, hosts
}

// sftpHost is the SSH host an sftp:// conn points at, or nil for other kinds.
func sftpHost(c *store.Conn) *store.Host {
	t, err := driver.Parse(c.URL)
	if err != nil || t.Kind.Name != "sftp" {
		return nil
	}
	hostname, port, _ := net.SplitHostPort(t.Address)
	p, _ := strconv.Atoi(port)
	return &store.Host{Name: c.Name, Address: hostname, Port: p, User: t.User, PasswordRef: c.PasswordRef, Via: c.Via}
}

// interactive is true when a person sits at the call's terminal (stdin
// and stderr are one) and no AI agent or CI job makes the call. Agents and
// scripts never are, so they still need --yes and --allow-dangerous
// (docs/design/principles.md, section 7).
func (cl *call) interactive() bool { return cl.terminal && !cl.isAgent() && !ciRun(cl) }

// ask prints question on stderr and reads one line from the terminal.
// Ctrl-C or Ctrl-D gives an empty answer, which every question takes as no.
func ask(cl *call, question string) string {
	line, _ := readAnswer(cl, question, false)
	return strings.TrimSpace(line)
}

// confirmYes asks a [y/N] question at the terminal. The answer covers this
// question only; it does not turn on --yes for later checks. A yes to the
// very same question earlier in this command answers it again without
// asking: a command asks before the store's lock and checks again inside
// it (storeUpdate); the question names the targets, so a changed target
// set is a new question and is asked.
func confirmYes(cl *call, question string) bool {
	if cl.dryRun() || !cl.interactive() {
		return false
	}
	if slices.Contains(cl.ttyYes, question) {
		return true
	}
	a := strings.ToLower(ask(cl, question+" [y/N] "))
	ok := a == "y" || a == "yes"
	cl.sess.SaidNo(!ok)
	if ok {
		ttyYes(cl, question)
	}
	return ok
}

// guardSafety: changes that weaken komando's own safety checks (no audit
// log, no host key check, fewer deny rules) need --yes, so an agent cannot
// switch them off by itself.
func guardSafety(cl *call, what string) error {
	if cl.sess.SafetyApproved(what) { // asked already in this command (before the state was locked)
		return nil
	}
	if cl.yesOKFor(what) || confirmYes(cl, "This turns off a komando safety check: "+what+". Continue?") {
		cl.sess.ApproveSafety(what)
		return nil
	}
	return cl.policyStop(approvalErr(cl, "SAFETY_SETTING", what+" weakens komando's safety checks").
		Say(what+" turns off one of komando's safety checks, so komando asks first", "Run it again in a terminal to answer the question, or add --yes in a script if you are sure."))
}

// guardProtection stops a way around protection: removing a protected
// target from the inventory, or turning its protection off, would let the
// next command skip --yes, so it needs --yes itself. kind is host or conn.
func guardProtection(cl *call, kind, action string, names []string) error {
	return guardProtectionWhy(cl, kind, action, names, "")
}

// guardProtectionWhy is guardProtection that says more in the approval
// window (why), e.g. every server a command of several changes.
func guardProtectionWhy(cl *call, kind, action string, names []string, why string) error {
	if len(names) == 0 {
		return nil
	}
	asked := func() bool { return confirmProtected(cl, names) }
	word := map[string]string{"vpn": "VPN"}[kind]
	if word == "" {
		word = kind
	}
	if why == "" {
		why = fmt.Sprintf("%s protected %s: %s", action, nouns(len(names), word), strings.Join(names, ", "))
	} else {
		asked = func() bool { return confirmYes(cl, why+". Continue?") }
	}
	if cl.yesOK(why) || asked() {
		return nil
	}
	return cl.policyStop(approvalErr(cl, "PROTECTED_TARGET", fmt.Sprintf("%s protected %s: %s", action, nouns(len(names), word), strings.Join(names, ", "))))
}

func hostNames(hs []*store.Host) []string {
	n := make([]string, len(hs))
	for i, h := range hs {
		n[i] = h.Name
	}
	return n
}

// actor is the name the audit log gives whoever runs komando: KOMANDO_ACTOR,
// else USER, else the computer account. For an AI agent it is a label
// (actor_claimed), not proof.
func actor(cl *call) string { return cl.caller().Actor }

// countOf writes "1 server", "2 servers": people read words, not "server(s)".
func countOf(n int, noun string) string {
	return strconv.Itoa(n) + " " + nouns(n, noun)
}

// nouns is noun for one and its plural for any other number.
func nouns(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}

// failedOf says how many failed: "all 3 failed", "both failed", "1 of 3 failed".
func failedOf(failed, total int) string {
	switch {
	case failed == total && total == 2:
		return "both failed"
	case failed == total && total > 2:
		return fmt.Sprintf("all %d failed", total)
	}
	return fmt.Sprintf("%d of %d failed", failed, total)
}

// fleetSummary is attached to every multi-host result.
type fleetSummary struct {
	Total       int      `json:"total"`
	OK          int      `json:"ok"`
	Failed      int      `json:"failed"`
	FailedHosts []string `json:"failed_hosts,omitempty"`
}

// soleError is the error of a fan-out to one server (nil otherwise): what
// finish reports for a one-server result.
func soleError(res []outcome) *out.Error {
	if len(res) != 1 || res[0].Err == nil {
		return nil
	}
	return toErr(res[0].Err)
}

// finish prints a multi-host result and converts failures into an exit
// code. With one server, the result's error is that server's own (one).
func finish(cl *call, command string, data any, sum fleetSummary, worstExit int, one *out.Error) error {
	var soft *out.Error
	if sum.Failed > 0 {
		soft = &out.Error{Code: "PARTIAL_FAILURE", Message: failedOf(sum.Failed, sum.Total) + ": " + strings.Join(sum.FailedHosts, ", "),
			Hint: "each server's result has its own exit code and error output (data.results in -o json)", Exit: worstExit}
		if sum.Total == 1 && one != nil {
			soft.Code, soft.Message, soft.Hint, soft.Exit = one.Code, withHost(sum.FailedHosts[0], one.Message), one.Hint, one.Exit
		}
	}
	cl.out.Print(command, data, soft)
	if soft != nil {
		return exitCode(worstExit)
	}
	return nil
}

func worse(a, b int) int {
	rank := func(x int) int {
		switch x {
		case out.ExitConnect:
			return 5
		case out.ExitTimeout:
			return 4
		case out.ExitRemote:
			return 3
		case 0:
			return 0
		}
		return 2
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func parseKV(pairs []string) (map[string]string, error) {
	m := map[string]string{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return nil, out.Usage("expected KEY=VALUE, got %q", p)
		}
		m[k] = v
	}
	return m, nil
}

// parseEnv is parseKV for environment variables: keys must be shell names,
// because they are exported on the remote side unquoted.
func parseEnv(pairs []string) (map[string]string, error) {
	m, err := parseKV(pairs)
	if err != nil {
		return nil, err
	}
	return m, checkEnvGiven(m)
}

func parseDur(s string) (time.Duration, error) { return time.ParseDuration(s) }

func checkRegex(s string) error {
	_, err := regexp.Compile(s)
	return err
}

// oneOf says whether v is one of in.
func oneOf(v string, in ...string) bool { return slices.Contains(in, v) }

// argQ quotes s for a shell only when it needs it, so a plain path reads plainly.
func argQ(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+:@=,%") == "" {
		return s
	}
	return sshx.Q(s)
}
