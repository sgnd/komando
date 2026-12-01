// Package cli wires every komando command. Design rules:
//   - piped or agent output is exactly one JSON envelope (or NDJSON when
//     streaming); a terminal gets text
//   - an AI agent is never prompted, and missing input is an error with a
//     hint; a person at a terminal can be asked
//   - exit codes are stable (see internal/out)
//   - destructive actions require explicit flags; changes are audited,
//     except `update` run as root
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/tmpclean"
	"github.com/sgnd/komando/internal/vault"
	"github.com/sgnd/komando/internal/version"
)

func init() {
	runExecute = execute
	commandTree = func(line []string) *cobra.Command { return newRootFor(treeCall(), line) }
}

type globalFlags struct {
	output         string
	pretty         bool
	timeout        time.Duration
	connectTimeout time.Duration
	parallel       int
	hostKeyPolicy  string
	maxOutput      int
	// table is csv or tsv: -o csv or -o tsv on a command that prints rows
	// (annotation tableOutput); everything else then prints as text
	table string
}

// tableOutput marks a command that takes -o csv and -o tsv.
const tableOutput = "table_output"

// pickTableOutput fills an empty -o from $KOMANDO_OUTPUT, and turns -o
// csv or -o tsv into g.table on a command that prints rows; everything
// else then prints as text, so errors and notes go to stderr and stdout
// has only rows.
func pickTableOutput(cmd *cobra.Command) error {
	cl := callOf(cmd)
	if cl.flags.output == "" {
		cl.flags.output = cl.getenv("KOMANDO_OUTPUT")
	}
	cl.flags.table = ""
	if (cl.flags.output == "csv" || cl.flags.output == "tsv") && cmd.Flags().Changed("output") {
		if cmd.Annotations[tableOutput] == "" {
			return out.Usage("-o %s works with database KIND query only; here use -o json or -o text", cl.flags.output)
		}
		cl.flags.table, cl.flags.output = cl.flags.output, "text"
	}
	return nil
}

// exitCode signals that the command already printed its envelope and only
// the process exit code must still be propagated.
type exitCode int

func (e exitCode) Error() string { return "exit " + strconv.Itoa(int(e)) }

// execute runs one command with these arguments in cl: its envelope or
// text, and its exit code. call.go reaches it through runExecute.
func execute(cl *call, ctx context.Context, args []string) int {
	// the hooks of the lower packages answer for this call from its first
	// step (call_hooks.go): the store and the vault may open in any of
	// them, and an agent's call must count there before they do
	cl.enter()
	defer cl.leave()
	// errors raised before flag parsing still need the right format; the
	// command before in this call does not choose it
	if agent, ok := guardHookArgs(args); ok {
		return runGuardHook(cl, agent)
	}
	cl.out.Format = "json"
	if f, ok := outputFormat(cl, cl.getenv("KOMANDO_OUTPUT")); ok {
		cl.out.Format = f
	}
	// komando alone at a terminal may pick a command from the menu (prompter_screen.go)
	if built, err := interactiveStart(cl, args); err != nil {
		return fillStop(cl, err)
	} else if built != nil {
		args = built
	}
	// a person at a terminal who left something out is asked for it first
	// (prompter_fill.go); everyone else gets args as they are
	filled, err := promptFill(cl, args)
	if err != nil {
		return fillStop(cl, err)
	}
	if !slices.Equal(filled, args) {
		args = filled
		cl.args = append([]string{cl.args[0]}, filled...) // what the audit and the approval window name
	}
	// Ctrl-C stops the command only once the questions are answered: one
	// at a question (or at a preview it offers) stops just that
	if cl.signals != nil {
		var cancel context.CancelFunc
		ctx, cancel = cl.signals(ctx)
		defer cancel()
	}
	if ctx.Err() != nil { // stopped while the questions were asked
		return cl.out.Fail("komando", promptStopped(ctx.Err()))
	}
	root := newRootFor(cl, args)
	root.SetArgs(args)
	cmd, err := root.ExecuteContextC(withCall(ctx, cl))
	if err == nil {
		carryMetaSeal(cl)
		promptNext(cl)
		return 0
	}
	var ec exitCode
	if errors.As(err, &ec) {
		return int(ec)
	}
	name := "komando"
	if cmd != nil {
		name = envelopeName(cmd)
	}
	// argument and flag errors come before PersistentPreRunE, which applies
	// -o; apply it here so `-o text` (or a terminal) gets text for them too
	if f, ok := outputFormat(cl, outputFlag(cl)); ok {
		cl.out.Format = f
	}
	var oe *out.Error
	if errors.Is(err, store.ErrDryRun) {
		err = toErr(err)
	}
	if !errors.As(err, &oe) && isUsageErr(err) {
		err = usageErr(cl, cmd, err)
	}
	if errors.As(err, &oe) {
		if oe.Code == "USAGE" && oe.Hint == out.UsageHint && cmd != nil && cmd.HasParent() {
			oe.Hint = commandHint(cmd)
		}
		approvalHint(cl, oe)
		cancelled(cl, oe)
		auditBlocked(cl, cmd, oe)
		if cmd != nil {
			fillHint(oe, firstArg(cmd))
		}
		if cmd != nil && cl.out.Format == "text" {
			notFoundSay(cl, oe, cmd)
		}
		cancelled(cl, oe)
	}
	if cmd != nil && streamsToStdout(cl, cmd) {
		cl.out.W = cl.out.Stderr() // stdout is the file's: what komando says goes to stderr
	}
	if !cl.preRan {
		hideBeforeStart(cl, cmd)
	}
	return cl.out.Fail(name, err)
}

// cancelled words a stop the person answered no to at the terminal: it was
// cancelled, and nothing was changed unless the command already saved
// something before the question.
func cancelled(cl *call, oe *out.Error) {
	if !cl.sess.PersonSaidNo() || oe.Exit != out.ExitPolicy {
		return
	}
	oe.Message = "cancelled: " + oe.Message + "; nothing was changed"
	oe.Hint = "run it again to be asked again"
	if cl.wroteBefore() {
		oe.Message = strings.TrimSuffix(oe.Message, "; nothing was changed") + "; what this command saved before the question stays"
		return
	}
	oe.Cancel(cancelledText(cl)) // text mode: the person's own choice, not an error
}

// firstArg is the first argument cmd was given (its TARGET or CONN), or "".
func firstArg(cmd *cobra.Command) string {
	if a := cmd.Flags().Args(); len(a) > 0 {
		return a[0]
	}
	return ""
}

// topCommand is the command family cmd belongs to ("db" for database
// postgres query).
func topCommand(cmd *cobra.Command) string {
	for cmd.HasParent() && cmd.Parent().HasParent() {
		cmd = cmd.Parent()
	}
	if slices.Contains(movedTypes, cmd.Name()) {
		return familyOfType(cmd.Name())
	}
	return cmd.Name()
}

// outputFlag is -o/--output as given, also when flag parsing stopped early
// (an unknown flag), else KOMANDO_OUTPUT or auto.
func outputFlag(cl *call) string {
	args := cl.args[1:]
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--output") && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(a, "--output="):
			return strings.TrimPrefix(a, "--output=")
		case strings.HasPrefix(a, "-o") && len(a) > 2:
			return strings.TrimPrefix(a[2:], "=")
		}
	}
	if v := cl.getenv("KOMANDO_OUTPUT"); v != "" {
		return v
	}
	return "auto"
}

// storesLater is row C624: outside secret stores come after v0.18.0 as
// `credential store` (C332); the noun and --store and --item say so.
func storesLater() *out.Error {
	e := out.Usage("outside stores are not in this version; they come as credential store")
	e.Hint = "save the value in komando: `komando credential password add NAME`"
	return e
}

// usageErr turns cobra's argument errors ("accepts 2 arg(s), received 1")
// into what people know from other tools: what is wrong and the usage line.
func usageErr(cl *call, cmd *cobra.Command, err error) error {
	m := err.Error()
	if cmd == nil {
		return out.Usage("%s", m)
	}
	e := out.Usage("%s", m)
	e.Hint = "see `" + cmd.CommandPath() + " --help`"
	// cobra writes "unknown command \"exce\" for \"komando\"\n\nDid you mean
	// this?\n\texec\n": one line, the suggestion in the message, a hint
	// that points at the command meant
	if name, ok := quotedAfter(m, "unknown command "); ok && !cmd.HasSubCommands() && cmd.HasParent() {
		// cobra.NoArgs says "unknown command" too, but a leaf has no
		// commands to list: say it takes no arguments, and where it
		// filters with --target, how to give one
		e.Message = fmt.Sprintf("%s takes no arguments (got %q)", cmd.CommandPath(), name)
		e.Hint = commandHint(cmd)
		if cmd.Flags().Lookup("target") != nil {
			e.Hint = "pick targets with --target: " + cmd.CommandPath() + " --target " + name
		}
		return e
	} else if ok {
		if name == "store" && cmd.CommandPath() == "komando credential" {
			return storesLater()
		}
		if name == "add" && !cmd.HasParent() {
			e.Message = fmt.Sprintf("unknown command %q", name)
			e.Hint = "add a server with `komando host ssh add`, a database with `komando database postgres add` (or mysql, sqlite ...) or a VPN with `komando vpn KIND add`; typed alone at a terminal, each one asks step by step"
			return e
		}
		var rest []string
		if i := slices.Index(cl.args, name); i > 0 {
			rest = cl.args[i+1:]
		}
		return unknownCommandErr(cl, cmd, name, rest)
	}
	// a flag value's own message and hint (flagHint), without pflag's
	// "invalid argument ... for ... flag:" around it
	if strings.HasPrefix(m, "invalid argument ") {
		if head, own, ok := strings.Cut(m, " flag: "); ok {
			name := head[strings.LastIndex(head, " ")+1:] // "--warn" or "-n, --namespace"
			name = strings.Trim(name, `"`)
			if len(name) == 3 { // a one-letter flag (cluster -n): its short spelling
				name = name[1:]
			}
			msg, hint, hinted := strings.Cut(own, flagHintSep)
			e.Message = name + ": " + msg
			switch {
			case hinted:
				e.Hint = hint
			case exampleWith(cmd, name) != "":
				e.Hint = "for example: " + exampleWith(cmd, name)
			}
			return e
		}
	}
	if rest, ok := strings.CutPrefix(m, "unknown shorthand flag: '"); ok && len(rest) > 1 {
		_, word, _ := strings.Cut(rest, " in ")
		if s := shorthandSuggest(cmd, rest[:1], strings.TrimSpace(word)); s != "" {
			e.Message += "; " + s
		}
		return e
	}
	if flag, ok := strings.CutPrefix(m, "unknown flag: "); ok {
		if n, _, _ := strings.Cut(strings.TrimLeft(flag, "-"), "="); (n == "store" || n == "item") && strings.HasPrefix(cmd.CommandPath(), "komando credential ") {
			return storesLater()
		}
		if s := closestFlag(cmd, strings.TrimLeft(flag, "-")); s != "" {
			e.Message += "; did you mean --" + s + "?"
			// a safety override is never handed out as a line to run
			if name, _, _ := strings.Cut(flag, "="); !slices.Contains(safetyOverrides, s) {
				suggest(cl, e, name, "--"+s)
			}
		}
		return e
	}
	for _, p := range []string{"accepts ", "requires at least", "requires at most", "received"} {
		if strings.Contains(m, p) {
			what := "too many arguments"
			if n := argCounts.FindStringSubmatch(m); n != nil {
				if want, _ := strconv.Atoi(n[1]); n[2] != "" {
					if got, _ := strconv.Atoi(n[2]); got < want {
						what = "missing arguments"
					}
				}
			}
			if strings.Contains(m, "requires at least") || strings.Contains(m, "received 0") {
				what = "missing arguments"
			}
			e.Message = what + "; usage: " + strings.TrimSuffix(cmd.UseLine(), " [flags]")
			if ex := firstExample(cmd); ex != "" {
				e.Hint = "for example: " + ex
			}
			break
		}
	}
	return e
}

// argCounts reads "accepts 2 arg(s), received 1" and "accepts between 1 and
// 2 arg(s), received 0": the smallest count wanted, and the count given.
var argCounts = regexp.MustCompile(`accepts (?:between )?(\d+).*received (\d+)`)

// commandHint is the hint for a usage error that came without one: the
// command's own help, and its first example when it has one.
func commandHint(cmd *cobra.Command) string {
	h := "see `" + cmd.CommandPath() + " --help`"
	if ex := firstExample(cmd); ex != "" {
		h = "for example: " + ex + " (more in `" + cmd.CommandPath() + " --help`)"
	}
	return h
}

// quotedAfter reads the first quoted word after prefix in m.
func quotedAfter(m, prefix string) (string, bool) {
	_, rest, ok := strings.Cut(m, prefix)
	if !ok {
		return "", false
	}
	line, _, _ := strings.Cut(rest, "\n")
	before, _, _ := strings.Cut(line, " for ")
	s, err := strconv.Unquote(before)
	return s, err == nil
}

func isUsageErr(err error) bool {
	m := err.Error()
	for _, s := range []string{"unknown flag", "unknown command", "accepts ", "requires at least", "required flag", "invalid argument", "flag needs an argument", "unknown shorthand"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// envelopeName is the command an error envelope names: an alias such as
// `vpn test` prints the command it stands for, as its result does.
func envelopeName(c *cobra.Command) string {
	if n := c.Annotations[aliasOf]; n != "" {
		return n
	}
	return commandName(c)
}

// commandName is c's ID (cmdid.go): what the envelopes, the audit log and
// every table keyed by command use.
func commandName(c *cobra.Command) string { return cmdID(c) }

// vaultValues returns every vault secret by name, so output can hide them
// (a remote .env, a log line). A vault that cannot be opened hides nothing.
func vaultValues() map[string]string {
	list, err := vault.List()
	if err != nil {
		return nil
	}
	m := make(map[string]string, len(list))
	for _, i := range list {
		if v, err := vault.Get(i.Name); err == nil {
			m[i.Name] = v
		}
	}
	return m
}

// localReads change nothing anywhere, so they run even when the store
// cannot be written; that is how a person finds out what is wrong.
var localReads = map[string]bool{
	"version": true, "completion": true, "schema": true, "guide": true, "doctor": true,
	"audit": true, "list": true, "config.show": true, "policy.list": true, "policy.check": true, "policy.show": true,
	"host.show": true, "vpn.show": true, "key.list": true,
	"key.show": true, "secret.list": true, "group.list": true, "recipe.list": true, "vpn.status": true,
	"tunnel.list": true, "status": true,
	"host.list": true, "vpn.list": true, "secret.show": true,
}

// checkStoreWritable refuses to run a command that may change something
// when the store (which holds the audit log) cannot be written: changes
// must not happen without a record (docs/design/principles.md, section 7).
func checkStoreWritable(cmd *cobra.Command) error {
	cl := callOf(cmd)
	name := commandName(cmd)
	top, _, _ := strings.Cut(name, ".")
	if cl.dryRun() || backgroundCmd(cmd) || name == "komando" || localReads[name] || localReads[top] || leavesHomeNow(cmd) || top == "completion" || name == "secret.passphrase" { // it opens the store with the passphrase a person types
		return nil
	}
	err := store.CheckWritable()
	var oe *out.Error
	if err == nil || errors.As(err, &oe) {
		return err
	}
	return out.Errf(out.ExitError, "AUDIT_UNAVAILABLE", "fix the file or folder permissions (`komando doctor` checks them)",
		"the store, which keeps the audit log, cannot be written: %v; nothing was run", err)
}

// leavesHome are commands that, run as root, never touch ~/.komando:
// `update` replaces only the komando program, often as root (sudo komando
// update, where HOME may still be the person's), and root must not leave
// files in a person's ~/.komando that they can no longer change. So no
// audit check, no VPN clean-up and no vault (for hiding secret values in
// the output) for them then. Run as anyone else they are audited as usual.
var leavesHome = map[string]bool{"update": true}

func leavesHomeNow(cmd *cobra.Command) bool { return leavesHome[commandName(cmd)] && asRoot() }

// startChecks are the last steps before every command: the data folder
// (guardHome), closing idle VPNs and
// --host-key-policy (checkHostKeyFlag). The audit log needs no check: the store refuses a
// change it cannot record.
// startMask: AI agents see passwords, keys and tokens as [hidden]; people
// and scripts see what the server sent (vault values are hidden for all).
// `credential password show --reveal` and `credential key show --reveal` are for people only
// (credential_reveal.go): an agent is never asked and always sees [hidden]. A
// dry run never approves --reveal.
func startMask(cl *call, cmd *cobra.Command) {
	cl.out.Mask = cl.isAgent() && (revealNever[commandName(cmd)] || cl.dryRun() || !cl.revealOK())
	startPersonal(cmd)
	if cl.out.Mask && cl.dryRun() && cl.reveal() {
		cl.out.WouldBlock(out.Errf(out.ExitPolicy, "REVEAL_NEEDS_PERSON", "values stay [hidden] in a dry run; run it without --dry-run to ask the user in a window on their screen",
			"--reveal needs the user's yes"))
	}
}

func startChecks(cmd *cobra.Command) error {
	cl := callOf(cmd)
	if cmd.Name() != "serve" && !leavesHomeNow(cmd) && !cl.dryRun() {
		netx.ReapIdle() // close VPN sessions nobody used for vpn_idle
	}
	if err := checkHostKeyFlag(cl); err != nil {
		return err
	}
	return checkStoreWritable(cmd)
}

// newRoot is the command tree of cl with every command prepared: what
// `komando schema`, the help tests and the goldens read.
func newRoot(cl *call) *cobra.Command {
	root := treeOf(cl)
	openAll(root)
	return root
}

// newRootFor is the command tree of cl for one line: every command is in
// it, and the commands the line runs through are prepared (openPath). A
// run, the guard, the ssh gate and the questions build this one, so a
// start does not grow with the commands it does not reach.
func newRootFor(cl *call, line []string) *cobra.Command {
	root := treeOf(cl)
	openPath(root, line)
	return root
}

// treeOf is every command of cl, none prepared yet: its flags are cl's,
// and every command in it runs in cl (callOf). What the last command in cl
// recorded is forgotten.
func treeOf(cl *call) *cobra.Command {
	cl.forgetLastCommand()
	root := &cobra.Command{
		Use:           "komando",
		Short:         "One safe CLI for servers, databases, caches, storage, clusters",
		Long:          rootLong,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version.Version,
		RunE:          printFirstSteps,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			cl.preRan = true
			dropHelpCommand(cmd) // for the shell's completion request
			if err := notPrepared(cmd); err != nil {
				return err
			}
			cmd.SetContext(withCall(cmd.Context(), cl))
			cl.begin(cmd) // the gate and the answers are this command's only
			if err := pickTableOutput(cmd); err != nil {
				return err
			}
			f, ok := outputFormat(cl, cl.flags.output)
			if !ok {
				if !cmd.Flags().Changed("output") && cl.getenv("KOMANDO_OUTPUT") != "" {
					return out.Usage("KOMANDO_OUTPUT=%s: it takes auto, json or text", cl.getenv("KOMANDO_OUTPUT"))
				}
				return out.Usage("--output takes auto, json or text (database KIND query also takes csv and tsv)")
			}
			switch {
			case cl.flags.parallel < 0:
				return out.Usage("-P/--parallel takes 1 or more (0 means the setting, default 10)")
			case cl.flags.timeout < 0, cl.flags.connectTimeout < 0:
				return out.Usage("--timeout and --connect-timeout take a time more than 0, for example 30s or 5m")
			case cl.flags.maxOutput < 0:
				return out.Usage("--max-output takes a number of bytes, for example 1048576")
			}
			cl.out.Format = f
			cl.out.Pretty = cl.flags.pretty
			cl.out.Version = version.Version
			cl.out.DryRun = cl.dryRun()
			cl.oldCopy.Store(cl.dryRun()) // a dry run may look at an old copy: it changes nothing
			cl.out.Start = time.Now()
			vault.Passphrase() // take KOMANDO_VAULT_PASS out of the environment children inherit
			if leavesHomeNow(cmd) {
				cl.out.SetSecrets(nil) // its output holds no secrets, and the vault is in ~/.komando
			} else {
				cl.out.SetSecrets(vaultValues)
			}
			// first an AI agent's command in another data folder stops
			// (guardHome), before anything asks the person or opens the store
			if err := guardHome(cmd); err != nil {
				return err
			}
			startMask(cl, cmd)
			if err := startChecks(cmd); err != nil {
				return err
			}
			// after guardHome: the vault read is this home's
			secretInArgs(cmd, args)
			return nil
		},
	}
	// every command of the tree runs in cl (callOf), also before it runs
	root.SetContext(withCall(context.Background(), cl))
	// cobra's own output (help, usage, completion scripts) is the call's too
	root.SetOut(cl.out.W)
	root.SetErr(cl.out.Err)
	root.SetIn(cl.stdin)
	pf := root.PersistentFlags()
	pf.StringVarP(&cl.flags.output, "output", "o", "", "json or text (default $KOMANDO_OUTPUT, or\ntext in a terminal, JSON when piped); database KIND\nquery also takes csv and tsv")
	pf.BoolVar(&cl.flags.pretty, "pretty", false, "indent JSON output")
	// the gate flags: cobra keeps what was typed, and only the gate reads
	// it (newGate), when the command starts
	pf.Bool("dry-run", false, "show what would run, changing nothing")
	pf.BoolP("yes", "y", false, "confirm a change on a protected target (an AI agent needs a person's yes)")
	pf.Bool("allow-dangerous", false, "run a command the safety rules would block")
	pf.Bool("reveal", false, "show passwords and keys in output (an agent needs a person's yes)")
	durVar(pf, &cl.flags.timeout, "timeout", 0, "time limit per server, like 30s or 1h (default: setting default_timeout, 5m)")
	durVar(pf, &cl.flags.connectTimeout, "connect-timeout", 0, "time to connect, like 30s (default: setting connect_timeout, 15s)")
	pf.IntVarP(&cl.flags.parallel, "parallel", "P", 0, "servers at once (default: setting parallel, 10)")
	pf.StringVar(&cl.flags.hostKeyPolicy, "host-key-policy", "", "accept-new, strict or off: how a server's key is checked (default: setting host_key_policy, accept-new)")
	cl.flags.maxOutput = 0
	pf.Var(&bytesFlag{i: &cl.flags.maxOutput}, "max-output", "bytes kept per stream per server, like 1MiB (default: setting max_output_bytes, 256KiB)")
	for flag, key := range map[string]string{"timeout": "default_timeout", "connect-timeout": "connect_timeout", "parallel": "parallel", "host-key-policy": "host_key_policy", "max-output": "max_output_bytes"} {
		_ = pf.SetAnnotation(flag, defaultFrom, []string{"setting:" + key})
	}

	root.SetVersionTemplate(`{{.Version}}` + "\n")
	addCommands(cl, root)
	mountTable(root)
	// cobra adds a help command when it runs: a hidden one, in a group (no "Additional
	// Commands"), leaves a typed help word unknown; the flag --help is the help
	root.SetHelpCommand(&cobra.Command{Use: helpCommandName, Hidden: true, GroupID: "setup"})
	root.InitDefaultCompletionCmd()
	labelBuiltinCmds(root) // before the conventions: `completion` alone, piped, is a USAGE envelope too
	useShortGlobals(root)
	return root
}

// movedTop are the top-level leaves (by verb) that moveTop has moved.
var movedTop []string

// addCommands adds komando's commands to root under the groups of
// `komando` alone (personHelp), so --help reads the same.
func addCommands(cl *call, root *cobra.Command) {
	for _, g := range helpGroups() {
		root.AddGroup(&g)
	}
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("servers", logsCmd(), fsCmd(), uploadCmd(), downloadCmd(), cpCmd(), syncCmd(),
		dockerCmd(), pkgCmd(), snippetCmd())
	add("data", cacheCmd(), queueCmd(), storageCmd())
	add("platform", clusterCmd(), registryCmd())
	add("access", vpnCmd(), loginCmd(cl), logoutCmd(cl), loginHolderCmd(), tunnelCmd())
	add("overview", statusCmd(), auditCmd(), testCmd(), doctorCmd())
	add("inventory", listCmd(), groupCmd(), importCmd(), exportCmd())
	add("setup", policyCmd(), guideCmd(), agentCmd(), schemaCmd(root), updateCmd(), versionCmd(), sshGateCmd())
	addNounAliases(root)
}

// labelBuiltinCmds files cobra's own completion command under "setup" and
// gives it komando's wording.
func labelBuiltinCmds(root *cobra.Command) {
	for _, c := range root.Commands() {
		switch c.Name() {
		case "completion":
			c.GroupID = "setup"
			c.Short = "Print a tab-completion script for your shell"
			c.Long = "Prints a script that lets Tab complete komando's commands, flags and names\nin bash, zsh, fish or PowerShell. Each one's help says how to load it:\nkomando completion zsh --help."
			for _, sh := range c.Commands() {
				shell := sh.Name()
				if shell == "powershell" {
					shell = "PowerShell"
				}
				sh.Short = "Print the tab-completion script for " + shell
			}
		}
	}
}

// rootLong is the top of `komando --help`: what komando is, then the first
// commands a person types. The notes for scripts come after the command
// list (rootScriptNotes).
const rootLong = `komando is one safe command line for
` + tagline + `,
for people and AI agents alike.

Start:
  komando host ssh add NAME ADDRESS   add a server
  komando database postgres add NAME URL
                                       add a database; caches, queues, storage,
                                       clusters and registries add the same way
  komando import ssh-config            bring in the servers you already have
  komando list                         see everything komando knows about
  komando test TARGET                  check that it answers and lets you in
  komando agent skill install                let your AI agent use komando safely

Targets: a server or service name, a pattern (web-*), @group, tag:NAME,
label:key=value, kind:KIND (host, db, cache, storage, postgres, ...),
os:windows or os:linux, all, or user@addr:port for a server you have not
added. Combine with commas; put ! in front to leave one out.
See them all with ` + "`komando list`" + `.`

// rootScriptNotes close `komando --help`: what scripts and agents read.
const rootScriptNotes = `For scripts and AI agents:
  When piped, every command prints one JSON envelope on stdout; in a terminal
  it prints text (force it with -o json or -o text):
    {"ok":true,"command":"exec","data":{...},"meta":{...}}
    {"ok":false,"command":"exec","error":{"code":"AUTH_FAILED",...}}
  Exit codes: 0 ok, 1 error, 2 usage, 3 not found, 4 connect or login,
              5 failed on the server, 6 blocked for safety, 7 timeout,
              8 precondition or conflict.
  komando guide is the playbook for agents; komando schema lists every command.`

// printFirstSteps is `komando` alone: the commands by group for a person at
// a terminal, else the first steps, not a wall of text (ux.md, section 10).
func printFirstSteps(cmd *cobra.Command, args []string) error {
	cl := callOf(cmd)
	if cl.out.Format == "json" { // piped: one JSON envelope, never text
		return out.Usage("komando needs a command").WithHint("read `komando guide` (the playbook for agents) or `komando schema` (every command)")
	}
	if promptable(cl, outputFlag(cl)) { // a person at a terminal: what komando does, by group
		_, err := fmt.Fprint(cmd.OutOrStdout(), personHelp())
		return err
	}
	_, err := fmt.Fprint(cmd.OutOrStdout(), firstSteps)
	return err
}

// personHelp is `komando` alone for a person at a terminal: the commands
// by what they work on, START first, a few examples, and how to learn more.
func personHelp() string {
	var b strings.Builder
	b.WriteString("komando: one safe command line for " + tagline + "\n\n")
	if st, err := loadState(); err == nil && len(st.Hosts) == 0 && len(st.Conns) == 0 && len(st.Vpns) == 0 {
		b.WriteString("Nothing added yet: komando host ssh add  or  komando import ssh-config\n\n")
	}
	for _, g := range [][2]string{
		{"START", "host ssh add · database postgres add · import ssh-config · list · test TARGET · agent skill install"},
		{"SERVERS", "host  copy  snippet  logs  fs  docker  pkg"},
		{"DATA", "database  cache  queue  storage"},
		{"PLATFORM", "cluster  registry"},
		{"INVENTORY", "list  group  import  export  rename"},
		{"ACCESS", "vpn  login  credential"},
		{"OVERVIEW", "status  audit  test  doctor"},
		{"SETUP", "config  policy  guide  schema  completion"},
	} {
		fmt.Fprintf(&b, "%-12s %s\n", g[0], g[1])
	}
	b.WriteString(`
EXAMPLES
  $ komando host ssh add web1 deploy@10.0.0.5
  $ komando logs web1 --unit nginx --since 30m
  $ komando database postgres query prod-db "select now()"
  $ komando fs replace web1 /etc/nginx/nginx.conf --old A --new B --backup --dry-run

Leave out an argument at a terminal and komando asks for it.
LEARN MORE   komando <command> --help · komando guide
`)
	return b.String()
}

// tagline is what komando works with, said the same way in `komando`
// alone, `komando --help` and the README.
const tagline = "servers, databases, caches, queues, storage, clusters and VPNs"

// firstSteps is what `komando` alone prints.
const firstSteps = `komando: one safe command line for ` + tagline + `.

First steps:
  komando import ssh-config        bring in the servers you already have
  komando list                     see everything komando knows about
  komando host ssh exec web1 -- uptime      run a command on a server

More:
  komando --help                   every command
  komando guide                    the playbook for AI agents
  komando doctor                   check your setup
`

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the komando version and its home folder",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			cl.out.Print("version", map[string]string{"version": version.Version, "home": store.Home()}, nil)
			return nil
		}),
	}
}

// outputFormat resolves auto|json|text for cl. "auto" (or empty) means
// text when the call's stdout is a terminal (a person reads it) and JSON
// for a pipe, a file or an app's writer.
func outputFormat(cl *call, v string) (string, bool) {
	switch v {
	case "json", "text":
		return v, true
	case "", "auto":
		if isTerminal(cl.out.W) {
			return "text", true
		}
		return "json", true
	}
	return "", false
}

// signalContext is cancelled by the first Ctrl-C (or SIGTERM, or SIGHUP),
// so the command stops cleanly; a second one ends komando at once through
// hardStop (term.SignalContext has the rules). The closure reads hardStop
// when the signal comes, so a test that replaces hardStop sees its own.
func signalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return term.SignalContext(parent, func(s os.Signal) { hardStop(s) })
}

// hardStop ends komando on a second signal s, after removing this run's
// temporary files: it dies of s, so a shell that runs it (a loop) sees
// the Ctrl-C too. Tests replace it.
var hardStop = func(s os.Signal) {
	runningPrograms.killAll()
	tmpclean.RemoveAll()
	signal.Reset(s)
	term.Raise(s)
	os.Exit(130) // where a signal cannot end the process (Windows)
}

// menuGroup is a heading of the commands: the one list that `komando
// --help` and the first screen of the interactive mode both read, so the
// two show the same groups with the same commands. text is the group's one
// sentence on the first screen (the only text of its own: a command's is
// its short help); words are the commands in it, in the order the screen
// shows them (help sorts them by name).
type menuGroup struct {
	id, title, text string
	words           []string
}

var menuGroups = []menuGroup{
	{"servers", "Servers", "Add servers, copy files, run saved commands", []string{"host", "copy", "snippet"}},
	{"data", "Data", "Databases, caches, queues and buckets", []string{"database", "cache", "queue", "storage"}},
	{"platform", "Platform", "Kubernetes, Docker Swarm and container registries", []string{"cluster", "registry"}},
	{"access", "Access", "Passwords, keys, tokens, VPNs and cloud logins", []string{"credential", "vpn", "login", "logout"}},
	{"inventory", "Inventory", "See, group, bring in and save what komando knows", []string{"list", "group", "import", "export"}},
	{"overview", "Overview", "Check that things answer, are safe and what was done", []string{"test", "status", "doctor", "audit"}},
	{"setup", "Setup", "Settings, safety rules, AI agents and updates", []string{"config", "policy", "agent", "update"}},
}

// menuOutside are the commands in no group of the first screen: for shells,
// scripts and agents, so a person looks for them by search. `komando
// --help` keeps them under Setup. docker, fs, logs and pkg leave in
// v0.19.0 and are in no group either; the screen's search still finds
// them while they are there.
var menuOutside = []string{"completion", "guide", "schema", "ssh-gate", "version"}

// helpGroups are the headings of `komando --help`, in the groups' order.
func helpGroups() []cobra.Group {
	var gs []cobra.Group
	for _, g := range menuGroups {
		gs = append(gs, cobra.Group{ID: g.id, Title: g.title + ":"})
	}
	return gs
}

// menuGroupOf is the id of the group that holds the command word, or "".
func menuGroupOf(word string) string {
	for _, g := range menuGroups {
		if slices.Contains(g.words, word) {
			return g.id
		}
	}
	return ""
}
