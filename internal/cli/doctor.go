package cli

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

type doctorCheck struct {
	Name   string   `json:"name"`
	OK     bool     `json:"ok"`
	Detail string   `json:"detail"`
	Fix    []string `json:"fix,omitempty"` // see securityCheck.Fix
}

type doctorReport struct {
	Checks    []doctorCheck   `json:"checks"`
	Inventory []securityCheck `json:"inventory"`
	Security  []securityCheck `json:"security"`
	optional  map[string]bool
	width     int // the column a long detail wraps at, 0 for none
}

// Text is a list like `brew doctor`: ✓ fine, ✗ to fix, ! worth a look.
// A long detail wraps at 80 columns under the check's name (M-9) at a
// terminal; an AI agent, a pipe or a script reads each check on one line.
func (r doctorReport) Text() string {
	var b strings.Builder
	fails, warns := 0, 0
	width := r.width
	line := func(mark, name, detail string) {
		head := mark + " " + doctorLabel(name)
		b.WriteString(head)
		if detail != "" {
			b.WriteString(": " + out.Wrap(detail, len([]rune(head))+2, width))
		}
		b.WriteString("\n")
	}
	for _, c := range r.Checks {
		switch {
		case c.OK:
			line("✓", c.Name, c.Detail)
		case r.optional[c.Name]:
			warns++
			line("!", c.Name, c.Detail)
		default:
			fails++
			line("✗", c.Name, c.Detail)
		}
	}
	for _, c := range append(append([]securityCheck{}, r.Inventory...), r.Security...) {
		switch {
		case c.Warning:
			warns++
			line("!", c.Name, c.Detail)
		case !c.OK:
			fails++
			line("✗", c.Name, c.Detail)
		default:
			line("✓", c.Name, c.Detail)
		}
	}
	switch {
	case fails == 0 && warns == 0:
		b.WriteString("\nAll good: komando is ready.\n")
	default:
		fmt.Fprintf(&b, "\n%s to fix, %s.\n", countOf(fails, "problem"), countOf(warns, "warning"))
	}
	return b.String()
}

// inventoryChecks finds settings komando would fail on later: bad ports,
// broken --via paths, missing files and secrets, plain-text passphrases,
// weak keys. Proxy commands are listed so a person knows they run here.
func inventoryChecks(cl *call, st *store.State) []securityCheck {
	var cs []securityCheck
	fail := func(name, detail string) { cs = append(cs, securityCheck{Name: name, Detail: detail}) }
	warn := func(name, detail string, fix ...string) {
		cs = append(cs, securityCheck{Name: name, OK: true, Warning: true, Detail: detail, Fix: fix})
	}
	secrets := map[string]bool{}
	for _, n := range secretNames() {
		secrets[n] = true
	}
	ref := func(name, flag, r string) {
		switch {
		case r == "":
		case !vault.ValidRef(r):
			fail(name, flag+" holds plain text instead of a reference: store it with `komando credential password add NAME` and use credential:NAME")
		case strings.HasPrefix(r, "credential:") && !secrets[strings.TrimPrefix(r, "credential:")]:
			// no fix: credential password add asks for the value
			warn(name, flag+" names a secret that is not in the vault: `komando credential password add NAME`") // never the name: it may be a password
		}
	}
	for _, h := range st.SortedHosts() {
		name := "host:" + h.Name
		if err := inventory.ValidPort(h.Port); err != nil {
			fail(name, toErr(err).Message)
		}
		if err := checkHostVia(cl, st, h); err != nil {
			fail(name, toErr(err).Message)
		}
		if h.Identity != "" {
			if _, err := os.Stat(inventory.ExpandHome(h.Identity)); err != nil {
				fail(name, "identity file "+h.Identity+" not found")
			}
		}
		if h.Key != "" && st.Keys[h.Key] == nil {
			fail(name, "uses missing key "+h.Key)
		}
		ref(name, "password_ref", h.PasswordRef)
		ref(name, "sudo_ref", h.SudoRef)
		if h.ProxyCommand != "" && h.ProxyCommand != ssmProxy {
			warn(name, "runs `"+h.ProxyCommand+"` on this computer to connect")
		}
	}
	for _, c := range st.SortedConns() {
		name := "conn:" + c.Name
		if c.Via != "" {
			if _, _, err := resolveVia(st, c.Via); err != nil {
				fail(name, toErr(err).Message)
			}
		}
		ref(name, "password_ref", c.PasswordRef)
		for _, r := range inventory.URLSecretRefs(c.URL) {
			ref(name, "URL option "+r.Option, "credential:"+r.Name)
		}
	}
	connHygiene(st, warn)
	for _, e := range cloudNamed(st) {
		warn(e.kind+":"+e.name, cloudNameText(e))
	}
	for _, n := range slices.Sorted(maps.Keys(st.Keys)) {
		k := st.Keys[n]
		name := "key:" + k.Name
		if store.SealedKey(k) {
			// a key komando made lives in the store: it must still open
			if _, err := store.ReadPrivateKey(k); err != nil {
				fail(name, "the key is missing from the store: "+err.Error())
			}
		} else if _, err := os.Stat(k.Path); err != nil {
			fail(name, k.Path+" not found")
		}
		ref(name, "passphrase_ref", k.PassphraseRef)
		if b := rsaBits(k.PublicKey); b > 0 && b < minRSABits {
			warn(name, fmt.Sprintf("RSA %d bits is weak: make a new key with `komando credential key create` (ed25519)", b))
		}
	}
	return cs
}

// connHygiene warns about conns that work but are worth a look:
//   - an unprotected conn with the password secret of a protected server
//     or conn: that password is used without a person's yes, and changing
//     it for the protected one breaks this conn;
//   - two conns of the same kind with the same URL (user included) and
//     --via: one is enough;
//   - an unprotected conn with the label host=SERVER of a protected server.
func connHygiene(st *store.State, warn func(name, detail string, fix ...string)) {
	prot := map[string][]string{} // secret name → the protected targets using it
	for _, h := range st.SortedHosts() {
		for _, r := range []string{h.PasswordRef, h.SudoRef} {
			if n, ok := strings.CutPrefix(r, "credential:"); ok && h.Protected && !slices.Contains(prot[n], "server "+h.Name) {
				prot[n] = append(prot[n], "server "+h.Name)
			}
		}
	}
	for _, c := range st.SortedConns() {
		if n, ok := strings.CutPrefix(c.PasswordRef, "credential:"); ok && c.Protected {
			prot[n] = append(prot[n], "conn "+c.Name)
		}
	}
	same := map[string]string{} // kind, URL and via → the first conn with them
	for _, c := range st.SortedConns() {
		name := "conn:" + c.Name
		if n, ok := strings.CutPrefix(c.PasswordRef, "credential:"); ok && !c.Protected && len(prot[n]) > 0 {
			warn(name, fmt.Sprintf("is not protected but shares %s with protected %s: that password is used here without a person's yes, and changing it there breaks this conn; give it its own: %s",
				c.PasswordRef, strings.Join(prot[n], ", "), ownCredentialFix(c)))
		}
		key := c.Kind + "\x00" + c.URL + "\x00" + c.Via
		if first, ok := same[key]; ok {
			// no fix: only a person knows whether they are the same thing
			warn(name, "has the same kind, URL and --via as conn "+first+"; if they are the same thing, keep one: `"+entryCmd(entryWords(c), "remove", argQ(c.Name))+"`")
		} else {
			same[key] = c.Name
		}
		if h := st.Hosts[c.Labels["host"]]; h != nil && h.Protected && !c.Protected {
			var fix []string
			if ew := entryWords(c); ew != nil {
				fix = withFlag(komandoFix(ew[0], ew[1], "edit", c.Name), "--protected")
			}
			warn(name, "has the label host="+h.Name+", a protected server, but is not protected itself: `"+entryCmd(entryWords(c), "edit", argQ(c.Name))+" --protected`", fix...)
		}
	}
}

// ownCredentialFix is how conn c gets a credential of its own: a new one,
// then its type's edit (rule R7: a hint names commands of this version).
func ownCredentialFix(c *store.Conn) string {
	t, err := driver.Parse(c.URL)
	if err != nil {
		return "`komando credential password add NAME`, then pass --credential NAME to its edit"
	}
	return "`komando credential password add NAME`, then `" + entryPath(t.Kind) + " edit " + argQ(c.Name) + " --credential NAME`"
}

func doctorCmd() *cobra.Command {
	var rf doctorRepairFlags
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check komando's setup, your list and its security",
		Long: `Checks komando's folder, vault, audit log and tools, then your list:
ports, --via paths, key files, secrets that references point at, plain-text
passphrases, weak keys, proxy commands, and conns that share a protected
password, repeat another conn or belong to a protected server without being
protected. ✗ lines need fixing (exit 1); ! lines are worth a look.`,
		Args: cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			if done, err := rf.run(cl); done {
				return err
			}
			if cl.dryRun() {
				if done, err := doctorDryRunMove(cl, cmd.Context()); done {
					return err
				}
			}
			// before the store opens, which moves it: v0.17 jobs with no end (R3)
			if err := doctorOldJobs(cl, cmd.Context()); err != nil {
				return toErr(err)
			}
			defer lookAtOldCopy(cl)() // doctor must be able to say what is wrong
			r := doctorReport{optional: map[string]bool{"ssh_agent": true, "openssh_client": true, "hosts": true, "agent_skill": true, "agent_guard": true}, width: textWidth(cl)}
			add := func(name string, ok bool, detail string, fix ...string) {
				r.Checks = append(r.Checks, doctorCheck{name, ok, detail, fix})
			}
			st, err := loadState()
			add("state", err == nil, store.Home())
			if err != nil {
				r.safe()
				cl.out.Print("doctor", r, toErr(err))
				return exitCode(1)
			}
			if st.Settings.Audit {
				add("audit_log", true, "sealed in "+store.Path(store.StoreFile))
			}
			hostDetail := countOf(len(st.Hosts), "server")
			if len(st.Hosts) == 0 {
				hostDetail = "none yet; add with `komando host ssh add` or `komando import ssh-config`"
			}
			add("hosts", len(st.Hosts) > 0, hostDetail)
			add("keys", true, countOf(len(st.Keys), "SSH key"))
			sock := cl.getenv("SSH_AUTH_SOCK")
			add("ssh_agent", sock != "", map[bool]string{true: sock, false: "not running (optional)"}[sock != ""])
			_, sshErr := exec.LookPath("ssh")
			add("openssh_client", sshErr == nil, "optional; komando has a built-in SSH client")
			for _, v := range st.SortedVpns() { // programs the registered VPNs need
				for _, bin := range vpnClients(v) {
					_, err := exec.LookPath(bin)
					add("vpn:"+v.Name+":"+bin, err == nil, map[bool]string{true: "installed", false: installHint(bin)}[err == nil])
				}
			}
			add("platform", true, runtime.GOOS+"/"+runtime.GOARCH)
			// AI agents: the skill komando installs, and whether it is this
			// version's (an update needs `agent skill install` again)
			installed, stale := skillStatus()
			switch {
			case len(installed) == 0:
				add("agent_skill", false, "no AI agent has komando's skill yet: `komando agent skill install` teaches Claude Code, Codex, Cursor and Gemini CLI to use komando", komandoFix("agent", "skill", "install")...)
			case len(stale) > 0:
				add("agent_skill", false, "from another komando version in "+strings.Join(stale, ", ")+": run `komando agent skill install` again, so your AI agents use this version's commands", komandoFix("agent", "skill", "install")...)
			default:
				add("agent_skill", true, strings.Join(installed, ", "))
			}
			agentGuardChecks(installed, add)
			r.Inventory = inventoryChecks(cl, st)
			r.Security = securityChecks(cl, st)
			r.safe()
			ok := true
			for _, c := range r.Checks {
				if !c.OK && !r.optional[c.Name] {
					ok = false
				}
			}
			for _, c := range append(append([]securityCheck{}, r.Inventory...), r.Security...) {
				if !c.OK {
					ok = false
				}
			}
			if r.Inventory == nil {
				r.Inventory = []securityCheck{}
			}
			var soft *out.Error
			if !ok {
				soft = out.Errf(out.ExitError, "DOCTOR_FAILED", "fix the checks marked ✗ (ok: false in -o json), then run `komando doctor` again", "some checks failed")
			}
			cl.out.Print("doctor", r, soft)
			if soft != nil {
				return exitCode(1)
			}
			return nil
		}),
	}
	rf.add(c)
	return c
}

// doctorRepairFlags are doctor's repairs of the store, each for a person
// at a terminal: they run instead of the checks.
type doctorRepairFlags struct {
	acceptOld, resealMeta, credDups, oldCopies bool
	credRenames                                []string
}

func (f *doctorRepairFlags) add(c *cobra.Command) {
	c.Flags().BoolVar(&f.resealMeta, "reseal-meta", false, "check the store with your key and seal its settings row again, after STATE_CORRUPT for a changed settings row (a person only)")
	c.Flags().BoolVar(&f.credDups, "credential-duplicates", false, "list the credential names two records share, after STATE_CORRUPT for a shared name (a person only)")
	c.Flags().StringArrayVar(&f.credRenames, "rename", nil, "with --credential-duplicates: RECORD-ID=NEW-NAME gives the newer record of a shared name a new name, after a dated copy of the store (repeat it for each)")
	c.Flags().BoolVar(&f.oldCopies, "remove-old-copies", false, "remove the old copies of the store komando left beside it (format-2 backups, repair copies), after showing each and asking (a person only)")
	c.Flags().BoolVar(&f.acceptOld, "accept-old-copy", false, "use the komando folder as it is now after a restore from a backup, though it is older than the keychain remembers (a person only)")
}

// run runs the repair asked for; done is false when none was.
func (f *doctorRepairFlags) run(cl *call) (done bool, err error) {
	switch {
	case f.credDups || len(f.credRenames) > 0:
		return true, doctorCredentialDuplicates(cl, f.credRenames)
	case f.oldCopies:
		return true, removeOldCopies(cl)
	case f.resealMeta || f.acceptOld:
		return true, doctorRepair(cl, f.resealMeta)
	}
	return false, nil
}

// safe makes every name and detail safe to show: they carry names from
// imported files and words from servers and tools, which could hold
// terminal escapes or text-direction marks. JSON gets the same text as
// the terminal. Fix stays as it is: those are the exact words to run.
func (r *doctorReport) safe() {
	for i := range r.Checks {
		r.Checks[i].Name, r.Checks[i].Detail = out.NoteText(r.Checks[i].Name), out.NoteText(r.Checks[i].Detail)
	}
	for _, cs := range [][]securityCheck{r.Inventory, r.Security} {
		for i := range cs {
			cs[i].Name, cs[i].Detail = out.NoteText(cs[i].Name), out.NoteText(cs[i].Detail)
		}
	}
}

// agentGuardChecks are doctor's lines on komando's guard hooks: Claude
// Code's, and every other agent's hook line that is there.
func agentGuardChecks(installed []string, add func(name string, ok bool, detail string, fix ...string)) {
	if hookOS == "windows" && len(installed) > 0 {
		add("agent_guard_windows", false, "on Windows the hook needs Windows PowerShell: when PowerShell cannot start, the hook cannot refuse a call. doctor also cannot tell whether other users may change the komando program: keep komando where the hook names it, in a folder only you can change")
	}
	if runtime.GOOS == "linux" {
		wslCheck(kernelRelease, add)
	}
	if home, err := os.UserHomeDir(); err == nil && len(installed) > 0 && slices.ContainsFunc(installed, func(p string) bool { return strings.Contains(p, ".claude") }) {
		switch found, problem := claudeGuard(filepath.Join(agentSettingsDir(".claude", home), "settings.json")); {
		case !found:
			add("agent_guard", false, "Claude Code runs without komando's guard, which keeps it away from secret files: `komando agent skill install` adds it", komandoFix("agent", "skill", "install")...)
		case problem != "":
			add("agent_guard", false, "komando's guard in Claude Code needs fixing: "+problem+"; `komando agent skill install` sets it up again", komandoFix("agent", "skill", "install")...)
		default:
			add("agent_guard", true, "Claude Code asks komando before reading files or running shell commands")
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, h := range agentHooks {
			if found, problem := claudeGuard(filepath.Join(agentSettingsDir(h.dir, home), h.file)); found && problem != "" {
				add("agent_guard_"+h.name, false, "komando's guard for "+h.name+" needs fixing: "+problem+"; `komando agent skill install` sets it up again", komandoFix("agent", "skill", "install")...)
			}
		}
	}
}

// kernelRelease is Linux's kernel release, or "" when it cannot be read.
func kernelRelease() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return string(b)
}

// wslCheck warns inside WSL (its kernel release names Microsoft): komando's
// guard hooks are in the Linux home, so an agent on Windows that calls this
// komando through wsl.exe runs without them.
func wslCheck(release func() string, add func(name string, ok bool, detail string, fix ...string)) {
	if strings.Contains(strings.ToLower(release()), "microsoft") {
		add("agent_guard_wsl", false, "this komando runs inside WSL: an AI agent on Windows that calls it through wsl.exe runs without komando's guard. Install the Windows build and run `komando agent skill install` there, or run the agent inside WSL")
	}
}
