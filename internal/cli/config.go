package cli

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// setting is one key of `komando config`. set validates the value and
// stores it; guards for safety settings are part of set.
type setting struct {
	Key, Values, Help string
	get               func(s *store.Settings) string
	set               func(cl *call, st *store.State, v string) error
}

// minOutputBytes: below this, error messages and hints no longer fit.
const minOutputBytes = 1024

func positiveDur(key, v string, zeroOK bool) (string, error) {
	if zeroOK && (v == "0" || strings.EqualFold(v, "off")) {
		return "0", nil
	}
	d, err := parseDur(v)
	if err != nil || d < 0 || (d == 0 && !zeroOK) {
		ex := "for example 30s, 5m, 1h"
		if zeroOK {
			ex += ", or 0 for never"
		}
		return "", out.Errf(out.ExitUsage, "USAGE", key+" takes a duration: "+ex, "%s %q is not a duration", key, v)
	}
	return v, nil
}

func intAtLeast(key, v string, minV int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < minV {
		return 0, out.Errf(out.ExitUsage, "USAGE", key+" takes a whole number of at least "+strconv.Itoa(minV), "%s %q is not a whole number", key, v)
	}
	return n, nil
}

var settings = []setting{
	{"host_key_policy", "accept-new | strict | off", "how server identity is checked: accept-new pins a new server's key, strict needs `host ssh trust` first, off checks nothing (needs --yes)",
		func(s *store.Settings) string { return s.HostKeyPolicy },
		func(cl *call, st *store.State, v string) error {
			v = strings.ToLower(v)
			if v != "accept-new" && v != "strict" && v != "off" {
				return out.Errf(out.ExitUsage, "USAGE", "use accept-new (the default), strict or off", "host_key_policy %q is not accept-new, strict or off", v)
			}
			rank := map[string]int{"off": 0, "accept-new": 1, "": 1, "strict": 2}
			if rank[v] < rank[st.Settings.HostKeyPolicy] {
				if err := guardSafety(cl, "loosening server identity checks to "+v); err != nil {
					return err
				}
			}
			st.Settings.HostKeyPolicy = v
			return nil
		}},
	{"default_user", "a login name", "user for servers that have none (empty: your own user name)",
		func(s *store.Settings) string { return s.DefaultUser },
		func(cl *call, st *store.State, v string) error {
			if v != "" {
				if err := inventory.ValidUser(v); err != nil {
					return err
				}
			}
			if err := loginPlaceStop(cl, defaultUserChanges(st, v)); err != nil {
				return err
			}
			st.Settings.DefaultUser = v
			return nil
		}},
	{"default_timeout", "duration > 0", "how long a remote command may run (--timeout overrides it)",
		func(s *store.Settings) string { return s.DefaultTimeout },
		func(cl *call, st *store.State, v string) (err error) {
			st.Settings.DefaultTimeout, err = positiveDur("default_timeout", v, false)
			return err
		}},
	{"connect_timeout", "duration > 0", "how long connecting may take (--connect-timeout overrides it)",
		func(s *store.Settings) string { return s.ConnectTimeout },
		func(cl *call, st *store.State, v string) (err error) {
			st.Settings.ConnectTimeout, err = positiveDur("connect_timeout", v, false)
			return err
		}},
	{"parallel", "1 or more", "how many servers a command works on at once (-P overrides it)",
		func(s *store.Settings) string { return strconv.Itoa(s.Parallel) },
		func(cl *call, st *store.State, v string) (err error) {
			st.Settings.Parallel, err = intAtLeast("parallel", v, 1)
			return err
		}},
	{"max_output_bytes", "1024 or more", "output kept per stream and server, in bytes (--max-output overrides it)",
		func(s *store.Settings) string { return strconv.Itoa(s.MaxOutputBytes) },
		func(cl *call, st *store.State, v string) (err error) {
			st.Settings.MaxOutputBytes, err = intAtLeast("max_output_bytes", v, minOutputBytes)
			return err
		}},
	{"audit", "on | off", "keep the audit log (turning it off needs --yes)",
		func(s *store.Settings) string { return map[bool]string{true: "on", false: "off"}[s.Audit] },
		func(cl *call, st *store.State, v string) error {
			on, ok := map[string]bool{"true": true, "on": true, "1": true, "false": false, "off": false, "0": false}[strings.ToLower(v)]
			if !ok {
				return out.Errf(out.ExitUsage, "USAGE", "use on or off", "audit %q is not on or off", v)
			}
			if !on && st.Settings.Audit {
				if err := guardSafety(cl, "turning off the audit log"); err != nil {
					return err
				}
			}
			st.Settings.Audit = on
			return nil
		}},
	{"audit_sql", "full | hash | off", "how SQL text is kept in the audit log: hash keeps a SHA-256 so repeated queries can be matched (off needs --yes)",
		func(s *store.Settings) string { return s.AuditSQL },
		func(cl *call, st *store.State, v string) error {
			v = strings.ToLower(v)
			if v != "full" && v != "hash" && v != "off" {
				return out.Errf(out.ExitUsage, "USAGE", "use full (the default), hash or off", "audit_sql %q is not full, hash or off", v)
			}
			if v == "off" && st.Settings.AuditSQL != "off" {
				if err := guardSafety(cl, "leaving SQL out of the audit log"); err != nil {
					return err
				}
			}
			st.Settings.AuditSQL = v
			return nil
		}},
	{"audit_syslog", "udp://HOST:514 | tcp://HOST:514 | tls://HOST:6514 | off", "also send each audit record to a log server (syslog, RFC 5424); changing it needs --yes",
		func(s *store.Settings) string {
			if s.AuditSyslog == "" {
				return "off"
			}
			return s.AuditSyslog
		},
		func(cl *call, st *store.State, v string) error {
			if strings.EqualFold(v, "off") {
				v = ""
			}
			if _, _, err := syslogTarget(v); err != nil {
				return err
			}
			if v != st.Settings.AuditSyslog {
				// where the audit goes, or that it stops going there: a person decides
				if err := guardSafety(cl, "sending the audit log to "+cmp.Or(v, "no log server")); err != nil {
					return err
				}
			}
			st.Settings.AuditSyslog = v
			return nil
		}},
	{"mask_personal", "protected | all | off", "where AI agents see email addresses, phone numbers, card numbers and IBANs hidden: on protected servers and conns (the default), on all, or nowhere (less needs --yes)",
		func(s *store.Settings) string { return s.MaskPersonal },
		func(cl *call, st *store.State, v string) error {
			v = strings.ToLower(v)
			rank := map[string]int{"off": 0, "protected": 1, "all": 2}
			n, ok := rank[v]
			if !ok {
				return out.Errf(out.ExitUsage, "USAGE", "use protected (the default), all or off", "mask_personal %q is not protected, all or off", v)
			}
			if n < rank[st.Settings.MaskPersonal] {
				if err := guardSafety(cl, "showing AI agents more personal data (mask_personal "+v+")"); err != nil {
					return err
				}
			}
			st.Settings.MaskPersonal = v
			return nil
		}},
	{"login_for", "duration", "how long `komando test TARGET` keeps a server's login for later commands (an AI agent's too)",
		func(s *store.Settings) string { return s.LoginFor },
		func(cl *call, st *store.State, v string) (err error) {
			v, err = positiveDur("login_for", v, false)
			if err != nil {
				return err
			}
			now, _ := parseDur(st.Settings.LoginFor)
			if d, _ := parseDur(v); d > now {
				if err := guardSafety(cl, "keeping server logins longer (login_for "+v+")"); err != nil {
					return err
				}
			}
			st.Settings.LoginFor = v
			return nil
		}},
	{"approval_language", "auto | en | id", "the language of the approval window: auto follows the system language (Indonesian when it is id, else English)",
		func(s *store.Settings) string { return s.ApprovalLanguage },
		func(cl *call, st *store.State, v string) error {
			// the words, not what the window asks or allows: no yes needed
			v = strings.ToLower(v)
			if !slices.Contains(approvalLanguages, v) {
				return out.Errf(out.ExitUsage, "USAGE", "use auto (the default), en or id", "approval_language %q is not auto, en or id", v)
			}
			st.Settings.ApprovalLanguage = v
			return nil
		}},
	{"prompt_style", "auto | lines", "how komando asks a person: auto shows a keyboard screen where the terminal can carry it, lines always asks one question at a time (for a screen reader)",
		func(s *store.Settings) string { return s.PromptStyle },
		func(cl *call, st *store.State, v string) error {
			// how a question is shown, not what it allows: no yes needed
			v = strings.ToLower(v)
			if !slices.Contains(promptStyles, v) {
				return out.Errf(out.ExitUsage, "USAGE", "use auto (the default) or lines", "prompt_style %q is not auto or lines", v)
			}
			st.Settings.PromptStyle = v
			return nil
		}},
	{"update_notice", "on | off", "a line under the first line of `komando` when a newer release is out, and data.newest in `komando version`; off also stops the daily check of the newest release",
		func(s *store.Settings) string { return cmp.Or(s.UpdateNotice, "on") },
		func(cl *call, st *store.State, v string) error {
			// a notice, not a safety setting: no yes needed
			v = strings.ToLower(v)
			if v != "on" && v != "off" {
				return out.Errf(out.ExitUsage, "USAGE", "use on (the default) or off", "update_notice %q is not on or off", v)
			}
			st.Settings.UpdateNotice = v
			return nil // config set copies it into newest.notice after the commit
		}},
	{"vpn_idle", "duration, 0 = never", "a VPN kept up with `vpn KIND start` is closed after this long unused",
		func(s *store.Settings) string { return s.VpnIdle },
		func(cl *call, st *store.State, v string) (err error) {
			if v, err = positiveDur("vpn_idle", v, true); err != nil {
				return err
			}
			// 0 keeps a VPN up for ever: a longer time, or never, needs a
			// yes, as login_for does (an agent's VPN stays open longer)
			now, _ := parseDur(st.Settings.VpnIdle)
			d, _ := parseDur(v)
			if now > 0 && (d == 0 || d > now) {
				what := "keeping unused VPNs up longer (vpn_idle " + v + ")"
				if d == 0 {
					what = "keeping unused VPNs up until they are stopped (vpn_idle 0)"
				}
				if err := guardSafety(cl, what); err != nil {
					return err
				}
			}
			st.Settings.VpnIdle = v
			return nil
		}},
}

func settingKeys() []string {
	k := make([]string, len(settings))
	for i, s := range settings {
		k[i] = s.Key
	}
	return k
}

func findSetting(cl *call, key string) (*setting, error) {
	for i := range settings {
		if settings[i].Key == strings.ToLower(strings.ReplaceAll(key, "-", "_")) {
			return &settings[i], nil
		}
	}
	e := out.Errf(out.ExitUsage, "UNKNOWN_SETTING", "see the settings with `komando config show`: "+strings.Join(settingKeys(), ", "), "komando has no setting named %q", key)
	if c := closest(key, settingKeys()); c != "" {
		suggest(cl, e, key, c)
	}
	return nil, e
}

type configRow struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Default string `json:"default"`
	Values  string `json:"values"`
}

type configShow struct {
	Settings store.Settings `json:"settings"`
	// Keys is every setting as config get and set read and write it
	// (settings leaves out empty ones and keeps the stored form)
	Keys         []configRow       `json:"keys"`
	ApprovalCode string            `json:"approval_code"` // on | off: `komando config approval-code`
	Home         string            `json:"home"`
	Files        map[string]string `json:"files"`
}

func (c configShow) Text() string {
	var rows [][]string
	for _, r := range c.Keys {
		rows = append(rows, []string{r.Key, r.Value, r.Default, r.Values})
	}
	t := textTable([]string{"KEY", "VALUE", "DEFAULT", "ALLOWED"}, rows)
	t += "\napproval code: " + c.ApprovalCode + " (`komando config approval-code` changes it)\n"
	if len(c.Settings.ExtraDenyPattern) > 0 {
		t += "\ncustom deny rules: " + strings.Join(c.Settings.ExtraDenyPattern, "  ") + "\n"
	}
	var files [][]string
	for _, k := range []string{"state", "vault", "known_hosts", "audit"} {
		files = append(files, []string{k, c.Files[k]})
	}
	return t + "\n" + textTable([]string{"FILE", "PATH"}, files)
}

type configValue struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Default string `json:"default"`
	Old     string `json:"old,omitempty"`
}

func (c configValue) Text() string { return c.Value }

// configSet is what `config set` prints: the same fields, and for people
// the change in one line (parallel: 10 → 5).
type configSet struct{ configValue }

func (c configSet) Text() string {
	if c.Old == c.Value {
		return c.Key + ": already " + dash(c.Value) + "\n"
	}
	return c.Key + ": " + dash(c.Old) + " → " + dash(c.Value) + "\n"
}

// configSettingsHelp is the Long text of config set: every setting, its
// values and what it does.
func configSettingsHelp() string {
	var keysHelp strings.Builder
	for _, s := range settings {
		keysHelp.WriteString("  " + s.Key + strings.Repeat(" ", 17-len(s.Key)) + s.Values + "\n      " + s.Help + "\n")
	}
	return "Settings:\n" + keysHelp.String() + "\nTo go back to a default, set the value from the DEFAULT column of `komando config show`."
}

// configShowCmd is today's config show, the body of the config show leaf.
func configShowCmd() *cobra.Command {
	def := store.DefaultSettings()
	return &cobra.Command{
		Use:   "show",
		Short: "Show settings, their defaults and file locations",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			st, err := loadState()
			if err != nil {
				return err
			}
			res := configShow{Settings: shownSettings(st.Settings), Keys: []configRow{}, ApprovalCode: map[bool]string{true: "on", false: "off"}[st.Settings.ApprovalCode], Home: store.Home(),
				Files: dataFiles()}
			for _, s := range settings {
				res.Keys = append(res.Keys, configRow{s.Key, s.get(&st.Settings), s.get(&def), s.Values})
			}
			cl.out.Print("config.show", res, nil)
			return nil
		}),
	}
}

// configGetCmd is today's config get.
func configGetCmd() *cobra.Command {
	def := store.DefaultSettings()
	return &cobra.Command{
		Use:     "get SETTING",
		Short:   "Print one setting",
		Example: "  komando config get parallel\n  komando config get host_key_policy -o text",
		Args:    cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			s, err := findSetting(cl, args[0])
			if err != nil {
				return err
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			cl.out.Print("config.get", configValue{Key: s.Key, Value: s.get(&st.Settings), Default: s.get(&def)}, nil)
			return nil
		}),
	}
}

// configSetCmd is today's config set.
func configSetCmd() *cobra.Command {
	def := store.DefaultSettings()
	set := &cobra.Command{
		Use:   "set SETTING VALUE",
		Short: "Change a setting",
		Example: `  komando config set parallel 20
  komando config set default_timeout 10m
  komando config set host_key_policy strict
  komando config set audit_sql hash`,
		Args: cobra.ExactArgs(2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			s, err := findSetting(cl, args[0])
			if err != nil {
				return err
			}
			var res configValue
			// validate and ask a person (a safety change) on a copy first:
			// the state file stays unlocked while someone answers
			if st0, err := loadState(); err == nil {
				if err := s.set(cl, st0, strings.TrimSpace(args[1])); err != nil {
					return err
				}
			}
			err = storeUpdate(cl, func(st *store.State) error {
				old := s.get(&st.Settings)
				if err := s.set(cl, st, strings.TrimSpace(args[1])); err != nil {
					return err
				}
				res = configValue{Key: s.Key, Value: s.get(&st.Settings), Default: s.get(&def), Old: old}
				return nil
			})
			if err != nil {
				return err
			}
			if res.Key == "update_notice" {
				// after the store took it (update_fetch.go)
				if err := setNotice(res.Value != "off"); err != nil {
					cl.out.Warn("update_notice is " + res.Value + " in the store, but its copy newest.notice could not be written (" + err.Error() + "); the next komando command you run as yourself writes it")
				}
			}
			audit(cl, nil, "config.set", nil, "", true, map[string]any{"key": res.Key, "old": res.Old, "new": res.Value})
			cl.out.Print("config.set", configSet{res}, nil)
			return nil
		}),
	}
	// `config set parallel -3`: say what is wrong with the value, not
	// "unknown shorthand flag"
	set.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if holdsKeyText(err.Error()) { // a private key read as a flag is never repeated
			return keyTextFlagError(cmd, err)
		}
		cl := callOf(cmd)
		if strings.Contains(err.Error(), "shorthand flag") || strings.Contains(err.Error(), "unknown flag") {
			for _, a := range cmd.Flags().Args() {
				if s, e := findSetting(cl, a); e == nil {
					return out.Errf(out.ExitUsage, "USAGE", "a value starting with - goes after --: komando config set "+s.Key+" -- VALUE ("+s.Key+" takes "+s.Values+")",
						"%v", err)
				}
			}
			return out.Errf(out.ExitUsage, "USAGE", "a value starting with - goes after --: komando config set KEY -- VALUE", "%v", err)
		}
		return err
	})
	return set
}

// The config leaves run these bodies; `config vault keychain` and
// `config vault passphrase` run theirs.
func init() {
	for verb, body := range map[string]func() *cobra.Command{"get": configGetCmd, "set": configSetCmd, "show": configShowCmd,
		"approval-code": approvalCodeCmd} {
		handlers[capability.Key{Type: "config", Verb: verb}] = bodyHandler(body)
	}
	handlers[capability.Key{Type: "config", Area: "vault", Verb: "keychain"}] = bodyHandler(secretKeychainCmd)
	handlers[capability.Key{Type: "config", Area: "vault", Verb: "passphrase"}] = bodyHandler(secretPassphraseCmd)
	moveType("config")
	groupShorts["config"] = "Settings: read and change timeouts, host keys, the audit"
	groupShorts["config vault"] = "The vault: keep its key in the OS keychain, or change its passphrase"
	// the leaves keep the longer help of today's bodies
	details["komando config vault keychain"] = vaultKeychainLong
	details["komando config vault passphrase"] = vaultPassphraseLong
	details["komando config approval-code"] = approvalCodeLong
	details["komando config set"] = configSettingsHelp()
}

// dataFiles is where komando keeps each kind of data: one sealed file for
// all but the runtime data.
func dataFiles() map[string]string {
	db := store.Path(store.StoreFile)
	return map[string]string{"state": db, "runtime": store.Path("runtime.json"), "vault": db, "known_hosts": db, "audit": db}
}

// shownSettings is s without komando's own bookkeeping, which is no setting.
func shownSettings(s store.Settings) store.Settings {
	s.ApprovalCodeStep = 0
	return s
}
