package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/cachex"
	"github.com/sgnd/komando/internal/dbx"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// Conns are non-SSH resources (databases, caches, queues, storage, clusters,
// registries). They share the name space and selector syntax of hosts, and
// reach private networks through a host (--via) without opening a local port.

// checkNewName is the name check for add: the name may be replaced only by
// the same type with exactly the same name (with --overwrite).
func checkNewName(cl *call, s *store.State, kind, name string, overwrite bool) error {
	k, existing, ok := s.FindName(name)
	switch {
	case !ok:
		return nil
	case k != kind || existing != name:
		return inventory.NameTaken(k, existing)
	case !overwrite:
		return out.Errf(out.ExitConflict, map[string]string{"host": "HOST_EXISTS", "conn": "CONN_EXISTS", "vpn": "VPN_EXISTS"}[kind], fmt.Sprintf("use `komando %s edit` or pass --overwrite to replace it", kind),
			"%s %q already exists", out.KindWord(kind), name)
	}
	// replacing a protected entry changes it (the mark itself stays: keptMarkWarning)
	if h, ok := s.Hosts[name]; ok && h.Protected {
		return guardProtection(cl, "host", "replacing", []string{name})
	}
	if c, ok := s.Conns[name]; ok && c.Protected {
		return guardProtection(cl, "conn", "replacing", []string{name})
	}
	if v, ok := s.Vpns[name]; ok && v.Protected {
		return guardProtection(cl, "vpn", "replacing", []string{name})
	}
	return nil
}

// keptMarkWarning is the line for add --overwrite --protected=false on a
// protected entry: the replace keeps the mark, and only edit takes it off.
// edit is the entry's edit command up to its name.
func keptMarkWarning(name, edit string) string {
	return name + " stays protected: remove the mark with `" + edit + " --protected=false`"
}

type connFlags struct {
	via, passwordRef, notes, login              string
	groups, tags, labels, options               []string
	protected                                   bool
	addGroups, rmGroups, addTags, rmTags, unset []string
}

func (f *connFlags) bind(c *cobra.Command, edit bool) {
	fl := c.Flags()
	fl.StringVar(&f.via, "via", "", "reach it through these servers (bastions) or a VPN first, comma-separated path; no local port is opened")
	fl.StringVar(&f.passwordRef, "password-ref", "", "where the password is: credential:NAME (saved with komando credential password add NAME)")
	fl.StringVar(&f.login, "login", "", loginFlagUsage)
	_ = c.RegisterFlagCompletionFunc("login", cobra.FixedCompletions(connLoginCompletions, cobra.ShellCompDirectiveNoFileComp))
	fl.StringVar(&f.notes, "notes", "", "free-form notes (komando conn show shows them to people and agents)")
	fl.BoolVar(&f.protected, "protected", false, "production: komando asks you before every change, and an AI agent needs your yes in a window")
	if edit {
		fl.StringSliceVar(&f.addGroups, "add-group", nil, "put it in these groups (comma-separated)")
		fl.StringSliceVar(&f.rmGroups, "rm-group", nil, "take it out of these groups")
		fl.StringSliceVar(&f.addTags, "add-tag", nil, "add these tags (comma-separated)")
		shortAlias(fl, "group", "g", "add-group")
		shortAlias(fl, "tag", "t", "add-tag")
		fl.StringSliceVar(&f.rmTags, "rm-tag", nil, "remove these tags")
		kvVar(fl, &f.labels, "label", "", "set label KEY=VALUE (an empty value removes it)")
		kvVar(fl, &f.options, "option", "", "set an option of this kind, KEY=VALUE (an empty value removes it)")
		fl.StringSliceVar(&f.unset, "unset", nil, "clear these settings: via,password-ref,notes,protected")
	} else {
		fl.StringSliceVarP(&f.groups, "group", "g", nil, "put it in these groups (comma-separated)")
		fl.StringSliceVarP(&f.tags, "tag", "t", nil, "tags, like prod (comma-separated)")
		kvVar(fl, &f.labels, "label", "", "label KEY=VALUE (repeatable)")
		kvVar(fl, &f.options, "option", "", "an option of this kind, KEY=VALUE (repeatable)")
	}
}

// checkConn validates c against the inventory and fills c.Kind from its URL.
func checkConn(s *store.State, c *store.Conn) error {
	t, err := driver.Parse(c.URL)
	if err != nil {
		return kindExample(c.URL, err)
	}
	c.Kind = t.Kind.Name
	if err := checkConnLogin(c, t.Kind); err != nil {
		return err
	}
	if t.Kind.File && !strings.HasPrefix(t.Path, "/") && !strings.HasPrefix(t.Path, "~/") && !filepath.IsAbs(t.Path) {
		// a relative path would name a different file in every folder komando runs from
		hint := "write the full path, for example " + t.Kind.Example + ", or ~/ for your home folder"
		if abs, err := filepath.Abs(t.Path); err == nil {
			hint = "write the full path; for the file in this folder: " + t.Kind.Name + "://" + filepath.ToSlash(abs)
		}
		return out.Errf(out.ExitUsage, "USAGE", hint, "%s URL needs the full path of the file, not %q", t.Kind.Name, t.Path)
	}
	if c.Via != "" {
		if t.Kind.File {
			return out.Usage("%s conns are files on this computer, so they take no --via", t.Kind.Name)
		}
		if _, _, err := resolveVia(s, c.Via); err != nil {
			return err
		}
	}
	if err := store.CredentialRef("--password-ref", c.PasswordRef); err != nil {
		return err
	}
	if r := c.PasswordRef; r != "" && !vault.ValidRef(r) {
		return out.Errf(out.ExitUsage, "USAGE", "store the password with `komando credential password add NAME` and pass --password-ref credential:NAME",
			"--password-ref takes a reference, not the password itself")
	}
	return inventory.CheckLabels(c.Groups, c.Tags, c.Labels)
}

func connCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "conn",
		Aliases: []string{"conns"},
		Short:   "Conns (databases, caches, queues, ...): add, change, remove",
		Long: `A conn is a database, cache, message queue, file storage, cluster or registry
komando talks to directly. The kind comes from the URL scheme (` + "`komando conn kinds`" + `
lists them). Passwords never go in the URL: store them with
` + "`komando credential password add`" + ` and pass --password-ref. Use --via HOST when the
conn is only reachable from a server.

Conns share names and selectors (@group, tag:x, glob, all) with servers.`,
	}
	c.AddCommand(connAddCmd(), connEditCmd(), connMvCmd(), connListCmd(), connShowCmd(), connRmCmd(), alias(testCmdFor("conn"), "test", "Check that conns answer and let you in"), connKindsCmd())
	return c
}

func connAddCmd() *cobra.Command {
	var f connFlags
	var force, askPw bool
	c := &cobra.Command{
		Use:   "add NAME URL",
		Short: "Add a conn (the URL scheme sets its kind)",
		Example: `  komando conn add prod-db postgres://app@10.0.0.5:5432/app --via web1 --password-ref credential:prod-db-pass --protected
  komando conn add shop mysql://shop@db.internal/shop --group shop
  komando conn add local sqlite:///var/lib/app.db
  komando conn add cache redis://default@10.0.0.7:6379/0 --via web1 --password-ref credential:redis-pass
  komando conn add backups 's3://AKIAEXAMPLE@my-bucket/db?region=eu-west-1' --password-ref credential:s3-secret
  komando conn add prod-db postgres://app@10.0.0.5/app --via web1 --ask-password   # type it now (hidden)
  komando conn add prod-db postgres://app@10.0.0.5/app --via web1 --login ask      # type it at every connect; never stored`,
		Args: formArgs(cobra.ExactArgs(2)),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return formOrUsage(cmd, "conn", "komando conn add prod-db postgres://app@10.0.0.5/app --ask-password")
			}
			name := args[0]
			if err := checkEntryName("conn", name); err != nil {
				return err
			}
			if err := connLoginConflict(cmd.Flags(), name, f.login, askPw, true); err != nil {
				return err
			}
			undoPw := func() {}
			if askPw {
				ref, undo, err := askPassword(cmd, "conn", name)
				if err != nil {
					return err
				}
				f.passwordRef, undoPw = ref, undo
			}
			cn := &store.Conn{Name: name, URL: normConnURL(strings.TrimSpace(args[1])), PasswordRef: f.passwordRef, Via: f.via,
				Groups: dedupe(f.groups), Tags: dedupe(f.tags), Protected: f.protected, Notes: f.notes}
			if f.login != "" {
				if err := applyConnLogin(cn, f.login); err != nil {
					return err
				}
			}
			var err error
			if cn.Labels, err = parseKV(f.labels); err != nil {
				return err
			}
			if cn.Options, err = parseKV(f.options); err != nil {
				return err
			}
			if len(cn.Labels) == 0 {
				cn.Labels = nil
			}
			if len(cn.Options) == 0 {
				cn.Options = nil
			}
			now := time.Now().UTC()
			cn.CreatedAt, cn.UpdatedAt = now, now
			res := connResult{Conn: cn}
			replaced, kept, err := connAddSave(cl, name, force, cn, &res)
			if err != nil {
				undoPw()
				return err
			}
			if kept && cmd.Flags().Changed("protected") && !f.protected {
				res.Warnings = append(res.Warnings, keptMarkWarning(name, entryCmd(entryWords(cn), "edit", name)))
			}
			res.Action = addVerb(cl, replaced)
			res.Warnings = append(res.Warnings, missingSecretWarnings(cn.PasswordRef)...)
			res.Next = "komando test " + name
			audit(cl, nil, "conn.add", nil, "", true, map[string]any{"conns": []string{name}, "action": res.Action})
			cl.out.Print("conn.add", res, nil)
			return nil
		}),
	}
	f.bind(c, false)
	askPasswordFlag(c, &askPw)
	c.Flags().BoolVar(&force, "overwrite", false, "replace a conn that has the same name")
	return c
}

func connEditCmd() *cobra.Command {
	var f connFlags
	var url string
	var askPw bool
	c := &cobra.Command{
		Use:   "edit NAME",
		Short: "Change a conn (only the flags you pass change)",
		Example: `  komando conn edit prod-db --via bastion --add-tag critical --option statement_timeout=10s
  komando conn edit shop -g shop -t live          # -g/-t add a group/tag
  komando conn edit prod-db --login ask           # never store its password; type it at every connect`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runConnEdit(cmd, args, &f, url, askPw)
		},
	}
	f.bind(c, true)
	askPasswordFlag(c, &askPw)
	c.Flags().StringVar(&url, "url", "", "new URL (the kind may change with the scheme)")
	return c
}

func runConnEdit(cmd *cobra.Command, args []string, f *connFlags, url string, askPw bool) error {
	cl := callOf(cmd)
	fl := cmd.Flags()
	if len(changedFlags(cmd)) == 0 {
		return out.Errf(out.ExitUsage, "USAGE", "pass what to change, for example komando conn edit "+args[0]+" --via bastion (see --help)", "nothing to change")
	}
	if err := connEditConflicts(fl, args[0], f, askPw); err != nil {
		return err
	}
	undoPw := func() {}
	if askPw {
		ref, undo, err := askPassword(cmd, "conn", args[0])
		if err != nil {
			return err
		}
		_ = fl.Set("password-ref", ref)
		undoPw = undo
	}
	var res connResult
	err := updateAskFirst(cl, func(s *store.State) error {
		res = connResult{} // set afresh on each run (updateAskFirst)
		cn, err := findConn(cl, s, args[0])
		if err != nil {
			return err
		}
		before, _ := json.Marshal(cn)
		old := *cn
		old.Options = maps.Clone(cn.Options) // the edit changes cn's map: guardConnEdit compares the two
		set := func(name string, dst *string, v string) {
			if fl.Changed(name) {
				*dst = v
			}
		}
		set("url", &cn.URL, normConnURL(strings.TrimSpace(url)))
		set("via", &cn.Via, f.via)
		set("password-ref", &cn.PasswordRef, f.passwordRef)
		set("notes", &cn.Notes, f.notes)
		if fl.Changed("protected") {
			cn.Protected = f.protected
		}
		cn.Groups = dedupe(append(removeFold(cn.Groups, f.rmGroups), f.addGroups...))
		cn.Tags = dedupe(append(removeFold(cn.Tags, f.rmTags), f.addTags...))
		if err := applyKV(&cn.Labels, f.labels); err != nil {
			return err
		}
		if err := applyKV(&cn.Options, f.options); err != nil {
			return err
		}
		for _, u := range f.unset {
			switch u {
			case "via":
				cn.Via = ""
			case "password-ref":
				cn.PasswordRef = ""
			case "notes":
				cn.Notes = ""
			case "protected":
				cn.Protected = false
			default:
				return out.Errf(out.ExitUsage, "USAGE", "--unset takes: via, password-ref, notes, protected", "cannot unset %q", u)
			}
		}
		if err := connEditLogin(s, fl, f.login, &old, cn, &res); err != nil {
			return err
		}
		if err := checkConn(s, cn); err != nil {
			return err
		}
		if err := guardConnFile(cl, cn); err != nil {
			return err
		}
		if err := guardConnEdit(cl, &old, cn, &res); err != nil {
			return err
		}
		if !cn.Protected {
			if twin := protectedTwinConn(s, cn); twin != "" {
				cn.Protected = true
				res.Warnings = append(res.Warnings, sameTwinWarning(cn.Kind+" resource", cn.Name, twin))
			}
		}
		after, _ := json.Marshal(cn)
		ch := string(before) != string(after)
		if ch {
			cn.UpdatedAt = time.Now().UTC()
		}
		res.Conn, res.Changed = cn, &ch
		return nil
	})
	if err != nil {
		undoPw()
		return err
	}
	return connEditDone(cmd, cl, res)
}

// connEditDone records and prints a conn edit that was saved.
func connEditDone(cmd *cobra.Command, cl *call, res connResult) error {
	if cmd.Flags().Changed("password-ref") {
		res.Warnings = append(res.Warnings, missingSecretWarnings(res.PasswordRef)...)
	}
	if *res.Changed {
		audit(cl, nil, "conn.edit", nil, "", true, map[string]any{"conns": []string{res.Name}, "flags": changedFlags(cmd)})
	}
	cl.out.Print("conn.edit", res, nil)
	return nil
}

// guardConnEdit: an edit that turns a conn's protection off, or changes
// where or how komando logs in to a protected conn, needs --yes. For an AI
// agent, so do the secrets it sends to a new place and the settings that
// turn its network protection down (guardConnSends); one window asks about
// all of it. A new URL first gets the secure default (secureConnURL), noted
// on res.
func guardConnEdit(cl *call, old, cn *store.Conn, res *connResult) error {
	if cn.URL != old.URL {
		if err := secureConnURL(cn, res); err != nil {
			return err
		}
	}
	var actions []string
	if old.Protected && !cn.Protected {
		actions = append(actions, "turning off protection of")
	}
	if old.Protected && (old.URL != cn.URL || old.Via != cn.Via || old.PasswordRef != cn.PasswordRef) {
		actions = append(actions, "changing where or how komando logs in to")
	}
	var why []string
	for _, a := range actions {
		why = append(why, a+" protected conn: "+cn.Name)
	}
	if err := guardLostMasking(cl, old, cn); err != nil {
		return err
	}
	if err := guardConnSends(cl, old, cn, why...); err != nil {
		return err
	}
	for _, a := range actions {
		if err := guardProtection(cl, "conn", a, []string{cn.Name}); err != nil {
			return err
		}
	}
	return nil
}

func connShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show NAME",
		Short: "Show all settings of a conn (secrets as references, never values)",
		Args:  cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			st, err := loadState()
			if err != nil {
				return err
			}
			c, err := findConn(cl, st, args[0])
			if err != nil {
				return err
			}
			cl.out.Print("conn.show", connView{Conn: c, Login: c.LoginMode()}, nil)
			return nil
		}),
	}
}

func connRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm TARGET...",
		Short: "Remove conns (from komando only)",
		Example: `  komando conn rm shop-2
  komando conn rm kind:redis --dry-run`,
		Args: cobra.MinimumNArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			var names, unused []string
			err := updateAskFirst(cl, func(s *store.State) error {
				var prot []string
				names, unused = nil, nil // set afresh on each run (updateAskFirst)
				conns, err := rmConns(cl, s, args)
				if err != nil {
					return err
				}
				for _, c := range conns {
					names = append(names, c.Name)
					if c.Protected {
						prot = append(prot, c.Name)
					}
					if err := guardLostMasking(cl, c, nil); err != nil {
						return err
					}
				}
				if err := guardProtection(cl, "conn", "removing", prot); err != nil {
					return err
				}
				var refs []string
				for _, n := range names {
					refs = append(refs, s.Conns[n].PasswordRef)
					for _, r := range inventory.URLSecretRefs(s.Conns[n].URL) {
						refs = append(refs, "credential:"+r.Name)
					}
					delete(s.Conns, n)
				}
				unused = unusedSecrets(s, refs)
				return nil
			})
			if err != nil {
				return err
			}
			audit(cl, nil, "conn.rm", nil, "", true, map[string]any{"conns": names})
			cl.out.Print("conn.rm", rmResult{Removed: names, SecretsUnused: unused, dryRun: cl.dryRun()}, nil)
			return nil
		}),
	}
}

func connKindsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "kinds",
		Short: "List the conn kinds komando knows and their URL schemes",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			cl.out.Print("conn.kinds", kindList{Kinds: driver.Kinds()}, nil)
			return nil
		}),
	}
}

type kindList struct {
	Kinds []driver.Kind `json:"kinds"`
}

func (l kindList) Text() string {
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tCOMMANDS\tURL EXAMPLE")
	for _, k := range l.Kinds {
		fmt.Fprintf(tw, "%s\tkomando %s\t%s\n", k.Name, k.Family, k.Example)
	}
	tw.Flush()
	return sb.String()
}

// conn test.

type connTestResult struct {
	Conn      string     `json:"conn"`
	OK        bool       `json:"ok"`
	Kind      string     `json:"kind,omitempty"`
	Where     string     `json:"where,omitempty"`
	Via       string     `json:"via,omitempty"`
	Check     string     `json:"check,omitempty"`   // login (db, cache, registry) | tcp | file
	Version   string     `json:"version,omitempty"` // server version, when the login check reads it
	LatencyMS int64      `json:"latency_ms,omitempty"`
	Error     *out.Error `json:"error,omitempty"`
}

func testConn(cl *call, ctx context.Context, st *store.State, c *store.Conn) connTestResult {
	r := connTestResult{Conn: c.Name, Kind: c.Kind, Via: c.Via}
	fail := func(err error) connTestResult {
		r.OK, r.Error = false, toErr(err)
		return r
	}
	if t, err := driver.Parse(c.URL); err == nil {
		r.Where = t.Where()
	}
	t0 := time.Now()
	a, err := openAccess(cl, ctx, st, c)
	if err != nil {
		return fail(err)
	}
	defer a.Close()
	if a.Target.Kind.File {
		r.Check = "file"
		if _, err := os.Stat(inventory.ExpandHome(a.Target.Path)); err != nil {
			return fail(localFileErr("FILE_NOT_FOUND", err, "check the path in the conn URL (`komando conn edit "+c.Name+" --url ...`)"))
		}
	} else {
		r.Check = "tcp"
		dctx, cancel := context.WithTimeout(ctx, sshOpts(cl, st).ConnectTimeout)
		defer cancel()
		dial := a.Dial
		if dial == nil {
			dial = (&net.Dialer{}).DialContext
		}
		nc, err := dial(dctx, "tcp", a.Target.Address)
		if err != nil {
			return fail(unreachable(c, a.Target, err))
		}
		nc.Close()
	}
	// reaching the port is not enough: log in like the real commands do
	if err := loginCheck(cl, ctx, st, c, a, &r); err != nil {
		return fail(err)
	}
	r.OK, r.LatencyMS = true, time.Since(t0).Milliseconds()
	return r
}

// loginCheck logs in to db, cache, queue and registry conns with their stored
// password and reads the server version where that is cheap. Other kinds
// keep the reachability check (a cluster check logs in to clusters).
func loginCheck(cl *call, ctx context.Context, st *store.State, c *store.Conn, a *access, r *connTestResult) error {
	cctx, cancel := context.WithTimeout(ctx, sshOpts(cl, st).ConnectTimeout)
	defer cancel()
	switch a.Target.Kind.Family {
	case "db":
		if a.Target.Kind.Name == "mongodb" {
			return mongoLogin(cl, cctx, c, a, r)
		}
		db, err := dbx.Open(cctx, c.URL, a.Target, a.Password, a.Dial, true, "komando/"+actor(cl))
		if err != nil {
			return viaTimeout(c, err)
		}
		defer db.Close()
		q := map[string]string{"postgres": "select version()", "mysql": "select version()", "sqlite": "select sqlite_version()",
			"sqlserver":  "select concat('SQL Server ', serverproperty('ProductVersion'), ' ', serverproperty('Edition'))",
			"oracle":     "select max(product) || ' ' || max(version_full) from product_component_version",
			"clickhouse": "select concat('ClickHouse ', version())",
			"snowflake":  "select 'Snowflake ' || current_version()",
			"bigquery":   "select 'BigQuery'"}[a.Target.Kind.Name]
		if q != "" {
			_ = db.QueryRowContext(cctx, q).Scan(&r.Version)
		}
	case "cache":
		rc, err := cachex.OpenStore(cctx, a.Target, a.Password, a.Dial, sshOpts(cl, st).ConnectTimeout)
		if err != nil {
			return err
		}
		defer rc.Close()
		section := "server"
		if a.Target.Kind.Name == "memcached" {
			section = ""
		}
		if info, err := rc.Info(cctx, section); err == nil {
			r.Version = cachex.SummarizeFor(a.Target.Kind.Name, info).Version
		}
	case "queue":
		q, err := openQueue(cl, cctx, c, a, sshOpts(cl, st).ConnectTimeout)
		if err != nil {
			return viaTimeout(c, err)
		}
		defer q.Close()
		if inf, err := q.Info(cctx); err == nil {
			r.Version = inf.Version
		}
	case "registry":
		rg, closeFn, err := openRegistry(cl, cctx, st, c)
		if err != nil {
			return err
		}
		defer closeFn()
		if err := rg.Ping(cctx); err != nil {
			return registryErr(err)
		}
	default:
		return nil
	}
	r.Check = "login"
	return nil
}

// viaTimeout names the conn's --via path in a "connecting to ADDRESS timed
// out" error, so the message says where komando waited: "connecting to
// 10.0.0.5:5432 via office-vpn timed out". Other errors pass unchanged.
func viaTimeout(c *store.Conn, err error) error {
	var e *out.Error
	if c.Via == "" || !errors.As(err, &e) || e.Code != "TIMEOUT" {
		return err
	}
	if addr, ok := strings.CutSuffix(e.Message, " timed out"); ok && strings.HasPrefix(addr, "connecting to ") {
		e.Message = addr + " via " + strings.Join(inventory.ViaChain(c.Via), " → ") + " timed out"
	}
	return err
}

func unreachable(c *store.Conn, t driver.Target, err error) *out.Error {
	if errors.Is(err, context.DeadlineExceeded) {
		e := out.Errf(out.ExitTimeout, "TIMEOUT", "the port may be firewalled; check the address or raise --connect-timeout", "connecting to %s timed out", t.Address)
		_ = viaTimeout(c, e)
		return e
	}
	hint := "check the address and port; if it is only reachable from a server, set `komando conn edit " + c.Name + " --via SERVER`"
	if steps := inventory.ViaChain(c.Via); len(steps) > 0 {
		last := steps[len(steps)-1]
		hint = "the address is resolved on " + last + "; check it from there with `komando host ssh exec " + last + " -- nc -z HOST PORT`"
		if st, err := loadState(); err == nil {
			if _, isVpn := st.Vpns[last]; isVpn {
				hint = "the address is reached through VPN " + last + "; check the VPN with `komando test " + last + "` and the address in the conn URL"
			}
		}
	}
	return out.Errf(out.ExitConnect, "CONN_UNREACHABLE", hint, "cannot reach %s: %v", t.Address, err)
}

// kindExample gives a URL error without a hint of its own an example of
// that kind's URL, instead of the command's example of another kind.
func kindExample(raw string, err error) error {
	var e *out.Error
	scheme, _, ok := strings.Cut(raw, ":")
	if !ok || !errors.As(err, &e) || e.Code != "USAGE" || e.Hint != out.UsageHint {
		return err
	}
	for _, k := range driver.Kinds() {
		for _, s := range k.Schemes {
			if strings.EqualFold(s, scheme) && k.Example != "" {
				e.Hint = "a " + k.Name + " URL looks like " + k.Example
				return e
			}
		}
	}
	return err
}

// connAddKinds are the `komando KIND add` shortcuts for `conn add`: the
// same command, under the word a person looks for first. Typed alone at a
// terminal, each opens the guided form for that kind only.
var connAddKinds = map[string]struct{ what, form, example string }{
	"db":       {"database", "Database", "komando database postgres add prod-db postgres://app@10.0.0.5:5432/app --via web1 --ask-password"},
	"cache":    {"cache", "Cache", "komando cache redis add prod-redis redis://default@10.0.0.7:6379/0 --via web1 --ask-password"},
	"queue":    {"message queue", "Message queues", "komando queue kafka add orders kafka://10.0.0.8:9092 --via web1"},
	"storage":  {"file storage", "File storage", "komando storage s3 add backups 's3://AKIAEXAMPLE@my-bucket/db?region=eu-west-1' --ask-password"},
	"cluster":  {"cluster", "Kubernetes", "komando cluster kubernetes add prod-k8s k8s://api.cluster.example:6443 --credential prod-kubeconfig"},
	"registry": {"image registry", "Container registry", "komando registry oci add ghcr registry://myuser@ghcr.io --ask-password"},
}

// addKindFits refuses a URL of another area in `komando KIND add`
// (registry oci add k8s://...), and a Kubernetes conn without its kubeconfig,
// which could never log in.
func addKindFits(family, raw, passwordRef string) error {
	t, err := driver.Parse(normConnURL(strings.TrimSpace(raw)))
	if err != nil {
		if family == "cluster" && strings.HasPrefix(raw, "ssh://") {
			return out.Errf(out.ExitUsage, "USAGE", "add it with `komando host ssh add NAME user@address`; cluster commands then take its name",
				"a Docker Swarm is reached through its manager server, which is a server, not a conn")
		}
		return nil // conn add says what is wrong with it
	}
	if t.Kind.Family != family { // `cache redis add` must not quietly save a database
		return out.Errf(out.ExitUsage, "WRONG_KIND", "add it with `"+entryPath(t.Kind)+" add` (or `komando conn add`)",
			"%s is a %s URL, not one for `komando %s add`", raw, t.Kind.Name, family)
	}
	if slices.Contains(connKindNeeds(family, t.Kind), "password-ref") && passwordRef == "" {
		return out.Errf(out.ExitUsage, "USAGE", "bring the cluster in with `komando import kubeconfig FILE` (one conn per context), or store the kubeconfig with `komando credential password add NAME` and pass --credential NAME",
			"a Kubernetes conn logs in with a whole kubeconfig, which %s alone does not give", raw)
	}
	return nil
}

// connAddCmdFor is `komando KIND add`: conn add with help for one kind.
func connAddCmdFor(kind string) *cobra.Command {
	k := connAddKinds[kind]
	c := connAddCmd()
	c.Short = "Add " + article(k.what) + " " + k.what
	c.Long = "Same as `komando conn add NAME URL`, for " + article(k.what) + " " + k.what + ".\n\nSaves " + article(k.what) + " " + k.what + " under a short name. Typed alone at a terminal, it asks\nstep by step. The URL scheme sets the kind: `komando conn kinds` lists them."
	c.Example = "  " + k.example
	if kind == "cluster" {
		c.Long += "\n\nA Kubernetes cluster usually comes in with `komando import kubeconfig FILE`\n(one conn per context). Here its kubeconfig must be in the vault already\n(--credential NAME). A Docker Swarm manager is a server: `komando host add`."
	}
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 2 {
			ref, _ := cmd.Flags().GetString("password-ref")
			if err := addKindFits(kind, args[1], ref); err != nil {
				return err
			}
		}
		if len(args) > 0 {
			return run(cmd, args)
		}
		return out.Errf(out.ExitUsage, "USAGE",
			"for example: "+k.example+". A person can type `komando "+kind+" add` alone at a terminal to be asked step by step",
			"komando %s add needs a name and a URL", kind)
	}
	return c
}

// connEditLogin applies conn edit --login: a stored password it lets go of
// stays in the vault, named in secrets_unused when nothing else uses it.
func connEditLogin(s *store.State, fl *pflag.FlagSet, login string, old, cn *store.Conn, res *connResult) error {
	if fl.Changed("password-ref") && cn.PasswordRef != "" {
		cn.Login = "" // a stored password: komando no longer asks each time
	}
	if !fl.Changed("login") {
		return nil
	}
	if err := applyConnLogin(cn, login); err != nil {
		return err
	}
	if old.PasswordRef != "" && cn.PasswordRef == "" {
		res.SecretsUnused = unusedSecrets(s, []string{old.PasswordRef})
		res.Warnings = append(res.Warnings, unlinkedWarnings(res.SecretsUnused)...)
	}
	return nil
}

// connEditConflicts refuses a conn edit whose flags contradict each other,
// before --ask-password asks for anything.
func connEditConflicts(fl *pflag.FlagSet, name string, f *connFlags, askPw bool) error {
	if err := editConflicts(fl, f.unset, map[string]string{"via": "via", "password-ref": "password-ref", "notes": "notes", "protected": "protected"},
		[][2][]string{{f.addGroups, f.rmGroups}, {f.addTags, f.rmTags}}); err != nil {
		return err
	}
	return connLoginConflict(fl, name, f.login, askPw, false)
}

// connAddAskFirst asks conn add's questions outside the store's lock,
// about a copy of cn made as the step makes it (secureConnURL), so the step
// asks the same questions and finds them answered; cn is not changed.
func connAddAskFirst(cl *call, name string, force bool, cn *store.Conn) error {
	return askFirst(cl, func(s *store.State) error {
		if err := checkNewName(cl, s, "conn", name, force); err != nil {
			return err
		}
		old := s.Conns[name]
		if err := guardLostMasking(cl, old, cn); err != nil {
			return err
		}
		c := *cn
		c.Labels, c.Options = maps.Clone(cn.Labels), maps.Clone(cn.Options)
		if err := secureConnURL(&c, &connResult{}); err != nil {
			return err
		}
		return guardConnSends(cl, old, &c)
	})
}

// connAddSave asks conn add's questions outside the store's lock, then
// saves cn under it, checking again (the step finds the answers given).
// replaced says whether a conn of that name was there, kept whether it was
// protected (cn keeps the mark).
func connAddSave(cl *call, name string, force bool, cn *store.Conn, res *connResult) (replaced, kept bool, err error) {
	if err := connAddAskFirst(cl, name, force, cn); err != nil {
		return false, false, err
	}
	err = storeUpdate(cl, func(s *store.State) error {
		if err := checkNewName(cl, s, "conn", name, force); err != nil {
			return err
		}
		old := s.Conns[name]
		replaced = old != nil
		if err := cmp.Or(checkConn(s, cn), guardLostMasking(cl, old, cn)); err != nil {
			return err
		}
		if err := guardConnFile(cl, cn); err != nil {
			return err
		}
		if err := secureConnURL(cn, res); err != nil {
			return err
		}
		if err := guardConnSends(cl, old, cn); err != nil {
			return err
		}
		if twin := protectedTwinConn(s, cn); twin != "" && !cn.Protected {
			cn.Protected = true
			res.Warnings = append(res.Warnings, sameTwinWarning(cn.Kind+" resource", name, twin))
		}
		kept = old != nil && old.Protected
		if kept {
			cn.Protected = true // a replace keeps the protected mark
		}
		s.Conns[name] = cn
		return nil
	})
	return replaced, kept, err
}
