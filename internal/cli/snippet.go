package cli

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// Built-in recipes.

type recipe struct {
	Name     string            `json:"name"`
	Category string            `json:"category"`
	Desc     string            `json:"description"`
	Cmd      string            `json:"command"`
	Sudo     bool              `json:"sudo,omitempty"`
	Mutating bool              `json:"mutating,omitempty"`
	Params   map[string]string `json:"params,omitempty"` // name -> default ("" = required)
}

// recipes are the built-in diagnostics; most of them only read.
var recipes = []recipe{
	{Name: "health", Category: "system", Desc: "One-shot health summary: uptime, load, memory, disk, failed units", Cmd: `uptime; echo; free -m 2>/dev/null; echo; df -hP -x tmpfs -x devtmpfs -x overlay 2>/dev/null; echo; systemctl --failed --no-legend 2>/dev/null | head -20`},
	{Name: "disk", Category: "system", Desc: "Filesystem usage", Cmd: `df -hP -x tmpfs -x devtmpfs -x overlay -x squashfs`},
	{Name: "inodes", Category: "system", Desc: "Inode usage", Cmd: `df -iP -x tmpfs -x devtmpfs -x overlay -x squashfs`},
	{Name: "big-dirs", Category: "system", Desc: "Largest directories under a path", Cmd: `du -xh --max-depth={{depth}} {{path}} 2>/dev/null | sort -rh | head -n {{limit}}`, Sudo: true, Params: map[string]string{"path": "/", "depth": "2", "limit": "20"}},
	{Name: "big-files", Category: "system", Desc: "Largest files under a path", Cmd: `find {{path}} -xdev -type f -size +{{min}} -printf '%s\t%p\n' 2>/dev/null | sort -rn | head -n {{limit}} | awk -F'\t' '{printf "%.1fM\t%s\n", $1/1048576, $2}'`, Sudo: true, Params: map[string]string{"path": "/", "min": "100M", "limit": "20"}},
	{Name: "memory", Category: "system", Desc: "Memory and swap", Cmd: `free -m; echo; vmstat 1 2 | tail -1`},
	{Name: "top-cpu", Category: "process", Desc: "Top processes by CPU", Cmd: `ps -eo pid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n {{limit}}`, Params: map[string]string{"limit": "15"}},
	{Name: "top-mem", Category: "process", Desc: "Top processes by memory", Cmd: `ps -eo pid,user,%mem,rss,etime,cmd --sort=-rss | head -n {{limit}}`, Params: map[string]string{"limit": "15"}},
	{Name: "process", Category: "process", Desc: "Find processes by name pattern", Cmd: `ps -eo pid,ppid,user,%cpu,%mem,etime,cmd | grep -i -- {{pattern}} | grep -v grep`, Params: map[string]string{"pattern": ""}},
	{Name: "oom", Category: "process", Desc: "Recent out-of-memory kills", Cmd: `(journalctl -k --since {{since}} --no-pager 2>/dev/null || dmesg -T 2>/dev/null) | grep -iE 'out of memory|oom-kill|killed process' | tail -n 50`, Sudo: true, Params: map[string]string{"since": "-24h"}},
	{Name: "connections", Category: "network", Desc: "TCP connection counts by state and top remote IPs", Cmd: `ss -Htan | awk '{print $1}' | sort | uniq -c | sort -rn; echo; ss -Htn state established | awk '{split($4,a,":"); print a[1]}' | sort | uniq -c | sort -rn | head -n 10`},
	{Name: "firewall", Category: "network", Desc: "Firewall status (ufw / firewalld / nftables / iptables)", Cmd: `if command -v ufw >/dev/null; then ufw status verbose; elif command -v firewall-cmd >/dev/null; then firewall-cmd --list-all; elif command -v nft >/dev/null; then nft list ruleset; else iptables -S; fi`, Sudo: true},
	{Name: "auth-failures", Category: "security", Desc: "Failed SSH logins", Cmd: `(journalctl -u ssh -u sshd --since {{since}} --no-pager 2>/dev/null || cat /var/log/auth.log /var/log/secure 2>/dev/null) | grep -iE 'failed password|invalid user|authentication failure' | tail -n {{limit}}`, Sudo: true, Params: map[string]string{"since": "-24h", "limit": "50"}},
	{Name: "last-logins", Category: "security", Desc: "Recent logins", Cmd: `last -n {{limit}} -a 2>/dev/null || lastlog | head -n {{limit}}`, Params: map[string]string{"limit": "20"}},
	{Name: "sudoers", Category: "security", Desc: "Users with sudo/wheel and sudoers rules", Cmd: `getent group sudo wheel admin 2>/dev/null; echo; grep -rhv '^\s*#' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -v '^\s*$'`, Sudo: true},
	{Name: "sshd-config", Category: "security", Desc: "Effective sshd security settings", Cmd: `sshd -T 2>/dev/null | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|x11forwarding|allowusers|allowgroups|maxauthtries) '`, Sudo: true},
	{Name: "nginx-test", Category: "web", Desc: "Validate nginx config", Cmd: `nginx -t 2>&1`, Sudo: true},
	{Name: "nginx-sites", Category: "web", Desc: "nginx server_names and listen directives", Cmd: `nginx -T 2>/dev/null | grep -E '^\s*(server_name|listen|root|proxy_pass)\s' | sed 's/^\s*//' | sort | uniq -c`, Sudo: true},
	{Name: "apache-test", Category: "web", Desc: "Validate apache config", Cmd: `(apachectl configtest || apache2ctl configtest) 2>&1`, Sudo: true},
	{Name: "time-sync", Category: "system", Desc: "Clock / NTP sync status", Cmd: `timedatectl 2>/dev/null || date`},
	{Name: "cron-all", Category: "system", Desc: "All cron entries (system + users)", Cmd: `cat /etc/crontab 2>/dev/null; ls /etc/cron.d 2>/dev/null; for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u "$u" 2>/dev/null | grep -v '^#'); [ -n "$c" ] && printf '## %s\n%s\n' "$u" "$c"; done; systemctl list-timers --no-pager 2>/dev/null | head -n 30`, Sudo: true},
	{Name: "drop-caches", Category: "maintenance", Desc: "Free page cache (safe but causes I/O)", Cmd: `sync && echo 3 > /proc/sys/vm/drop_caches && free -m`, Sudo: true, Mutating: true},
	{Name: "journal-vacuum", Category: "maintenance", Desc: "Shrink systemd journal to a size", Cmd: `journalctl --vacuum-size={{size}}`, Sudo: true, Mutating: true, Params: map[string]string{"size": "500M"}},
	{Name: "apt-clean", Category: "maintenance", Desc: "Clean apt cache and autoremove", Cmd: `apt-get clean && apt-get -y autoremove`, Sudo: true, Mutating: true},
}

var tmplRe = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=([^}]*))?\}\}`)

// render substitutes {{name}} (shell-quoted). Defaults come from params or
// inline {{name=default}}; missing required params are an error. A --var
// value may not start with "-": quotes do not stop find or curl from
// reading it as an option (find '-delete' deletes). A number or a relative
// time (-5, -2h) is fine.
func render(tmpl string, defaults map[string]string, vars map[string]string) (string, error) {
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if v := vars[name]; strings.HasPrefix(v, "-") && !(len(v) > 1 && v[1] >= '0' && v[1] <= '9') {
			return "", out.Errf(out.ExitUsage, "OPTION_LIKE_VAR", "for a path that starts with -, write ./"+v,
				"the value of %s may not start with '-' (%q would be read as an option)", name, v)
		}
	}
	var missing []string
	res := tmplRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		sub := tmplRe.FindStringSubmatch(m)
		name := sub[1]
		if v, ok := vars[name]; ok {
			return sshx.Q(v)
		}
		if d, ok := defaults[name]; ok && d != "" {
			return sshx.Q(d)
		}
		if strings.Contains(m, "=") {
			return sshx.Q(sub[2])
		}
		missing = append(missing, name)
		return m
	})
	if len(missing) > 0 {
		return "", out.Usage("missing blank(s): %s (fill in with --var NAME=VALUE)", strings.Join(dedupe(missing), ", "))
	}
	return res, nil
}

// recipeBlanks lists the {{blanks}} of a recipe, sorted.
func recipeBlanks(r recipeRow) []string {
	seen := map[string]bool{}
	for _, m := range tmplRe.FindAllStringSubmatch(r.Command, -1) {
		seen[m[1]] = true
	}
	for k := range r.Params {
		seen[k] = true
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// checkVars refuses a --var the recipe has no blank for (a typo would
// otherwise run the recipe with its default).
func checkVars(r recipeRow, kv map[string]string) error {
	blanks := recipeBlanks(r)
	for k := range kv {
		if !slices.Contains(blanks, k) {
			has := "it has no blanks"
			if len(blanks) > 0 {
				has = "its blanks: " + strings.Join(blanks, ", ")
			}
			return out.Errf(out.ExitUsage, "UNKNOWN_VAR", "see the snippet with `komando snippet list`",
				"snippet %s has no blank named %q (%s)", r.Name, k, has)
		}
	}
	return nil
}

type recipeList struct {
	Count   int         `json:"count"`
	Recipes []recipeRow `json:"recipes"`
}

func (l recipeList) Text() string {
	if len(l.Recipes) == 0 {
		return "no snippets in this category: `komando snippet list` shows them all\n"
	}
	rows := [][]string{}
	for _, r := range l.Recipes {
		cat := r.Category
		if !r.Builtin {
			cat = "saved"
		}
		desc := r.Desc
		if desc == "" {
			desc = r.Command
		}
		if b := recipeBlanks(r); len(b) > 0 {
			desc += " [" + strings.Join(b, ", ") + "]"
		}
		rows = append(rows, []string{r.Name, cat, term.YesCell(r.ReadOnly), desc})
	}
	return textTable([]string{"name", "category", "read only", "description"}, rows)
}

// The recipe command.

// A recipe is a saved command with {{blanks}}. The built-in ones (health,
// disk, oom, ...) and the ones people save live in one list, under one
// command (docs/design/principles.md, section 12).

type recipeRow struct {
	Name     string            `json:"name"`
	Builtin  bool              `json:"builtin"`
	Category string            `json:"category,omitempty"`
	Desc     string            `json:"description,omitempty"`
	Command  string            `json:"command"`
	Sudo     bool              `json:"sudo,omitempty"`
	ReadOnly bool              `json:"read_only"`
	Params   map[string]string `json:"params,omitempty"`
}

// recipeNotFound is the error for a recipe that is not there.
func recipeNotFound(name string) *out.Error { return out.NotFound("recipe", name) }

func builtinRecipe(name string) *recipe {
	for i := range recipes {
		if recipes[i].Name == name {
			return &recipes[i]
		}
	}
	return nil
}

// findRecipe looks up a saved recipe first, then a built-in one.
func findRecipe(st *store.State, name string) (recipeRow, bool) {
	if s, ok := st.Snippets[name]; ok {
		return recipeRow{Name: s.Name, Desc: s.Description, Command: s.Command, Sudo: s.Sudo, ReadOnly: s.ReadOnly}, true
	}
	if r := builtinRecipe(name); r != nil {
		return recipeRow{Name: r.Name, Builtin: true, Category: r.Category, Desc: r.Desc, Command: r.Cmd, Sudo: r.Sudo, ReadOnly: !r.Mutating, Params: r.Params}, true
	}
	return recipeRow{}, false
}

// The snippet leaves run today's recipe commands (runBody).
func init() {
	for verb, body := range map[string]func() *cobra.Command{"create": recipeAddCmd, "exec": recipeRunCmd, "list": recipeListCmd,
		"show": snippetShowCmd, "remove": recipeRmCmd} {
		handlers[capability.Key{Type: "snippet", Verb: verb}] = bodyHandler(body)
	}
	moveType("snippet")
	cmdKeys["snippet"] = safetyKey{typ: "snippet"} // the noun has the key of its type, whatever order the init functions run in
	delete(cmdKeys, "recipe")
}

// snippetCmd is the bare noun; its commands come from the table.
func snippetCmd() *cobra.Command {
	return &cobra.Command{Use: "snippet", Short: "Ready-made and saved commands: run them, save your own"}
}

// snippetShowCmd is today's snippet show: the list for one snippet.
func snippetShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show NAME",
		Short: "Show one snippet: its command, blanks and whether it needs sudo",
		Args:  cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			st, err := loadState()
			if err != nil {
				return err
			}
			if b, ok := builtinSnippets.Lookup(args[0]); ok && snippetsOn {
				cl.out.Print("snippet.show", recipeList{Count: 1, Recipes: []recipeRow{snippetRow(b)}}, nil)
				return nil
			}
			r, ok := findRecipe(st, args[0])
			if !ok {
				return recipeNotFound(args[0])
			}
			cl.out.Print("snippet.show", recipeList{Count: 1, Recipes: []recipeRow{r}}, nil)
			return nil
		}),
	}
}

// snippetRow is a built-in snippet as snippet show lists it. A client
// snippet has no text: it reads through an API, not a command line.
func snippetRow(b snippet.Builtin) recipeRow {
	r := recipeRow{Name: b.Name, Builtin: true, Category: "snippet", Desc: "built-in snippet for " + b.Type + " entries; replaces `komando " + b.Replaces + "`",
		Command: b.Text[snippet.Unix], Sudo: b.Sudo, ReadOnly: !snippet.Mutating(b)}
	for _, v := range b.Vars {
		if r.Params == nil {
			r.Params = map[string]string{}
		}
		r.Params[v.Name] = v.Default
	}
	return r
}

func recipeListCmd() *cobra.Command {
	var category string
	var limit int
	c := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List built-in and saved snippets",
		Args:    cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			if err := checkRecipeCategory(category); err != nil {
				return err
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			rows := []recipeRow{}
			for _, s := range st.Snippets {
				if r, _ := findRecipe(st, s.Name); category == "" || category == "saved" {
					rows = append(rows, r)
				}
			}
			for _, b := range recipes {
				if r, _ := findRecipe(st, b.Name); r.Builtin && (category == "" || category == b.Category) {
					rows = append(rows, r)
				}
			}
			// by name; the category column says which are your own ("saved")
			sort.SliceStable(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
			rows = cutRows(cl, rows, limit)
			cl.out.Print("snippet.list", recipeList{Count: len(rows), Recipes: rows}, nil)
			return nil
		}),
	}
	c.Flags().StringVar(&category, "category", "", "only this category (or \"saved\" for your own)")
	limitFlag(c, &limit, 0, "snippets")
	return c
}

func recipeAddCmd() *cobra.Command {
	var desc string
	var sudo, readOnly, overwrite bool
	c := &cobra.Command{
		Use:   "add NAME COMMAND",
		Short: "Save a command as a snippet with blanks to fill in",
		Example: `  komando snippet create deploy-app 'cd /srv/{{app}} && git pull && systemctl restart {{app}}' --needs-sudo
  komando snippet create disk-usage 'df -h {{path=/}}' --read-only`,
		Args: cobra.ExactArgs(2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if err := inventory.ValidName("snippet", args[0]); err != nil {
				return err
			}
			if builtinRecipe(args[0]) != nil {
				return out.Errf(out.ExitConflict, "SNIPPET_BUILTIN", "pick another name; see `komando snippet list`", "%q is a built-in snippet", args[0])
			}
			if _, ok := builtinSnippets.Lookup(args[0]); ok && snippetsOn {
				return out.Errf(out.ExitConflict, "SNIPPET_BUILTIN", "pick another name; the built-in snippet runs with `komando snippet exec "+args[0]+" TARGET`", "%q is a built-in snippet", args[0])
			}
			s := &store.Snippet{Name: args[0], Command: args[1], Description: desc, Sudo: sudo, ReadOnly: readOnly, CreatedAt: time.Now().UTC()}
			if s.ReadOnly {
				if err := checkReadOnly(cl, s.Command); err != nil {
					return err
				}
			}
			// marking someone's recipe read-only lets it skip --yes on
			// protected servers, so replacing one that way needs --yes. A
			// person is asked before the state is locked (other komando
			// commands would wait for the answer), then it is checked again.
			makesReadOnly := func(st *store.State) bool {
				old, ok := st.Snippets[s.Name]
				return ok && !old.ReadOnly && s.ReadOnly
			}
			approved := false
			if st0, err := loadState(); err == nil && overwrite && makesReadOnly(st0) {
				if err := guardSafety(cl, "marking the existing snippet "+s.Name+" read-only"); err != nil {
					return err
				}
				approved = true
			}
			err := storeUpdate(cl, func(st *store.State) error {
				if _, ok := st.Snippets[s.Name]; ok && !overwrite {
					return out.Errf(out.ExitConflict, "SNIPPET_EXISTS", "see it with `komando snippet show NAME`, or pass --overwrite to replace it", "snippet %q exists", s.Name)
				}
				if makesReadOnly(st) && !approved {
					return out.Errf(out.ExitConflict, "SNIPPET_CHANGED", "run it again",
						"snippet %q changed while komando was starting", s.Name)
				}
				st.Snippets[s.Name] = s
				return nil
			})
			if err != nil {
				return err
			}
			// no target yet: the stricter rule, PowerShell's (hidden whole when it looks secret)
			auditRun(cl, nil, "snippet.create", nil, out.StoreRun([]string{s.Command}, out.RunPowerShell), true, map[string]any{"recipe": s.Name, "read_only": s.ReadOnly})
			cl.out.Print("snippet.create", textAs{s, textBlob(changeSay(cl, "save", "snippet "+s.Name, ""))}, nil)
			return nil
		}),
	}
	c.Flags().StringVar(&desc, "desc", "", "what the snippet does, in a few words (shown in snippet list)")
	c.Flags().BoolVar(&sudo, "needs-sudo", false, "the snippet runs with sudo")
	c.Flags().BoolVar(&readOnly, "read-only", false, "the snippet only reads, so protected servers don't need --yes")
	c.Flags().BoolVar(&overwrite, "overwrite", false, "replace a snippet with the same name")
	return c
}

func recipeRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm NAME",
		Short: "Remove a saved snippet (from komando only)",
		Args:  cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if builtinRecipe(args[0]) != nil {
				return out.Errf(out.ExitConflict, "SNIPPET_BUILTIN", "remove one of your own snippets instead; see `komando snippet list --category saved`", "%q is a built-in snippet and cannot be removed", args[0])
			}
			err := storeUpdate(cl, func(st *store.State) error {
				if _, ok := st.Snippets[args[0]]; !ok {
					return recipeNotFound(args[0])
				}
				delete(st.Snippets, args[0])
				return nil
			})
			if err != nil {
				return err
			}
			say := textBlob(changeSay(cl, "remove", "snippet "+args[0], ""))
			if cl.dryRun() {
				cl.out.Print("snippet.remove", textAs{map[string]any{"would_remove": args[0]}, say}, nil)
				return nil
			}
			cl.out.Print("snippet.remove", textAs{map[string]any{"removed": args[0]}, say}, nil)
			return nil
		}),
	}
}

func recipeRunCmd() *cobra.Command {
	var vars []string
	var noSudo bool
	c := &cobra.Command{
		Use:     "run NAME TARGET",
		Short:   "Run a snippet on servers",
		Example: "  komando snippet exec health @web\n  komando snippet exec disk web1\n  komando snippet exec deploy-app @web --var app=shop",
		Args:    cobra.ExactArgs(2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if b, ok := builtinSnippets.Lookup(args[0]); ok && snippetsOn {
				st, err := loadState()
				if err != nil {
					return err
				}
				if _, saved := st.Snippets[args[0]]; saved {
					return out.Errf(out.ExitConflict, "SNIPPET_NAME_CONFLICT", "save your snippet under another name with `komando snippet create NAME COMMAND`, then `komando snippet remove "+args[0]+"`; the built-in runs with `komando snippet exec "+args[0]+" TARGET`",
						"the saved snippet %q has the name of a built-in snippet, so it cannot run", args[0])
				}
				kv, err := parseKV(vars)
				if err != nil {
					return err
				}
				return runSnippet(cl, cmd.Context(), b, args[1], kv, noSudo)
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			r, ok := findRecipe(st, args[0])
			if !ok {
				e := recipeNotFound(args[0])
				_, swapped := findRecipe(st, args[1])
				if !swapped && snippetsOn {
					_, swapped = builtinSnippets.Lookup(args[1])
				}
				if swapped && knownTarget(cl, args[0]) {
					e.Hint = "the snippet name goes first, then the target: `komando snippet exec " + args[1] + " " + args[0] + "`"
				}
				return e
			}
			kv, err := parseKV(vars)
			if err != nil {
				return err
			}
			if err := checkVars(r, kv); err != nil {
				return err
			}
			command, err := render(r.Command, r.Params, kv)
			if err != nil {
				return err
			}
			// read-only skips the protected-server question only for a
			// command komando knows only reads: a filled-in command that
			// writes, or that komando cannot confirm only reads, runs as
			// a change, so a protected server asks for --yes
			mutating := !r.ReadOnly || readOnlyMutates(command, nil)
			// the approval window shows what runs, not only the recipe's
			// name: a stored recipe can be replaced between two runs
			sudo := r.Sudo && !noSudo
			noteApprovalBody(cl, "the command of snippet "+r.Name+map[bool]string{true: ", which runs with sudo", false: ""}[sudo], []byte(command))
			return runFleet(cl, cmd.Context(), "snippet.exec", args[1], command, nil, execOpts{sudo: sudo, recipe: r.Name, exitMap: orSudo(soleHost(cl, args[1]), nil)}, mutating)
		}),
	}
	c.Flags().StringArrayVar(&vars, "var", nil, "fill in a blank: NAME=VALUE (repeatable)")
	c.Flags().BoolVar(&noSudo, "no-sudo", false, "do not use sudo even if the snippet asks for it")
	return c
}

// checkRecipeCategory refuses a --category no recipe has, so a typo is not
// an empty list.
func checkRecipeCategory(c string) error {
	if c == "" || c == "saved" {
		return nil
	}
	cats := []string{}
	for _, r := range recipes {
		if r.Category == c {
			return nil
		}
		if !slices.Contains(cats, r.Category) {
			cats = append(cats, r.Category)
		}
	}
	sort.Strings(cats)
	return out.Usage("no category %q: use %s, or saved for your own", c, strings.Join(cats, ", "))
}

// The ready-made snippets (design: komando ready-made snippets, S1).

// snippetsOn turns the ready-made snippets on: snippet exec reads a built-in
// name as the built-in before it looks for a recipe of that name.
var snippetsOn = true

// builtinSnippets are the ready-made snippets.
var builtinSnippets = mustSnippets(builtinLists()...)

// builtinLists are the ready-made snippets, one list per command they
// replace. Each list lives in that command's file and moves with its
// package (M5 cache, M9 database, M10 cluster, M11 host).
func builtinLists() [][]snippet.Builtin {
	return [][]snippet.Builtin{factsSnippets(), factsOnlySnippets(), svcSnippets(), dockerSnippets(), dockerPruneSnippets(), logsSnippets(), pkgSnippets(), pkgSecSnippets(), helmSnippets()}
}

func mustSnippets(lists ...[]snippet.Builtin) *snippet.Registry {
	r, err := snippet.New(lists...)
	if err != nil {
		panic(err) // a definition the engine refuses is a bug the tests show
	}
	return r
}

// snippetRun is a snippet's output as the run result today's parsers read.
func snippetRun(o snippet.Output) *sshx.RunResult {
	return &sshx.RunResult{Stdout: o.Stdout, Stderr: o.Stderr, ExitCode: o.ExitCode}
}

// snippetFamily is the shell a host's text is written for.
func snippetFamily(h *store.Host) snippet.Family {
	if h.Windows() {
		return snippet.Windows
	}
	return snippet.Unix
}

// runSnippet runs a text built-in on hosts through runOps, the path of
// the module commands: the filled text goes through guard with the exec
// rules (policy.Check, like a typed exec line), protected servers ask for a
// change, and the result is masked when it is printed.
func runSnippet(cl *call, ctx context.Context, b snippet.Builtin, target string, kv map[string]string, noSudo bool) error {
	if err := snippet.RefuseNoSudo(b, noSudo); err != nil {
		return err
	}
	if b.Run != nil {
		return runClientSnippet(cl, ctx, b, target, kv)
	}
	if b.Type != "host" || b.Text == nil {
		return snippet.TypeUnsupported(b, target, "host")
	}
	st, err := loadState()
	if err != nil {
		return err
	}
	hosts, err := resolveTargets(cl, st, target)
	if err != nil {
		return err
	}
	// fill before anything runs: a bad variable or a family with no text
	// stops the whole run
	text := map[snippet.Family]string{}
	for _, h := range hosts {
		f := snippetFamily(h)
		if _, done := text[f]; done {
			continue
		}
		if text[f], err = snippet.Fill(b, f, kv); err != nil {
			return err
		}
	}
	if err := snippetTierStop(cl, st, b, nil); err != nil {
		auditRun(cl, st, "snippet.exec", hostNames(hosts), opsRecord(opsSpec{display: "snippet " + b.Name, command: text[snippet.Unix], win: text[snippet.Windows]}, hosts), false, map[string]any{"blocked": toErr(err).Code})
		return err
	}
	parse := func(f snippet.Family) func(*store.Host, *sshx.RunResult) (any, *out.Error) {
		return func(_ *store.Host, r *sshx.RunResult) (any, *out.Error) {
			d, perr := snippet.Parse(b, f, snippet.Output{Stdout: r.Stdout, Stderr: r.Stderr, ExitCode: r.ExitCode, Truncated: r.StdoutTruncated, KeyExchange: r.KeyExchange})
			if r.StdoutTruncated {
				d = cutWarning(d)
			}
			return d, perr
		}
	}
	data, worst, fails, err := collectOps(cl, ctx, opsSpec{name: "snippet.exec", target: target, display: "snippet " + b.Name,
		command: text[snippet.Unix], win: text[snippet.Windows], mutating: snippet.Mutating(b), sudo: b.Sudo && !noSudo,
		parse: parse(snippet.Unix), winParse: parse(snippet.Windows)})
	if err != nil || data == nil {
		return err
	}
	rows := make([]snippet.Data, len(data.Results))
	for i, r := range data.Results {
		rows[i] = snippet.NewData(b, r.Host, r.Data, r.Error, r.ExitCode, r.Warnings)
	}
	var shown any = snippetFleet{Results: rows, Summary: data.Summary}
	if len(rows) == 1 {
		shown = rows[0]
	}
	return finishFleet(cl, "snippet.exec", shown, runSummary{fleetSummary: data.Summary}, worst, fails)
}

// cutWarning adds to a snippet's result d, read from output the cap cut,
// the warning that it is not whole. The log snippets say so in their own
// truncated field, and no result has nothing to warn about.
func cutWarning(d any) any {
	w, ok := d.(opsWarnings)
	if !ok {
		w = opsWarnings{data: d}
	}
	if _, log := w.data.(logResult); log || w.data == nil {
		return d
	}
	w.warnings = append(slices.Clone(w.warnings), "the server's output was cut at the output limit, so this result may miss entries; raise --max-output")
	return w
}

// snippetFleet is the answer for several targets (design 5.1).
type snippetFleet struct {
	Results []snippet.Data `json:"results"`
	Summary fleetSummary   `json:"summary"`
}

// snippetTierStop stops a run by the snippet's static tier, as the command
// it replaces is stopped. A read needs nothing here. A change on conns (a
// client snippet) asks here for a protected one. A text snippet passes no
// conns: Guard asks for its change on a protected server, and a rule hit in
// the filled text makes any snippet dangerous there, as for exec.
func snippetTierStop(cl *call, st *store.State, b snippet.Builtin, conns []*store.Conn) error {
	why := "snippet " + b.Name + " cannot be undone"
	switch {
	case b.Tier >= capability.Person && !cl.interactive():
		return cl.policyStop(out.Errf(out.ExitPolicy, "NEEDS_PERSON", "a person runs `komando snippet exec "+b.Name+" TARGET` in their own terminal",
			"snippet %s runs only for a person at a terminal", b.Name))
	case b.Tier == capability.Safety:
		return guardSafety(cl, "snippet "+b.Name)
	case b.Tier >= capability.Dangerous || b.Tier >= capability.Change && len(conns) > 0:
		// dangerous, and person at a terminal: --allow-dangerous or the typed
		// question; a change on conns (a client snippet) asks for a protected
		// entry as the replaced command does (a text snippet's hosts are
		// asked by the run itself)
		return GuardConns(cl, st, conns, driver.Verdict{Risk: snippetRisk(b), RuleIDs: []string{"snippet:" + b.Name}, Reasons: []string{why}})
	}
	return nil
}
