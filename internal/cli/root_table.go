package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// The cobra tree is built from the table (capability.All()): every built
// leaf with a handler becomes a command at its v2.7 words, with its text,
// arguments, options and synonyms from the table. Step C of the v0.18.0
// cut moves today's commands into handlers one type at a time; until a
// type has moved, today's constructors (addCommands) give its commands.

// handler runs one leaf. It gets the call and what was typed, never the
// cobra command: the builder owns cobra and its hooks, so the root's
// begin and start checks run before every handler.
type handler func(cl *call, ctx context.Context, in leafInput) error

// handlers are the leaves built so far, by key. A type joins movedTypes in
// the same pull request that registers its handlers (TestEveryHandlerHasLeaf).
var handlers = map[capability.Key]handler{}

// leafBodies are the commands whose bodies the leaves run (runBody), by key:
// TestBodyDefaultsMatchTable reads their flags.
var leafBodies = map[capability.Key]func() *cobra.Command{}

// movedTypes are the types whose every built leaf has a handler.
var movedTypes = []string{}

// groupShorts is the text of each group the builder makes (a provider or
// an area under a type), by its words: "cache redis".
var groupShorts = map[string]string{}

// leafInput is what a person or an agent typed for one leaf: the
// arguments, and each option by its table name.
type leafInput struct {
	Args []string
	ID   string // the leaf's ID, its words with dots
	// Dash is where `--` stood in Args (what follows it is a command for
	// another program), or -1 when it was not typed.
	Dash    int
	vals    map[string]any // *string, *bool, *int, *time.Duration, *int64, *[]string
	changed func(name string) bool
}

func (in leafInput) String(name string) string          { return deref[string](in, name) }
func (in leafInput) Bool(name string) bool              { return deref[bool](in, name) }
func (in leafInput) Int(name string) int                { return deref[int](in, name) }
func (in leafInput) Duration(name string) time.Duration { return deref[time.Duration](in, name) }
func (in leafInput) Bytes(name string) int64            { return deref[int64](in, name) }
func (in leafInput) Strings(name string) []string       { return slices.Clone(deref[[]string](in, name)) }

// Changed says whether the option was typed.
func (in leafInput) Changed(name string) bool { return in.changed != nil && in.changed(name) }

// deref is the value of option name; asking for an option the leaf does
// not have, or as another kind, is a bug in the handler.
func deref[T any](in leafInput, name string) T {
	p, ok := in.vals[name].(*T)
	if !ok {
		panic(fmt.Sprintf("komando: leaf option --%s read as %T", name, *new(T)))
	}
	return *p
}

// tableLeaves is the table the tree is built from; tests add a leaf of
// their own.
var tableLeaves = capability.All

// mountTable takes out of today's tree the commands the table now does,
// then adds the built leaves that have a handler. An error is a bug of the
// table or the handlers, which the build tests catch first.
func mountTable(root *cobra.Command) {
	leaves := tableLeaves()
	hideCarried(root, leaves, handlers)
	if err := mountLeaves(root, leaves, handlers, groupShorts); err != nil {
		panic("komando: " + err.Error())
	}
	for _, c := range root.Commands() {
		if g := helpGroups[c.Name()]; g != "" && c.GroupID == "" {
			c.GroupID = g
		}
	}
	addNounAliases(root) // a top-level group the table made (database) gets its plural too
}

// hideCarried takes out of today's tree each command whose ID every built
// leaf that names it (in Today or Carries) now does: a command several
// types carry (the old add of conns) stays until the last of them has moved. A command
// that exec, query or raw replaces (capability.Replacements) stays until
// cut step D removes it. A today group left with no command goes too.
func hideCarried(root *cobra.Command, leaves []capability.Leaf, hs map[capability.Key]handler) {
	carriers := map[string][]capability.Key{}
	for _, l := range leaves {
		if l.State != capability.Built {
			continue
		}
		for _, id := range slices.Concat(l.Today, l.Carries) {
			carriers[id] = append(carriers[id], l.Key)
		}
	}
	for _, r := range capability.Replacements() {
		delete(carriers, r.Today)
	}
	hide := map[string]bool{}
	for id, keys := range carriers {
		hide[id] = !slices.ContainsFunc(keys, func(k capability.Key) bool { return hs[k] == nil })
	}
	var drop func(c *cobra.Command) bool
	drop = func(c *cobra.Command) (hid bool) {
		for _, s := range c.Commands() {
			// a bare noun (audit) shares its ID with a command that moved
			// under it: it stays, only a command that runs goes
			if hide[cmdID(s)] && (s.Runnable() || s.HasSubCommands()) {
				c.RemoveCommand(s)
				hid = true
				continue
			}
			if drop(s) {
				hid = true
				if !s.HasSubCommands() && !s.Runnable() {
					c.RemoveCommand(s) // a group whose every command has moved
				}
			}
		}
		return hid
	}
	drop(root)
}

// mountLeaves adds to root every built leaf of leaves that has a handler.
// It refuses a handler for a leaf that is not built, a leaf with no text,
// a group with no text, and words today's tree already uses.
func mountLeaves(root *cobra.Command, leaves []capability.Leaf, hs map[capability.Key]handler, groups map[string]string) error {
	ids := idsInTree(root) // read once: a walk for each leaf would cost every command a run
	for _, l := range leaves {
		h := hs[l.Key]
		switch {
		case h == nil:
			continue
		case l.State != capability.Built:
			return fmt.Errorf("%s: a handler for a leaf that is not built", l.Key)
		case l.Short == "":
			return fmt.Errorf("%s: the leaf has no Short text", l.Key)
		}
		for _, o := range l.Options {
			// a local flag of that name would shadow the root's gate flag
			if root.PersistentFlags().Lookup(o.Name) != nil || o.Name == "help" {
				return fmt.Errorf("%s: --%s is a global flag; the root reads it for every command", l.Key, o.Name)
			}
		}
		id := strings.Join(l.Key.Path(), ".")
		if ids[id] {
			return fmt.Errorf("%s: the ID %s is already in the tree", l.Key, id)
		}
		ids[id] = true
		words := l.Key.Path()
		parent := root
		for i, w := range words[:len(words)-1] {
			next := childNamed(parent, w)
			if next == nil && wordUsed(parent, w) {
				return fmt.Errorf("%s: %q is already a command's alias there", l.Key, strings.Join(words[:i+1], " "))
			}
			if next == nil {
				path := strings.Join(words[:i+1], " ")
				text := groups[path]
				if text == "" {
					return fmt.Errorf("%s: the group %q has no text", l.Key, path)
				}
				next = &cobra.Command{Use: w, Short: text}
				parent.AddCommand(next)
				ids[strings.Join(words[:i+1], ".")] = true
			}
			parent = next
		}
		for _, w := range append([]string{words[len(words)-1]}, l.Synonyms...) {
			if wordUsed(parent, w) {
				return fmt.Errorf("%s: %q is already a command's name or alias under %q", l.Key, w, parent.CommandPath())
			}
		}
		leaf := buildLeaf(l, h)
		parent.AddCommand(leaf)
	}
	return nil
}

// idsInTree is the set of the IDs of the commands under c. The walk carries
// each parent's dotted path, so a command costs one string, not one per
// word of its path (cmdID builds the whole path).
func idsInTree(c *cobra.Command) map[string]bool {
	ids := map[string]bool{}
	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		for _, s := range c.Commands() {
			p := s.Name()
			if path != "" {
				p = path + "." + p
			}
			if id := s.Annotations[cmdIDNote]; id != "" {
				ids[id] = true
			} else {
				ids[p] = true
			}
			walk(s, p)
		}
	}
	walk(c, pathID(c))
	return ids
}

// commandWithID is the command under c whose ID is id, or nil.
func commandWithID(c *cobra.Command, id string) *cobra.Command {
	for _, s := range c.Commands() {
		if cmdID(s) == id {
			return s
		}
		if f := commandWithID(s, id); f != nil {
			return f
		}
	}
	return nil
}

// wordUsed says whether a child of c is called w or has w as an alias.
func wordUsed(c *cobra.Command, w string) bool {
	return slices.ContainsFunc(c.Commands(), func(s *cobra.Command) bool { return s.Name() == w || slices.Contains(s.Aliases, w) })
}

// childNamed is c's child called name (not an alias), or nil.
func childNamed(c *cobra.Command, name string) *cobra.Command {
	for _, s := range c.Commands() {
		if s.Name() == name {
			return s
		}
	}
	return nil
}

// buildLeaf is the cobra command of one leaf.
func buildLeaf(l capability.Leaf, h handler) *cobra.Command {
	var group string
	if len(l.Key.Path()) == 1 {
		group = topGroups[l.Key.Verb]
	}
	use := []string{l.Key.Path()[len(l.Key.Path())-1]}
	least, most := 0, 0
	for _, a := range l.Args {
		name := a.Name
		if a.Dash {
			name = "-- " + name // the Use line of a passthrough command (args_passthrough.go)
		}
		if a.Many {
			name += "..."
			most = -1
		} else if most >= 0 {
			most++
		}
		if a.Optional {
			name = "[" + name + "]"
		} else {
			least++
		}
		use = append(use, name)
	}
	vals := map[string]any{}
	c := &cobra.Command{
		Use:     strings.Join(use, " "),
		Short:   l.Short,
		Example: l.Example,
		Aliases: slices.Clone(l.Synonyms),
		GroupID: group,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := secretValueInArgs(strings.Join(l.Key.Path(), "."), args); err != nil {
				return err
			}
			if len(args) == 0 && l.Type == "host" && formAddCmd(cmd) { // a server's add alone asks, or says how
				return formOrUsage(cmd, strings.Join(l.Key.Path()[:len(l.Key.Path())-1], " "), "komando "+strings.Join(l.Key.Path(), " ")+" web1 deploy@10.0.0.5")
			}
			if k := connAddKinds[familyOfType(l.Type)]; len(args) == 0 && l.Verb == "add" && k.what != "" && formAddCmd(cmd) { // an entry's add alone asks, or says how
				return formOrUsage(cmd, strings.Join(l.Key.Path()[:len(l.Key.Path())-1], " "), strings.TrimSpace(strings.SplitN(l.Example, "\n", 2)[0]))
			}
			if len(args) < least || most >= 0 && len(args) > most {
				return out.Usage("%s takes %s", strings.Join(l.Key.Path(), " "), strings.Join(use[1:], " "))
			}
			return nil
		},
	}
	for _, o := range l.Options {
		if !o.Generated { // komando makes the value; a person never types it
			addOption(c.Flags(), o, vals)
		}
	}
	if l.Provider != "" && l.Area == "" && len(l.Args) > 0 && l.Args[0].Name == "NAME" && slices.Contains(movedTypes, l.Type) {
		c.ValidArgsFunction = entryCompletion(familyOfType(l.Type))
	}
	if extra := leafExtras[safetyKey{l.Type, l.Area, l.Verb}]; extra != nil {
		extra(c)
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		in := leafInput{Args: args, ID: strings.Join(l.Key.Path(), "."), Dash: cmd.ArgsLenAtDash(), vals: vals, changed: func(n string) bool { return cmd.Flags().Changed(n) }}
		if err := checkOptions(l, in); err != nil {
			return err
		}
		return h(callOf(cmd), cmd.Context(), in)
	}
	return c
}

// addOption declares o on fs and keeps where its value lands in vals.
func addOption(fs *pflag.FlagSet, o capability.Option, vals map[string]any) {
	if o.Name == "namespace" && o.Short == "n" { // -n of a cluster command refuses a number (nsShort)
		o.Short = ""
		declareOption(fs, o, vals)
		nsShorthand(fs, fs.Lookup("namespace"))
		return
	}
	if o.Short == "" {
		declareOption(fs, o, vals)
		return
	}
	one := pflag.NewFlagSet(o.Name, pflag.ContinueOnError) // pflag takes a shorthand only when the flag is added
	declareOption(one, o, vals)
	f := one.Lookup(o.Name)
	f.Shorthand = o.Short
	fs.AddFlag(f)
}

func declareOption(fs *pflag.FlagSet, o capability.Option, vals map[string]any) {
	switch {
	case o.Repeat && o.Pairs:
		p := new([]string)
		kvVar(fs, p, o.Name, "", o.Help)
		vals[o.Name] = p
	case o.Repeat && o.List:
		p := new([]string)
		fs.StringSliceVar(p, o.Name, nil, o.Help)
		vals[o.Name] = p
	case o.Repeat:
		p := new([]string)
		fs.StringArrayVar(p, o.Name, nil, o.Help)
		vals[o.Name] = p
	case o.Kind == capability.Bool:
		p := new(bool)
		fs.BoolVar(p, o.Name, o.Default == "true", o.Help)
		vals[o.Name] = p
	case o.Kind == capability.Int:
		p := new(int)
		n, _ := strconv.Atoi(o.Default) // the table's own value; TestBuiltDefaultsParse
		fs.IntVar(p, o.Name, n, o.Help)
		vals[o.Name] = p
	case o.Kind == capability.Duration:
		p := new(time.Duration)
		d, _ := parseSpan(o.Default)
		durVar(fs, p, o.Name, d, o.Help)
		fs.Lookup(o.Name).DefValue = cmp.Or(o.Default, "0") // as the table writes it
		vals[o.Name] = p
	case o.Kind == capability.Bytes:
		p := new(int64)
		*p, _ = parseSize(o.Default)
		fs.Var(&bytesFlag{n: p}, o.Name, o.Help)
		fs.Lookup(o.Name).DefValue = cmp.Or(o.Default, "0")
		vals[o.Name] = p
	default: // String, Enum, Credential, Entry, File
		p := new(string)
		fs.StringVar(p, o.Name, o.Default, o.Help)
		vals[o.Name] = p
	}
}

// enumUsage is a value an enum option does not take. The value is not
// echoed: a password typed into the wrong option stays out of the error.
func enumUsage(o capability.Option) error {
	return out.Errf(out.ExitUsage, "USAGE", "give one of them, for example --"+o.Name+" "+o.Enum[0],
		"--%s takes %s", o.Name, strings.Join(o.Enum, ", "))
}

// checkOptions applies the table's rules for the options: required, one
// of the enum, needs, conflicts and the pattern, before the handler runs.
func checkOptions(l capability.Leaf, in leafInput) error {
	for _, o := range l.Options {
		if o.Generated {
			continue
		}
		set := in.Changed(o.Name)
		switch {
		case o.Required && !set:
			return out.Usage("%s needs --%s", strings.Join(l.Key.Path(), " "), o.Name)
		case !set:
			continue
		case o.Kind == capability.Enum && o.Repeat:
			for _, v := range in.Strings(o.Name) {
				if !slices.Contains(o.Enum, v) {
					return enumUsage(o)
				}
			}
		case o.Kind == capability.Enum && !slices.Contains(o.Enum, in.String(o.Name)):
			return enumUsage(o)
		}
		if o.Name == "unset" {
			for _, w := range in.Strings(o.Name) {
				if _, ok := in.vals[w]; ok && in.Changed(w) {
					return out.Errf(out.ExitUsage, "USAGE", "pass one of them", "--%s and --unset %s contradict each other", w, w)
				}
			}
		}
		if o.Pattern != "" {
			values := []string{}
			if o.Repeat {
				values = in.Strings(o.Name)
			} else if _, ok := in.vals[o.Name].(*string); ok {
				values = []string{in.String(o.Name)}
			}
			for _, v := range values {
				if !regexp.MustCompile(o.Pattern).MatchString(v) {
					return out.Usage("--%s: %q is not in the form it takes", o.Name, v)
				}
			}
		}
		for _, n := range o.Needs {
			if b, isBool := in.vals[n].(*bool); !in.Changed(n) || (isBool && !*b) { // --sync=false is not --sync
				return out.Usage("--%s works only with --%s", o.Name, n)
			}
		}
		for _, n := range o.Conflicts {
			if in.Changed(n) {
				return out.Usage("--%s and --%s cannot go together", o.Name, n)
			}
		}
	}
	return nil
}

// While step C of the v0.18.0 cut moves the commands one type at a time,
// a leaf's handler can run the body that today's command has: runBody
// types the leaf's words back as that command's flags and arguments and
// runs it in the same call. No old spelling is reachable: the old command
// is not in the tree, only its body is called, and when the last type has
// moved the bodies are written as handlers and this file goes.

// runBody runs body, today's command, with what the leaf was given. A
// table option that the body names differently is in renames; the
// credential option is the body's --password-ref (credentialRef).
func runBody(cl *call, ctx context.Context, body *cobra.Command, in leafInput, renames map[string]string) error {
	argv, err := bodyArgv(in, renames)
	if err != nil {
		return err
	}
	if argv == nil {
		argv = []string{} // nil would make cobra read the process's own arguments
	}
	body.SetArgs(argv)
	body.SilenceErrors, body.SilenceUsage = true, true
	before := cl.out.As
	cl.out.As = in.ID // the envelope and the audit record carry the leaf's ID
	defer func() { cl.out.As = before }()
	return body.ExecuteContext(withCall(ctx, cl))
}

// bodyHandler is the handler of a leaf that runs today's command body.
func bodyHandler(body func() *cobra.Command) handler {
	return func(cl *call, ctx context.Context, in leafInput) error {
		return runBody(cl, ctx, body(), in, nil)
	}
}

// credentialRef is the body's reference for the value of a credential
// option (credentialFlags): the name of a saved secret and nothing else
// (spec O-08, chief rule R2): no credential:, env:, op:// or other form. A
// refusal never repeats the value: it may be the password. A vault that
// cannot be read proves no name, so the value is refused then too.
func credentialRef(flag, v string) (string, error) {
	if err := reservedSecret(v); err != nil {
		return "", err
	}
	saved, err := vault.List()
	if err != nil {
		return "", fmt.Errorf("--%s: the saved secrets cannot be read: %w", flag, err)
	}
	i := slices.IndexFunc(saved, func(i vault.Info) bool { return i.Name == v })
	if v == "" || i < 0 {
		return "", out.Errf(out.ExitUsage, "USAGE",
			"save the secret with `komando credential password add NAME` (it asks for the value, hidden), then pass --"+flag+" NAME",
			"--%s takes the name of a saved secret, and this is none", flag)
	}
	// a key can hold a value too (C625): it is still a key, never a password
	if saved[i].Kind == store.CredKey {
		return "", out.Errf(out.ExitUsage, "USAGE",
			"save a password with `komando credential password add NAME`, then pass --"+flag+" NAME",
			"--%s takes a password or a token, and %s names an SSH key", flag, v)
	}
	return "credential:" + v, nil
}

// credentialFlags are the credential options of the table (rule R2) and the
// flag of today's bodies for each; --unset takes the same words.
var credentialFlags = map[string]string{
	"credential":            "password-ref",
	"sudo-credential":       "sudo-ref",
	"psk-credential":        "psk-ref",
	"passphrase-credential": "passphrase-ref",
}

// bodyArgv is the flags the leaf was given, then its arguments, with `--`
// where it was typed.
func bodyArgv(in leafInput, renames map[string]string) ([]string, error) {
	var argv []string
	for _, name := range slices.Sorted(maps.Keys(in.vals)) {
		if !in.Changed(name) {
			continue
		}
		flag := name
		if to, ok := renames[name]; ok {
			flag = to
		}
		switch p := in.vals[name].(type) {
		case *string:
			v := *p
			if to, ok := credentialFlags[name]; ok {
				ref, err := credentialRef(name, v)
				if err != nil {
					return nil, err
				}
				flag, v = to, ref
			}
			argv = append(argv, "--"+flag+"="+v)
		case *bool:
			argv = append(argv, "--"+flag+"="+strconv.FormatBool(*p))
		case *int:
			argv = append(argv, "--"+flag+"="+strconv.Itoa(*p))
		case *int64:
			argv = append(argv, "--"+flag+"="+strconv.FormatInt(*p, 10))
		case *time.Duration:
			argv = append(argv, "--"+flag+"="+p.String())
		case *[]string:
			for _, v := range *p {
				if to, ok := credentialFlags[v]; ok && name == "unset" {
					v = to
				}
				argv = append(argv, "--"+flag+"="+v)
			}
		default:
			panic(fmt.Sprintf("komando: option --%s has a value of %T", name, p))
		}
	}
	if in.Dash >= 0 {
		return append(append(append(argv, in.Args[:in.Dash]...), "--"), in.Args[in.Dash:]...), nil
	}
	return append(argv, in.Args...), nil
}

// typeWords are the table's type words, by the family of a conn kind.
var typeWords = map[string]string{"db": "database"}

// familyOfType is typeWord the other way round.
func familyOfType(typ string) string {
	for fam, w := range typeWords {
		if w == typ {
			return fam
		}
	}
	return typ
}

// providerWord is the word of a kind's provider in the table: the kind's
// own name, but for the kinds the table names otherwise.
func providerWord(k driver.Kind) string {
	if w, ok := map[string]string{"registry": "oci", "ftps": "ftp", "k8s": "kubernetes"}[k.Name]; ok {
		return w
	}
	return k.Name
}

// kindOfProvider is the stored kind of a provider's entries: the kind's
// name, which is not the provider's word for registry and kubernetes.
func kindOfProvider(provider string) string {
	if k, ok := map[string]string{"oci": "registry", "kubernetes": "k8s"}[provider]; ok {
		return k
	}
	return provider
}

func typeWord(family string) string {
	if w, ok := typeWords[family]; ok {
		return w
	}
	return family
}

// entryIsOf is nil when the saved conn called name is a provider entry of
// this type. Another provider's entry, or another type's, is WRONG_KIND
// with the path that fits it. A selector (@group, label:k=v) is checked on
// every conn it picks, as targetsAreOf does.
func entryIsOf(cl *call, st *store.State, name, typ, provider, verb string) error {
	c, err := findConn(cl, st, name)
	if err != nil {
		if isSelector(name) {
			return targetsAreOf(cl, st, []string{name}, typ, provider, verb)
		}
		return nil // the body says what is wrong with the name, after the flags it checks first
	}
	return connIsOf(c, typ, provider, verb)
}

func connIsOf(c *store.Conn, typ, provider, verb string) error {
	t, err := driver.Parse(c.URL)
	if err != nil || (typeWord(t.Kind.Family) == typ && providerWord(t.Kind) == provider) {
		return nil
	}
	return out.Errf(out.ExitUsage, "WRONG_KIND", "use `"+entryPath(t.Kind)+" "+verb+" "+c.Name+"`",
		"%s is a %s %s, not a %s %s", c.Name, providerWord(t.Kind), typeWord(t.Kind.Family), provider, typ)
}

// targetsAreOf is nil when every conn the targets pick is a provider
// entry of this type (see entryIsOf).
func targetsAreOf(cl *call, st *store.State, targets []string, typ, provider, verb string) error {
	for _, target := range targets {
		sel, err := resolveSelection(cl, st, target)
		if err != nil {
			return nil // the body says what is wrong with the target
		}
		for _, c := range sel.Conns {
			if err := connIsOf(c, typ, provider, verb); err != nil {
				return err
			}
		}
	}
	return nil
}

// entryPath is the words that run a kind's entries: komando database postgres.
func entryPath(k driver.Kind) string { return entryCmd(entryWordsOfKind(k), "", "") }

// entryWordsOfKind are a kind's type and provider words in the table.
func entryWordsOfKind(k driver.Kind) []string { return []string{typeWord(k.Family), providerWord(k)} }

// entryWords are the type and provider words of a saved entry
// ({"database", "postgres"}); nil when its URL does not parse.
func entryWords(c *store.Conn) []string {
	if c == nil {
		return nil
	}
	return entryWordsOfURL(c.URL)
}

// entryWordsOfURL is entryWords for an address that is not saved yet.
func entryWordsOfURL(raw string) []string {
	t, err := driver.Parse(normConnURL(strings.TrimSpace(raw)))
	if err != nil {
		return nil
	}
	return entryWordsOfKind(t.Kind)
}

// entryCmd is the command that does verb for an entry: komando database
// postgres show pg. A type or provider not known where the text is written
// is TYPE or PROVIDER, a name not known is NAME: fillHint fills them from
// the target. An empty verb is the provider's path alone.
func entryCmd(words []string, verb, name string) string {
	path := []string{"komando", "TYPE", "PROVIDER"}
	copy(path[1:], words)
	if verb == "" {
		return strings.Join(path, " ")
	}
	return strings.Join(append(path, verb, cmp.Or(name, "NAME")), " ")
}

// inventoryHandlers registers the seven inventory verbs of an entry type
// for each provider; the type's own verbs (raw, query, ...) are its own.
// list, show and test read only entries in the inventory, so a read key
// without --network runs them (gateLocalTarget refuses any other target).
func inventoryHandlers(typ string, providers ...string) {
	for _, p := range providers {
		p := p
		for _, verb := range []string{"list", "show", "test"} {
			gateNoNetwork[strings.Join(capability.Key{Type: typ, Provider: p, Verb: verb}.Path(), ".")] = nil
		}
		key := func(verb string) capability.Key { return capability.Key{Type: typ, Provider: p, Verb: verb} }
		leafBodies[key("add")] = func() *cobra.Command { return connAddCmdFor(familyOfType(typ)) }
		handlers[key("add")] = func(cl *call, ctx context.Context, in leafInput) error {
			if len(in.Args) == 2 {
				if err := providerOfURL(in.Args[1], typ, p); err != nil {
					return err
				}
			}
			if len(in.Args) == 1 {
				return out.Errf(out.ExitUsage, "USAGE", "give the address too: komando "+typ+" "+p+" add NAME URL",
					"komando %s %s add needs a name and a URL", typ, p)
			}
			return runBody(cl, ctx, connAddCmdFor(familyOfType(typ)), in, nil)
		}
		leafBodies[key("edit")] = connEditCmd
		handlers[key("edit")] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withEntry(cl, in.Args[0], typ, p, "edit"); err != nil {
				return err
			}
			return runBody(cl, ctx, connEditCmd(), in, nil)
		}
		leafBodies[key("list")] = func() *cobra.Command { return listCmdKind("conn", p) }
		handlers[key("list")] = func(cl *call, ctx context.Context, in leafInput) error {
			return runBody(cl, ctx, listCmdKind("conn", kindOfProvider(p)), in, nil)
		}
		leafBodies[key("show")] = connShowCmd
		handlers[key("show")] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withEntry(cl, in.Args[0], typ, p, "show"); err != nil {
				return err
			}
			return runBody(cl, ctx, connShowCmd(), in, nil)
		}
		leafBodies[key("rename")] = connMvCmd
		handlers[key("rename")] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withEntry(cl, in.Args[0], typ, p, "rename"); err != nil {
				return err
			}
			return runBody(cl, ctx, connMvCmd(), in, nil)
		}
		leafBodies[key("remove")] = connRmCmd
		handlers[key("remove")] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withTargets(cl, in.Args, typ, p, "remove"); err != nil {
				return err
			}
			return runBody(cl, ctx, connRmCmd(), in, nil)
		}
		leafBodies[key("test")] = func() *cobra.Command { return testCmdFor("conn") }
		handlers[key("test")] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withTargets(cl, in.Args, typ, p, "test"); err != nil {
				return err
			}
			return runBody(cl, ctx, testCmdFor("conn"), in, nil)
		}
	}
}

func withEntry(cl *call, name, typ, provider, verb string) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	return entryIsOf(cl, st, name, typ, provider, verb)
}

func withTargets(cl *call, targets []string, typ, provider, verb string) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	return targetsAreOf(cl, st, targets, typ, provider, verb)
}

// providerOfURL is nil when the URL is one of this provider; a URL of
// another provider of the same type, or of another type, is WRONG_KIND with
// the path that fits it. A URL that does not parse is left to add to say.
func providerOfURL(raw, typ, provider string) error {
	t, err := driver.Parse(normConnURL(strings.TrimSpace(raw)))
	if err != nil || (typeWord(t.Kind.Family) == typ && providerWord(t.Kind) == provider) {
		return nil
	}
	return out.Errf(out.ExitUsage, "WRONG_KIND", "add it with `"+entryPath(t.Kind)+" add`",
		"%s is a %s URL, not one for `komando %s %s add`", raw, providerWord(t.Kind), typ, provider)
}

// providerIDs are the IDs of a moved type's commands that more than one
// provider has (cache.redis.raw and cache.memcached.raw): they share one
// safety key, which is how the rows of the safety table reach every
// provider (TestSafetyKeys allows exactly these to share).
var providerIDs = map[string]bool{}

// providerOrder is where a moved command stands in the table: of the commands
// that share a key, the first provider's is the one keyID names.
var providerOrder = map[string]int{}

// providerOfEntry is the table word of the provider of the saved conn
// called name, for the {P} of a Next: line; PROVIDER when there is none.
func providerOfEntry(name string) string {
	st, err := loadState()
	if err != nil {
		return "PROVIDER"
	}
	if c, ok := st.Conns[name]; ok {
		if t, err := driver.Parse(c.URL); err == nil {
			return providerWord(t.Kind)
		}
	}
	return "PROVIDER"
}
