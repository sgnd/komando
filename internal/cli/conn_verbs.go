package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// The site type of the table: komando site web VERB. A site is a web page
// komando keeps by name, with the route (--via) that reaches it: a conn of
// kind web. Its seven verbs are the shared ones (inventoryHandlers), so a
// site lists, renames, is counted by HOST_IN_USE and VPN_IN_USE and is
// audited as every entry is. What is a site's own is its address (no user
// name or password in it: the driver refuses one) and its origin, the
// scheme, host and port that every other check compares.
func init() {
	inventoryHandlers("site", "web")
	moveType("site")
	groupShorts["site"] = "Web pages: save them by name, with the route that reaches each"
	groupShorts["site web"] = "Web pages (https and http): save them by name, check their route"
}

// siteOrigin is the origin of a conn that is a site (scheme, host and port,
// the one reduced form the driver gives), and "" for any other conn. It reads
// the stored address, which the driver checked when it was saved.
func siteOrigin(c *store.Conn) string {
	if c == nil || c.Kind != "web" {
		return ""
	}
	o, _ := driver.OriginOf(c.URL)
	return o
}

// connManyFlags are the flags an edit of several conns takes: the marks
// that mean the same for every entry. Where and how komando reaches an
// entry (URL, via, credential, login, options) is edited one at a time.
var connManyFlags = []string{"protected", "unset", "add-group", "rm-group", "add-tag", "rm-tag", "group", "tag", "label", "notes"}

// runConnEditMany is conn edit for several entries (names or selectors):
// one change, and one question for every protected entry whose mark it
// takes off, as host edit asks for several servers. It is how the entries
// of one shared resource lose their marks together: each is checked for
// twins after all of them changed.
func runConnEditMany(cmd *cobra.Command, args []string, f *connFlags) error {
	cl := callOf(cmd)
	fl := cmd.Flags()
	typ, prov, leaf := runningEditLeaf(cl)
	one := "NAME"
	if !isSelector(args[0]) {
		one = args[0]
	}
	example := connEntryCmd(one, "edit")
	if leaf {
		example = "komando " + typ + " " + prov + " edit " + one
	}
	manyOnly := out.Errf(out.ExitUsage, "USAGE",
		"edit the entries one at a time for this, for example "+example+"; several at once take --protected, --notes, --label, --add-group, --rm-group, --add-tag, --rm-tag and --unset notes or protected",
		"where and how komando reaches an entry is edited one entry at a time")
	for _, n := range changedFlags(cmd) {
		if !slices.Contains(connManyFlags, n) {
			return manyOnly
		}
	}
	for _, u := range f.unset {
		if u != "notes" && u != "protected" {
			return manyOnly
		}
	}
	if err := editConflicts(fl, f.unset, map[string]string{"notes": "notes", "protected": "protected"},
		[][2][]string{{f.addGroups, f.rmGroups}, {f.addTags, f.rmTags}}); err != nil {
		return err
	}
	clears := clearsProtection(fl, f.protected, f.unset)
	var res connEditResult
	err := updateAskFirst(cl, func(s *store.State) error {
		res = connEditResult{} // set afresh on each run (updateAskFirst)
		conns, err := pickConns(cl, s, args)
		if err != nil {
			return err
		}
		if leaf { // again inside the lock: a selector may pick more by now
			for _, cn := range conns {
				if err := connIsOf(cn, typ, prov, "edit"); err != nil {
					return err
				}
			}
		}
		befores := map[string][]byte{}
		olds := map[string]store.Conn{}
		var off []string
		for _, cn := range conns {
			befores[cn.Name], _ = json.Marshal(cn)
			olds[cn.Name] = *cn
			was := cn.Protected
			if err := applyConnMarks(cn, f, fl); err != nil {
				return editErr(err, cn.Name, false)
			}
			if err := checkConn(s, cn); err != nil {
				return editErr(err, cn.Name, false)
			}
			if was && !cn.Protected {
				off = append(off, cn.Name)
			}
		}
		if len(off) > 0 {
			names := make([]string, len(conns))
			for i, cn := range conns {
				names[i] = cn.Name
			}
			why := fmt.Sprintf("this edit changes %d conns: %s (protected: %s)", len(names), strings.Join(names, ", "), strings.Join(off, ", "))
			if err := guardProtectionWhy(cl, "conn", "turning off protection of", off, why); err != nil {
				return err
			}
		}
		for _, cn := range conns { // after every entry changed: a twin in this edit no longer counts
			old := olds[cn.Name]
			res.Warnings = append(res.Warnings, connTwinMark(s, &old, cn, clears)...)
			if after, _ := json.Marshal(cn); string(after) != string(befores[cn.Name]) {
				cn.UpdatedAt = time.Now().UTC()
				res.Changed = append(res.Changed, cn.Name)
			} else {
				res.Unchanged = append(res.Unchanged, cn.Name)
			}
			if cn.Protected {
				res.Protected = append(res.Protected, cn.Name)
			}
			res.Conns = append(res.Conns, cn)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(res.Changed) > 0 {
		audit(cl, nil, runningLeaf(cl), nil, "", true, map[string]any{"conns": res.Changed, "flags": changedFlags(cmd), "targets": args})
	}
	res.Changed, res.Unchanged = orEmpty(res.Changed), orEmpty(res.Unchanged)
	cl.out.Print(runningLeaf(cl), res, nil)
	return nil
}

// connEditLong is the help of the edit of a type's entries (database):
// what several at once take, as host edit's help says it for servers.
func connEditLong(typ string) string {
	return `Changes only the settings you pass. Give one name, several names, or a
selector (@group, tag:prod, 'web-*') to change many ` + formPlural(typ) + ` at once; several
at once take only their marks: --protected, --notes, --label, --add-group,
--rm-group, --add-tag, --rm-tag and --unset notes or protected. Try
--dry-run first.

--protected marks a production ` + typ + `: komando asks you before every
change, and an AI agent needs your yes in a window. Turning its protection
off asks the same way; one yes covers every entry in the command, so one
edit of every entry of a shared server clears them together.`
}

// runningEditLeaf is the type and provider of the edit leaf this call
// runs (database postgres edit), and false when it runs no such leaf.
func runningEditLeaf(cl *call) (typ, provider string, ok bool) {
	parts := strings.Split(runningLeaf(cl), ".")
	if len(parts) != 3 || parts[2] != "edit" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// applyConnMarks applies the flags of connManyFlags to cn.
func applyConnMarks(cn *store.Conn, f *connFlags, fl *pflag.FlagSet) error {
	if fl.Changed("notes") {
		cn.Notes = f.notes
	}
	if fl.Changed("protected") {
		cn.Protected = f.protected
	}
	for _, u := range f.unset {
		switch u {
		case "notes":
			cn.Notes = ""
		case "protected":
			cn.Protected = false
		}
	}
	cn.Groups = dedupe(append(removeFold(cn.Groups, f.rmGroups), f.addGroups...))
	cn.Tags = dedupe(append(removeFold(cn.Tags, f.rmTags), f.addTags...))
	return applyKV(&cn.Labels, f.labels)
}

// connEditResult is what conn edit prints for several conns.
type connEditResult struct {
	Changed   []string      `json:"changed"`             // names of the conns the edit changed
	Unchanged []string      `json:"unchanged"`           // already as asked
	Protected []string      `json:"protected,omitempty"` // which of them keep their own protected mark
	Conns     []*store.Conn `json:"conns"`               // every conn, after the edit
	Warnings  []string      `json:"warnings,omitempty"`
}

func (r connEditResult) TextFor(pr *out.Printer) string {
	return editManyText(pr, r.Changed, r.Unchanged, r.Protected, r.Warnings)
}
