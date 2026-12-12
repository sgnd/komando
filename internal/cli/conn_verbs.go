package cli

import (
	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/store"
)

// entryCompletion completes the NAME of a provider's leaf (database
// postgres query NAME) with the conns of family; later arguments are files.
func entryCompletion(family string) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveDefault
		}
		return connsOfFamily(completionNames("CONN"), family), cobra.ShellCompDirectiveNoFileComp
	}
}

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
