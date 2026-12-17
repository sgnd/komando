package capability

import "slices"

// site: web pages komando keeps by name, each with the route that reaches
// it. A site is a conn of kind web: the seven verbs of an entry and nothing
// else. It takes no password flags: the login a page uses is a Vault item
// the site names, never part of its address, and has its own flag when it
// lands.

var siteProviders = []provider{{name: "web", entry: "app", url: "https://app.corp.example/d/overview"}}

// siteInventory is the inventory of conns without the settings a page has
// no use for: its password flags and the provider options. A page's address
// holds no user name, so the conn flags that set one have no place here.
func siteInventory() inventory {
	inv := conns("site", "")
	inv.today = nil // a new type: no command of today to keep
	return inv
}

var siteLeaves = connecting(each(siteProviders, func(p provider) []Leaf {
	ls := siteInventory().leaves(p)
	for i := range ls {
		if ls[i].Verb == "test" {
			ls[i].Short = "Check that a saved web site's route is up and its host answers"
		}
		ls[i].Options = withoutOptions(ls[i].Options, loginOpt.Name, askPassOpt.Name, optionOpt.Name)
		if ls[i].Verb == "test" {
			// a page has no login session to wait for
			ls[i].Options = withoutOptions(ls[i].Options, endOpt.Name, waitOpt.Name)
		}
		for j, o := range ls[i].Options {
			if o.Name == "unset" {
				ls[i].Options[j].Help = "clear these settings: via, notes, protected"
			}
			if o.Name == "url" {
				ls[i].Options[j].Help = "the new address of the page"
			}
		}
	}
	return ls
}))

// withoutOptions returns opts without the options called names.
func withoutOptions(opts []Option, names ...string) []Option {
	var out []Option
	for _, o := range opts {
		if !slices.Contains(names, o.Name) {
			out = append(out, o)
		}
	}
	return out
}
