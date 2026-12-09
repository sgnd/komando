package cli

import (
	"net/url"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/store"
)

// Every command that connects to a saved entry (capability.Leaf.Connects, set
// where the table is built) is checked by the ssh-gate for a target on this
// computer, whatever its first argument is called. The walk takes the commands
// from that fact, not from the gate's own maps: for each, a conn of the
// command's kind that is this computer must be refused with the reason that it
// is this computer, for a read key and a full key. A kind that has no address
// to put at 127.0.0.1 (a cloud API) gets a conn at its example address, and the
// gate must find that target: it may not answer that it cannot tell where the
// command connects.
func TestGateEveryConnectingCommandIsChecked(t *testing.T) {
	invHome(t)
	gateInventory(t)
	t.Chdir(t.TempDir())
	local := map[string]bool{} // kind -> a conn at 127.0.0.1 exists
	have := map[string]bool{}  // the conns made here
	err := store.Update(store.Save(), func(st *store.State) error {
		for _, k := range driver.Kinds() {
			raw := strings.Fields(k.Example)[0] // the examples go on with a note in parentheses
			if !k.File {
				u, err := url.Parse(raw)
				if err != nil || u.Host == "" {
					continue
				}
				port := u.Port()
				u.Host = "127.0.0.1"
				if port != "" {
					u.Host += ":" + port
				}
				raw = u.String()
			}
			tg, err := driver.Parse(raw)
			if err != nil {
				continue
			}
			st.Conns["loop-"+k.Name] = &store.Conn{Name: "loop-" + k.Name, Kind: tg.Kind.Name, URL: raw}
			local[k.Name], have["loop-"+k.Name] = true, true
		}
		for _, k := range driver.Kinds() { // a conn at the example address, for the kinds with no loopback form
			far := strings.Fields(k.Example)[0]
			if tg, err := driver.Parse(far); err == nil {
				st.Conns["far-"+k.Name] = &store.Conn{Name: "far-" + k.Name, Kind: tg.Kind.Name, URL: far}
				have["far-"+k.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[safetyKey]bool{}
	for _, l := range capability.All() {
		if l.Connects {
			byKey[safetyKey{l.Type, l.Area, l.Verb}] = true
		}
	}
	root := newRoot(tcl)
	checked := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
		}
		key, ok := cmdKeys[commandName(c)]
		if !c.Runnable() || c.Hidden || !ok || !byKey[key] {
			return
		}
		path := strings.Fields(c.CommandPath())
		if len(path) < 3 {
			return
		}
		kind := kindOfProvider(path[2])
		conn := "far-" + kind
		if local[kind] {
			conn = "loop-" + kind
		}
		if !have[conn] {
			t.Logf("SKIP %s: no conn of kind %q", c.CommandPath(), kind)
			return // no conn of this provider can be made from the example
		}
		line := strings.Join(path[1:], " ") + " " + conn
		for _, w := range strings.Fields(c.Use)[2:] {
			switch {
			case strings.HasPrefix(w, "["):
			case w == "--":
				line += " --"
			default:
				line += " x"
			}
		}
		checked++
		for _, readOnly := range []bool{true, false} {
			words, err := gateWords(line)
			if err != nil {
				t.Fatal(err)
			}
			_, _, e := gateCheck(words, gateKey{readOnly: readOnly, network: true})
			switch {
			case local[kind] && e == nil:
				t.Errorf("%q (read-only key %v): the gate lets a command run on a conn that is this computer", line, readOnly)
			case local[kind] && readOnly && e.Code == "SSH_GATE_READ_ONLY":
				// a command that changes something is stopped by the read-only key first;
				// the full key's run below names this computer for the same line
			case local[kind] && (e.Code != "SSH_GATE_REFUSED" || !strings.Contains(e.Message, "this computer") && !strings.Contains(e.Message, "file on")):
				t.Errorf("%q (read-only key %v): not refused because the conn is this computer: %s %s", line, readOnly, e.Code, e.Message)
			case !local[kind] && e != nil && strings.Contains(e.Message, "cannot tell where this command connects"):
				t.Errorf("%q (read-only key %v): the gate found no target for the command", line, readOnly)
			}
		}
	}
	walk(root)
	if checked < 100 {
		t.Errorf("the walk checked only %d commands", checked)
	}
}
