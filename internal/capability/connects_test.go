package capability

import "testing"

// Every leaf of a table of saved entries is an entry verb (Entry) or connects
// to the entry its first argument names (Connects), one of the two: the
// ssh-gate reads its target from Connects. A table that is not marked fails.
func TestEveryLeafOfAnEntryTableEntersOrConnects(t *testing.T) {
	types := map[string]bool{"database": true, "cache": true, "queue": true, "storage": true, "registry": true, "cluster": true}
	n := 0
	for _, l := range All() {
		if !types[l.Type] {
			continue
		}
		n++
		set := 0
		for _, b := range []bool{l.Entry, l.Connects, l.Local != ""} {
			if b {
				set++
			}
		}
		if set != 1 {
			t.Errorf("%s %s %s %s: Entry %v, Connects %v, Local %q: exactly one is set", l.Type, l.Provider, l.Area, l.Verb, l.Entry, l.Connects, l.Local)
		}
		if l.Connects && (len(l.Args) == 0 || l.Args[0].Name == "") {
			t.Errorf("%s %s %s %s: connects but has no first argument that names the entry", l.Type, l.Provider, l.Area, l.Verb)
		}
	}
	if n < 100 {
		t.Errorf("only %d leaves of the entry tables", n)
	}
}
