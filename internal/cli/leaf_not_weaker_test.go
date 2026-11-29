package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
)

// Until the cut, today's tier rows (riskRows) and the v2.7 rows of
// internal/capability are two tables of two trees. TestLeafNotWeaker ties
// them: every v2.7 leaf is at least as strict as each command of today it
// carries, so the cut, which switches to the v2.7 rows, cannot lower a
// tier. A leaf may be weaker only where notWeakerExceptions says why.

// notWeakerExceptions are "leaf key | today ID" pairs with the reason the
// leaf may stay below today's highest row.
var notWeakerExceptions = map[string]string{
	"host winrm add | host.winrm.add": proxyOnlySSH,
	// today's host add is safety only with --proxy-command (risk_tiers_pinned:
	// "host ssh add ... --proxy-command nc"); hostSettings gives it to ssh alone
	"host winrm add | host.add":  proxyOnlySSH + " (host winrm add takes no --proxy-command, --key, --identity or --sudo-credential)",
	"host telnet add | host.add": proxyOnlySSH + " (not built: state New, no options of its own yet)",
	"host serial add | host.add": proxyOnlySSH + " (not built: state New, no options of its own yet)",
}

// proxyOnlySSH: the rows of today's host add are about --proxy-command, an
// OpenSSH ProxyCommand; only host ssh add takes it, and keeps the rows.
const proxyOnlySSH = "the rows are about --proxy-command, which carries only an SSH connection; this provider has no such option"

func TestTierScalesMatch(t *testing.T) {
	pairs := []struct {
		today tier
		v27   capability.Tier
	}{{tierRead, capability.Read}, {tierChange, capability.Change}, {tierProtected, capability.Protected},
		{tierDangerous, capability.Dangerous}, {tierSafety, capability.Safety}, {tierPerson, capability.Person}}
	for _, p := range pairs {
		if int(p.today) != int(p.v27) {
			t.Errorf("tier %d of today is %d in internal/capability: the two scales must match", p.today, p.v27)
		}
	}
}

func TestLeafNotWeaker(t *testing.T) {
	for _, l := range capability.All() {
		got := leafTier(l.Key)
		for _, id := range slices.Concat(l.Today, l.Carries) {
			want := todayTierOf(id)
			if int(got) >= int(want) {
				continue
			}
			pair := l.Key.String() + " | " + id
			if _, ok := notWeakerExceptions[pair]; ok {
				continue
			}
			t.Errorf("%s: carries %s, whose highest tier today is %d, but its own highest is %d", l.Key, id, want, got)
		}
	}
	for pair := range notWeakerExceptions {
		if !exceptionUsed(pair) {
			t.Errorf("notWeakerExceptions has %q, which no leaf needs: drop it", pair)
		}
	}
}

// TestGoneCarriedRunsNotWeaker: until the switch to the v2.7 rows a leaf
// runs today's rows (riskRows), so each command the cut removed is carried
// by a command that runs at least as strict as it did (the old edit's
// protection-off row lives on in every type's edit, C564).
func TestGoneCarriedRunsNotWeaker(t *testing.T) {
	byID := map[string]*cobra.Command{}
	for _, c := range allCommands(newRoot(tcl)) {
		byID[cmdID(c)] = c
	}
	n := 0
	for _, l := range capability.All() {
		c, ok := byID[strings.Join(l.Key.Path(), ".")]
		if !ok {
			continue
		}
		for _, id := range slices.Concat(l.Today, l.Carries) {
			if _, live := cmdKeys[id]; live {
				continue
			}
			n++
			want, got := todayTierOf(id), todayHighest(c)
			if _, ok := notWeakerExceptions[l.Key.String()+" | "+id]; got < want && !ok {
				t.Errorf("%s: carries %s, which was %s, but runs at most %s", cmdID(c), id, want, got)
			}
		}
	}
	if n == 0 {
		t.Fatal("no removed command is carried by a command: the check ran over nothing")
	}
}

// todayTierOf is the highest tier of id's rows today. A command the cut
// removed has no safety key any more: its rows are read by today's key.
func todayTierOf(id string) tier {
	key, ok := cmdKeys[id]
	if !ok {
		k := capability.TodayKeys()[id]
		key = safetyKey{k.Type, k.Area, k.Verb}
	}
	return todayTier(key)
}

// todayRows are today's rows as riskRows starts, before dropRemoved takes
// the rows of a key no command has any more.
var todayRows = append(rowsOf(capability.TodayRows()), tableRows(capability.TierRows())...)

// todayTier is the highest tier of today's rows for key, whatever their
// condition.
func todayTier(key safetyKey) tier {
	best := tierRead
	for _, r := range todayRows {
		if r.key == key && r.tier > best {
			best = r.tier
		}
	}
	return best
}

// leafTier is the highest tier of the v2.7 rows that reach k, whatever
// their condition.
func leafTier(k capability.Key) capability.Tier {
	best := capability.Read
	for _, r := range capability.Rows(k) {
		best = max(best, r.Tier)
	}
	return best
}

func exceptionUsed(pair string) bool {
	for _, l := range capability.All() {
		for _, id := range slices.Concat(l.Today, l.Carries, []string{strings.Join(l.Key.Path(), ".")}) {
			if l.Key.String()+" | "+id == pair && int(leafTier(l.Key)) < int(todayTierOf(id)) {
				return true
			}
		}
	}
	return false
}
