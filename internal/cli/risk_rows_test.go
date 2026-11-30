package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// TestRiskRows pins how a row's condition reads the words of a command, the
// words after `--`, and the approvals `komando schema` shows.
func TestRiskRows(t *testing.T) {
	t.Run("ssh unit", func(t *testing.T) {
		for _, c := range []struct {
			words []string
			want  bool
		}{
			{[]string{"web1", "ssh"}, true},
			{[]string{"web1", "sshd"}, true},
			{[]string{"web1", "ssh.service"}, true},
			{[]string{"web1", "sshd.service"}, true},
			{[]string{"web1", "ssh.socket"}, true},
			{[]string{"web1", "sshd.socket"}, true},
			{[]string{"web1", "nginx"}, false},
			{[]string{"web1", "sshd-keygen"}, false},
			{[]string{"web1", "ssh.timer"}, false},
			{[]string{"web1"}, false},
			{nil, false},
		} {
			if got := sshUnit(c.words); got != c.want {
				t.Errorf("sshUnit(%q) = %v, want %v", c.words, got, c.want)
			}
			if got := namedWhen("ssh-unit")(c.words); got != c.want {
				t.Errorf("ssh-unit(%q) = %v, want %v", c.words, got, c.want)
			}
		}
	})

	t.Run("named conditions", func(t *testing.T) {
		for _, c := range []struct {
			when  string
			words []string
			want  bool
		}{
			{"not-flag:force", nil, true},
			{"not-flag:force", []string{"web1"}, true},
			{"not-flag:force", []string{"--force"}, false},
			{"not-flag:force", []string{"--force=true"}, false},
			{"not-flag:force", []string{"--force=false"}, true},
			{"not-flag:force", []string{"--other"}, true},
			{"all-flags:a,b", []string{"--a", "--b"}, true},
			{"all-flags:a,b", []string{"--b=true", "x", "--a=true"}, true},
			{"all-flags:a,b", []string{"--a"}, false},
			{"all-flags:a,b", []string{"--b"}, false},
			{"all-flags:a,b", []string{"--a=false", "--b"}, false},
			{"all-flags:a,b", nil, false},
			{"all-flags:a", []string{"--a"}, true},
			{"any-flag:a,b", []string{"--a"}, true},
			{"any-flag:a,b", []string{"--b=true"}, true},
			{"any-flag:a,b", []string{"--a", "--b"}, true},
			{"any-flag:a,b", []string{"--c"}, false},
			{"any-flag:a,b", []string{"--a=false"}, false},
			{"any-flag:a,b", nil, false},
			{"word:x,y", []string{"y"}, true},
			{"word:x,y", []string{"web1", "x"}, true},
			{"word:x,y", []string{"z"}, false},
			{"word:x,y", nil, false},
			{"flag:a", []string{"--a"}, true},
			{"flag:a", []string{"--a=true"}, true},
			{"flag:a", []string{"--a=false"}, false},
			{"value:a", []string{"--a=1"}, true},
			{"value:a", []string{"--a", "1"}, true},
			{"value:a", []string{"--a="}, false},
			{"one-arg", []string{"web1"}, true},
			{"one-arg", []string{"web1", "x"}, false},
			{"one-arg", []string{"web1", "--", "x"}, true},
			{"one-arg", nil, false},
			{"rule-off", []string{"r", "--off=true"}, true},
			{"rule-off", []string{"r", "--off=false"}, false},
		} {
			f := namedWhen(c.when)
			if f == nil {
				t.Fatalf("namedWhen(%q) is nil", c.when)
			}
			if got := f(c.words); got != c.want {
				t.Errorf("%s on %q = %v, want %v", c.when, c.words, got, c.want)
			}
		}
		if namedWhen("") != nil {
			t.Error("a row with no condition has no function")
		}
		defer func() {
			if r := recover(); r == nil || !strings.Contains(r.(string), "unknown condition nope") {
				t.Errorf("an unknown condition panics with its name, got %v", r)
			}
		}()
		namedWhen("nope:x")
	})

	// the v2.7 conditions as a function and in words
	t.Run("v2.7 conditions", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			cond  capability.Cond
			words []string
			want  bool
			text  string
		}{
			{"words, one is given", capability.Cond{Words: []string{"0", "--replicas=0"}}, []string{"app", "0"}, true, "0 --replicas=0"},
			{"words, none given", capability.Cond{Words: []string{"0", "--replicas=0"}}, []string{"app", "3"}, false, "0 --replicas=0"},
			{"words, the flag form", capability.Cond{Words: []string{"0", "--replicas=0"}}, []string{"--replicas=0"}, true, "0 --replicas=0"},
			{"not a flag, given", capability.Cond{Flags: []string{"off"}, Not: true}, []string{"--off"}, false, "without --off"},
			{"not a flag, not given", capability.Cond{Flags: []string{"off"}, Not: true}, []string{"x"}, true, "without --off"},
			{"protection off", capability.Cond{Flags: []string{"protected"}, Value: "false"}, []string{"web1", "--protected=false"}, true, "with --protected=false or --unset protected"},
			{"protection kept", capability.Cond{Flags: []string{"protected"}, Value: "false"}, []string{"web1", "--protected=true"}, false, "with --protected=false or --unset protected"},
			{"a flag with a value", capability.Cond{Flags: []string{"mfa"}, Value: "false"}, []string{"--mfa=false"}, true, "with --mfa=false"},
			{"a flag with another value", capability.Cond{Flags: []string{"mfa"}, Value: "false"}, []string{"--mfa=true"}, false, "with --mfa=false"},
			{"two flags, both given", capability.Cond{Flags: []string{"a", "b"}}, []string{"--b", "--a=x"}, true, "with --a --b"},
			{"two flags, one given", capability.Cond{Flags: []string{"a", "b"}}, []string{"--a"}, false, "with --a --b"},
			{"no condition", capability.Cond{}, nil, false, ""},
		} {
			f, text := condWhen(c.cond)
			if text != c.text {
				t.Errorf("%s: in words %q, want %q", c.name, text, c.text)
			}
			if c.text == "" {
				if f != nil {
					t.Errorf("%s: a function for no condition", c.name)
				}
				continue
			}
			if got := f(c.words); got != c.want {
				t.Errorf("%s: on %q = %v, want %v", c.name, c.words, got, c.want)
			}
		}
	})

	t.Run("words after --", func(t *testing.T) {
		for _, c := range []struct {
			words []string
			want  []string
		}{
			{[]string{"a", "b"}, []string{"a", "b"}},
			{[]string{"a", "--force", "b"}, []string{"a", "b"}},
			{[]string{"a", "--", "b"}, []string{"a"}},
			{[]string{"a", "--", "--force", "b"}, []string{"a"}},
			{[]string{"--", "a"}, nil},
			{[]string{"-x", "--", "a"}, nil},
		} {
			if got := riskArgs(c.words); !slices.Equal(got, c.want) {
				t.Errorf("riskArgs(%q) = %q, want %q", c.words, got, c.want)
			}
		}
		_, words, pos := lineWords([]string{"host", "ssh", "exec", "web1", "--", "rm", "--force", "x"})
		if want := []string{"web1", "--", "rm", "--force", "x"}; !slices.Equal(words, want) || !slices.Equal(pos, []string{"web1"}) {
			t.Errorf("lineWords split at --: words %q pos %q, want %q and [web1]", words, pos, want)
		}
		// a line with --, then a word that is a flag of the command: it stays a word
		r := riskOfLine([]string{"host", "ssh", "exec", "web1", "--", "df", "--protected=false"})
		if r.tier == tierSafety {
			t.Errorf("a word after -- was read as a flag of the command: tier %s", r.tier)
		}
	})

	t.Run("row ids", func(t *testing.T) {
		ids := riskRowIDs()
		if len(ids) != len(riskRows) || len(ids) == 0 {
			t.Fatalf("%d ids for %d rows", len(ids), len(riskRows))
		}
		named := 0
		for i, r := range riskRows {
			if ids[i] != keyID(r.key) {
				t.Errorf("row %d: id %q, want %q", i, ids[i], keyID(r.key))
			}
			if ids[i] != "" {
				named++
			}
		}
		if named < len(ids)/2 {
			t.Errorf("only %d of %d rows name a command", named, len(ids))
		}
	})

	// one entry per approval: a row that asks what the command always asks
	// says nothing more
	t.Run("confirm schema", func(t *testing.T) {
		c, _, _ := lineWords([]string{"policy", "remove", "x"})
		if c == nil {
			t.Fatal("no policy remove")
		}
		k, ok := cmdKeys[cmdID(c)]
		if !ok {
			t.Fatal("policy remove has no key")
		}
		saved := riskRows
		t.Cleanup(func() { riskRows = saved })
		other := safetyKey{"nothing", "", "here"}
		yes := func([]string) bool { return true }
		riskRows = []riskRow{
			{key: k, tier: tierChange},
			{key: k, when: yes, cond: "with --a", tier: tierChange},
			{key: k, when: yes, cond: "with --b", tier: tierSafety},
			{key: k, when: yes, cond: "with --c", tier: tierChange, bulk: "deleting many"},
			{key: k, when: yes, cond: "with --d", tier: tierDangerous, dynamic: "it holds"},
			{key: k, when: yes, tier: tierPerson, dynamic: "a person is there"},
			{key: other, when: yes, cond: "with --e", tier: tierPerson},
		}
		want := []confirmSchema{
			{Tier: "change"},
			{Tier: "safety", Flag: "--yes", When: "with --b"},
			{Tier: "change", Flag: "--yes", When: "with --c: deleting many (CONFIRM_REQUIRED)"},
			{Tier: "dangerous", Flag: "--allow-dangerous", When: "with --d, when it holds"},
			{Tier: "person", When: "when a person is there"},
		}
		if got := confirmOf(c); !slices.Equal(got, want) {
			t.Errorf("confirmOf = %+v, want %+v", got, want)
		}
		// a row with no condition sets what is always asked
		riskRows = []riskRow{{key: k, tier: tierSafety}, {key: k, when: yes, cond: "with --a", tier: tierSafety}}
		if got, want := confirmOf(c), []confirmSchema{{Tier: "safety", Flag: "--yes"}}; !slices.Equal(got, want) {
			t.Errorf("confirmOf, one approval = %+v, want %+v", got, want)
		}
	})
}

func TestLineWordsReadsWordsAndFlags(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		command string
		words   []string
		pos     []string
	}{
		{"positional words", "queue kafka topic delete q1 t", "komando queue kafka topic delete", []string{"q1", "t"}, []string{"q1", "t"}},
		{"a flag becomes --name=value", "host ssh edit web1 --protected=false", "komando host ssh edit", []string{"web1", "--protected=false"}, []string{"web1"}},
		{"a bare bool flag becomes =true", "host ssh exec web1 --read-only -- df -h", "komando host ssh exec", []string{"web1", "--read-only=true", "--", "df", "-h"}, []string{"web1"}},
		{"words after -- are kept apart", "host ssh exec web1 -- uptime", "komando host ssh exec", []string{"web1", "--", "uptime"}, []string{"web1"}},
		{"an alias finds its command", "host ssh ls", "komando host ssh list", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, words, pos := lineWords(strings.Fields(tt.line))
			if c == nil || c.CommandPath() != tt.command {
				t.Fatalf("lineWords(%q) command = %v, want %s", tt.line, c, tt.command)
			}
			if !slices.Equal(words, tt.words) || !slices.Equal(pos, tt.pos) {
				t.Errorf("lineWords(%q) words %q pos %q, want words %q pos %q", tt.line, words, pos, tt.words, tt.pos)
			}
		})
	}
}

func TestLineWordsNoCommand(t *testing.T) {
	for _, line := range []string{"", "nosuchcommand", "nosuchcommand web1"} {
		if c, words, pos := lineWords(strings.Fields(line)); c != nil || words != nil || pos != nil {
			t.Errorf("lineWords(%q) = %v %q %q, want nothing", line, c, words, pos)
		}
	}
}

func TestLineWordsBadFlagKeepsTheCommand(t *testing.T) {
	c, words, _ := lineWords([]string{"queue", "kafka", "topic", "delete", "q1", "--nosuchflag"})
	if c == nil || c.CommandPath() != "komando queue kafka topic delete" {
		t.Fatalf("a bad flag lost the command: %v", c)
	}
	if !slices.Contains(words, "--nosuchflag") {
		t.Errorf("the words the run will complain about are gone: %q", words)
	}
}

// A repeatable flag gives one word per value, as the person typed it: a
// comma or a double quote in a value does not join it to the next value or
// hide it from a risk word (snippet exec --var is a KEY=VALUE flag).
func TestLineWordsOneWordPerFlagValue(t *testing.T) {
	_, words, _ := lineWords([]string{"snippet", "exec", "dk", "web", "--var", "sub=a,b", "--var", `k="rm`, "--no-sudo"})
	want := []string{"dk", "web", "--no-sudo=true", "--var=sub=a,b", `--var=k="rm`}
	if !slices.Equal(words, want) {
		t.Errorf("words %q, want %q", words, want)
	}
}
