package cli

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/spf13/pflag"
)

// TestGateAnswersPinned pins the ssh gate's answer to every command of
// today, typed bare, with --help, with the flags its read form reads, with
// a target word or --to PATH where the gate reads them, for a read key, a
// read key with network, a full key and a --shell-access key. The cut re-keys
// the gate's tables by safety key (cut plan, PR B1): this file must not
// change when it does. KOMANDO_GOLDEN_UPDATE=1 writes it again (only on
// purpose).
func TestGateAnswersPinned(t *testing.T) {
	invHome(t)
	gateInventory(t)
	probes := gateProbes()
	var lines []string
	if os.Getenv("KOMANDO_GOLDEN_UPDATE") == "1" {
		// a tree of its own per question: what is written can never hold a
		// flag an earlier question left set
		for _, p := range probes {
			for _, k := range gateKeys {
				name, _, e := gateCheck(slices.Clone(p.words), k.key)
				lines = append(lines, gateAnswerLine(p.words, k, name, e))
			}
		}
	} else {
		lines = gateSharedLines(t, probes)
	}
	slices.Sort(lines)
	got := strings.Join(lines, "\n") + "\n"
	file := filepath.Join("testdata", "gate_answers_pinned.txt")
	if os.Getenv("KOMANDO_GOLDEN_UPDATE") == "1" {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	wantSet := map[string]bool{}
	for _, l := range want {
		wantSet[l] = true
	}
	gotSet := map[string]bool{}
	for _, l := range lines {
		gotSet[l] = true
		if !wantSet[l] {
			t.Errorf("changed or new: %s", l)
		}
	}
	for _, l := range want {
		if !gotSet[l] {
			t.Errorf("gone: %s", l)
		}
	}
}

// gateProbeKey is a key the gate is asked for, with the name the pin file
// gives it.
type gateProbeKey struct {
	name string
	key  gateKey
}

var gateKeys = []gateProbeKey{{"read", readKey}, {"netread", netReadKey}, {"full", fullKey}, {"shell", shellAccessKey}}

// gateProbe is one line put to the gate. later is true when an earlier
// probe of the same command ran before it: only such a line can see a flag
// that probe left set.
type gateProbe struct {
	words []string
	later bool
}

// gateProbes is every probe of every command, once per command ID.
func gateProbes() []gateProbe {
	var probes []gateProbe
	seen := map[string]bool{}
	for _, c := range allCommands(newRoot(tcl)) {
		id := cmdID(c)
		if strings.HasPrefix(c.Name(), "__") || seen[id] {
			continue
		}
		seen[id] = true
		path := strings.Fields(strings.TrimPrefix(c.CommandPath(), "komando"))
		for i, extra := range gateProbeFlags(id) {
			probes = append(probes, gateProbe{slices.Concat(path, extra), i > 0})
		}
	}
	return probes
}

// gateAnswerLine is one line of the pin file.
func gateAnswerLine(words []string, k gateProbeKey, name string, e *out.Error) string {
	answer := "runs"
	if e != nil {
		answer = e.Code + "|" + e.Message
	}
	return fmt.Sprintf("%q\t%s\t%s\t%s", strings.Join(words, " "), k.name, name, answer)
}

// gateSampleSize is how many lines are asked again on a tree of their own.
const gateSampleSize = 50

// gateSharedLines asks every probe on one tree: gateCheck builds a tree of
// its own per question, which is most of this test's time. Every flag a
// probe set is put back after it. A fixed sample of the lines that follow
// another probe of their command is then asked on a tree of its own, and
// must get the same name and answer: a flag left set shows there.
func gateSharedLines(t *testing.T, probes []gateProbe) []string {
	t.Helper()
	type sampled struct {
		words []string
		key   gateProbeKey
		at    int
	}
	sc, root := gateTree()
	var lines []string
	var later []sampled
	for _, p := range probes {
		for _, k := range gateKeys {
			name, _, e := gateCheckIn(sc, root, slices.Clone(p.words), k.key)
			lines = append(lines, gateAnswerLine(p.words, k, name, e))
			if p.later {
				later = append(later, sampled{p.words, k, len(lines) - 1})
			}
		}
		if err := resetChangedFlags(root, p.words); err != nil {
			t.Error(err)
		}
	}
	if err := pinCount("gate answer", len(lines), len(probes)*len(gateKeys)); err != nil {
		t.Error(err)
	}
	if len(later) < gateSampleSize {
		t.Fatalf("%d lines follow another probe, fewer than the sample of %d", len(later), gateSampleSize)
	}
	pick := rand.New(rand.NewPCG(550, 1)).Perm(len(later))[:gateSampleSize]
	for _, i := range pick {
		s := later[i]
		name, _, e := gateCheck(slices.Clone(s.words), s.key.key)
		if fresh := gateAnswerLine(s.words, s.key, name, e); fresh != lines[s.at] {
			t.Errorf("a flag an earlier probe set is still set:\n shared tree: %s\n fresh tree:  %s", lines[s.at], fresh)
		}
	}
	return lines
}

// resetChangedFlags puts every flag a probe changed on the command words
// name back to its default, so the next question on the same tree reads
// none of them. A line that names no command parsed no flag.
func resetChangedFlags(root *cobra.Command, words []string) error {
	c, _, err := root.Find(words)
	if err != nil {
		return nil
	}
	var bad error
	c.Flags().VisitAll(func(f *pflag.Flag) {
		if !f.Changed {
			return
		}
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			_ = sv.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
		if f.Value.String() != f.DefValue {
			bad = fmt.Errorf("flag --%s of %q is %q after the reset, its default is %q", f.Name, strings.Join(words, " "), f.Value.String(), f.DefValue)
		}
	})
	return bad
}

// shellAccessKey is a full key added with --shell-access, called with
// the terminal sshd gives it.
var shellAccessKey = gateKey{network: true, shellAccess: true, tty: true}

// gateProbeFlags are the words each command is probed with after its
// path: none, --help, each flag its read form reads, one target word for
// a command gateTargetArgs reads, and --to PATH for one gateSavesHere
// names.
func gateProbeFlags(id string) [][]string {
	probes := [][]string{nil, {"--help"}}
	for _, f := range []string{"read-only", "write", "analyze", "refresh"} {
		if gateReadForm[cmdKeys[id]] != nil {
			probes = append(probes, []string{"--" + f})
		}
	}
	if gateTargetArgs[cmdKeys[id]] != nil {
		probes = append(probes, []string{"web"})
	}
	if gateSavesHere[cmdKeys[id]] != nil {
		probes = append(probes, []string{"--to", "/tmp/x"})
	}
	return probes
}
