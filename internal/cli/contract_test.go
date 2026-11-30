package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// The rule for meta.contract (docs/features/output.md, "Will my scripts keep
// working?"): a documented key of the JSON output that the last release had
// and this tree no longer has (removed, or renamed: the old name is gone)
// moves out.Contract up by one, unless it is listed in contractAllowed with
// the reason it is not a break. The documented keys are read from the
// schema golden (testdata/schema_golden.json, what `komando schema` prints)
// and compared with testdata/contract_baseline.txt, the same keys of the
// last release.
//
// The release commit records the baseline from the schema it releases
// (CONTRIBUTING.md, "Release a version", step 1):
//
//	KOMANDO_CONTRACT_RECORD=v0.19.0 go test ./internal/cli -run '^TestContractNumber$'
//
// KOMANDO_CONTRACT_FROM=<file> records from another schema file than the
// golden (for example `git show v0.18.1:internal/cli/testdata/schema_golden.json`).

const contractBaselineFile = "testdata/contract_baseline.txt"

// contractAllowed: documented keys the last release had that may go without
// a new contract number, each with the reason. Empty after the number moves:
// an entry for a key the last release did not have, or one that is still
// there, fails as stale.
var contractAllowed = map[string]string{}

func TestContractNumber(t *testing.T) {
	cur, curContract := contractKeysOf(t, "testdata/schema_golden.json")
	if release := os.Getenv("KOMANDO_CONTRACT_RECORD"); release != "" {
		from := "testdata/schema_golden.json"
		if f := os.Getenv("KOMANDO_CONTRACT_FROM"); f != "" {
			from = f
		}
		keys, contract := contractKeysOf(t, from)
		writeContractBaseline(t, release, contract, keys)
		return
	}
	base := readContractBaseline(t)
	if curContract != out.Contract {
		t.Fatalf("the schema golden says contract %d, out.Contract is %d: record the golden again (KOMANDO_GOLDEN_UPDATE=1, TestSchemaGolden)", curContract, out.Contract)
	}
	for _, p := range contractProblems(base, cur, out.Contract, contractAllowed) {
		t.Error(p)
	}
}

// TestContractNumberRule pins the rule itself on small key lists.
func TestContractNumberRule(t *testing.T) {
	base := contractBaseline{release: "v1.0.0", contract: 2, keys: []string{"command a", "command b", "error_code X"}}
	all := []string{"command a", "command b", "error_code X"}
	noB := []string{"command a", "error_code X"}
	for _, c := range []struct {
		name     string
		cur      []string
		contract int
		allowed  map[string]string
		want     []string // a part of each problem, in order
	}{
		{"nothing removed, same number", append(all, "command c"), 2, nil, nil},
		{"a key removed, same number", noB, 2, nil, []string{"command b: in v1.0.0 (contract 2), gone now"}},
		{"a key renamed, same number", []string{"command a", "command b2", "error_code X"}, 2, nil, []string{"command b: in v1.0.0"}},
		{"a key removed, number up by one", noB, 3, nil, nil},
		{"number up by one, nothing removed", all, 3, nil, nil},
		{"a key removed and allowed with a reason", noB, 2, map[string]string{"command b": "never worked"}, nil},
		{"allowed without a reason", noB, 2, map[string]string{"command b": " "}, []string{"command b: allowed without a reason"}},
		{"allowed but still there", all, 2, map[string]string{"command b": "never worked"}, []string{"command b: allowed to go but still there"}},
		{"allowed but not in the release", all, 2, map[string]string{"command z": "never worked"}, []string{"command z: allowed to go but not in v1.0.0"}},
		{"allowed while the number moved", noB, 3, map[string]string{"command b": "never worked"}, []string{"command b: allowed to go, but contract 3 already says it"}},
		{"number up by two", noB, 4, nil, []string{"out.Contract is 4: one more than v1.0.0's 2 at most"}},
		{"number down", all, 1, nil, []string{"out.Contract is 1, lower than v1.0.0's 2"}},
	} {
		got := contractProblems(base, c.cur, c.contract, c.allowed)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %q, want %d problem(s) %q", c.name, got, len(c.want), c.want)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: problem %d is %q, want it to say %q", c.name, i, got[i], w)
			}
		}
	}
}

// TestContractKeys pins which parts of `komando schema` are documented keys.
func TestContractKeys(t *testing.T) {
	schema := `{"ok":true,"command":"schema","data":{
		"contract":2,
		"envelope":{"ok":"bool","meta":"{contract}"},
		"exit_codes":{"0":"success","3":"not found"},
		"error_codes":[{"code":"NOT_FOUND","exit":3,"hint":"h"}],
		"global_flags":[{"name":"dry-run","type":"bool"}],
		"env":{"KOMANDO_HOME":"where"},
		"target_selectors":{"@GROUP":"a group"},
		"commands":[{"path":"komando host ssh list","flags":[{"name":"limit","type":"int"}],"confirm":[{"tier":"read"}]}]
	},"meta":{"contract":2}}`
	f := filepath.Join(t.TempDir(), "schema.json")
	if err := os.WriteFile(f, []byte(schema), 0o644); err != nil {
		t.Fatal(err)
	}
	keys, contract := contractKeysOf(t, f)
	want := []string{
		"command host ssh list",
		"envelope meta", "envelope ok",
		"error_code NOT_FOUND",
		"exit_code 0", "exit_code 3",
		"global_flag dry-run",
		"schema_field commands",
		"schema_field commands[].confirm",
		"schema_field commands[].confirm[].tier",
		"schema_field commands[].flags",
		"schema_field commands[].flags[].name",
		"schema_field commands[].flags[].type",
		"schema_field commands[].path",
		"schema_field contract",
		"schema_field env",
		"schema_field envelope",
		"schema_field error_codes",
		"schema_field error_codes[].code",
		"schema_field error_codes[].exit",
		"schema_field error_codes[].hint",
		"schema_field exit_codes",
		"schema_field global_flags",
		"schema_field global_flags[].name",
		"schema_field global_flags[].type",
		"schema_field target_selectors",
	}
	if contract != 2 || !slices.Equal(keys, want) {
		t.Errorf("contract %d, keys:\n%s\nwant contract 2, keys:\n%s", contract, strings.Join(keys, "\n"), strings.Join(want, "\n"))
	}
}

type contractBaseline struct {
	release  string
	contract int
	keys     []string
}

// contractProblems applies the rule: every key of the release that cur no
// longer has needs contract to be one more than the release's, or an entry
// in allowed with a reason.
func contractProblems(base contractBaseline, cur []string, contract int, allowed map[string]string) []string {
	var problems []string
	switch {
	case contract < base.contract:
		return []string{fmt.Sprintf("out.Contract is %d, lower than %s's %d", contract, base.release, base.contract)}
	case contract > base.contract+1:
		return []string{fmt.Sprintf("out.Contract is %d: one more than %s's %d at most", contract, base.release, base.contract)}
	}
	moved := contract == base.contract+1
	have := map[string]bool{}
	for _, k := range cur {
		have[k] = true
	}
	inBase := map[string]bool{}
	for _, k := range base.keys {
		inBase[k] = true
		if have[k] || moved {
			continue
		}
		if _, ok := allowed[k]; ok {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: in %s (contract %d), gone now: a removed or renamed key raises out.Contract to %d (internal/out/out.go), or goes in contractAllowed with the reason",
			k, base.release, base.contract, base.contract+1))
	}
	names := make([]string, 0, len(allowed))
	for k := range allowed {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		switch {
		case strings.TrimSpace(allowed[k]) == "":
			problems = append(problems, fmt.Sprintf("%s: allowed without a reason", k))
		case !inBase[k]:
			problems = append(problems, fmt.Sprintf("%s: allowed to go but not in %s: take it out of contractAllowed", k, base.release))
		case have[k]:
			problems = append(problems, fmt.Sprintf("%s: allowed to go but still there: take it out of contractAllowed", k))
		case moved:
			problems = append(problems, fmt.Sprintf("%s: allowed to go, but contract %d already says it: take it out of contractAllowed", k, contract))
		}
	}
	return problems
}

// contractDataKeyed are the maps of the schema whose keys are data, not
// field names: their keys are listed by kind (exit_code) or not at all
// (env and target_selectors describe input, not output).
var contractDataKeyed = map[string]bool{"envelope": true, "exit_codes": true, "env": true, "target_selectors": true}

// contractKeysOf reads a `komando -o json schema` answer and returns its
// documented keys, sorted, and its contract number.
func contractKeysOf(t *testing.T, file string) ([]string, int) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Data json.RawMessage `json:"data"`
	}
	var doc struct {
		Contract   int                     `json:"contract"`
		Envelope   map[string]any          `json:"envelope"`
		ExitCodes  map[string]any          `json:"exit_codes"`
		ErrorCodes []struct{ Code string } `json:"error_codes"`
		Global     []struct{ Name string } `json:"global_flags"`
		Commands   []struct{ Path string } `json:"commands"`
	}
	var data any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if err := json.Unmarshal(raw.Data, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if err := json.Unmarshal(raw.Data, &data); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	set := map[string]bool{}
	for k := range doc.Envelope {
		set["envelope "+k] = true
	}
	for k := range doc.ExitCodes {
		set["exit_code "+k] = true
	}
	for _, e := range doc.ErrorCodes {
		set["error_code "+e.Code] = true
	}
	for _, f := range doc.Global {
		set["global_flag "+f.Name] = true
	}
	for _, c := range doc.Commands {
		set["command "+strings.TrimPrefix(c.Path, "komando ")] = true
	}
	contractFields("", data, set)
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, doc.Contract
}

// contractFields adds "schema_field <path>" for every field name of the
// schema document under path; an array's elements share the path with "[]".
func contractFields(path string, v any, set map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			set["schema_field "+p] = true
			if path == "" && contractDataKeyed[k] {
				continue
			}
			contractFields(p, e, set)
		}
	case []any:
		for _, e := range x {
			contractFields(path+"[]", e, set)
		}
	}
}

func readContractBaseline(t *testing.T) contractBaseline {
	t.Helper()
	f, err := os.Open(contractBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b contractBaseline
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "release "):
			b.release = strings.TrimPrefix(line, "release ")
		case strings.HasPrefix(line, "contract "):
			if b.contract, err = strconv.Atoi(strings.TrimPrefix(line, "contract ")); err != nil {
				t.Fatalf("%s: %q: %v", contractBaselineFile, line, err)
			}
		default:
			b.keys = append(b.keys, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if b.release == "" || b.contract == 0 || len(b.keys) == 0 {
		t.Fatalf("%s: no release, contract or keys", contractBaselineFile)
	}
	return b
}

func writeContractBaseline(t *testing.T, release string, contract int, keys []string) {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("# The documented keys of komando's JSON output at the last release.\n")
	b.WriteString("# TestContractNumber (contract_test.go) compares the schema golden with it.\n")
	b.WriteString("# Recorded, never edited by hand: see the comment above TestContractNumber.\n")
	fmt.Fprintf(&b, "release %s\ncontract %d\n", release, contract)
	for _, k := range keys {
		b.WriteString(k + "\n")
	}
	if err := os.WriteFile(contractBaselineFile, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
