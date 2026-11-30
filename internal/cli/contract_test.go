package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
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
// the reason it is not a break. The documented keys come from three places
// of a source tree, read by contractKeysOf:
//
//   - internal/cli/testdata/schema_golden.json (what `komando schema`
//     prints): command IDs, error and exit codes, envelope fields, global
//     flags and the field names of the schema itself;
//   - internal/out (its Go source): the fields of meta and error;
//   - internal/cli/testdata/shapes.json (TestOutputShapes): the field names
//     inside data, per recorded answer.
//
// They are compared with testdata/contract_baseline.txt, the same keys of
// the newest release in CHANGELOG.md. The release commit records it
// (CONTRIBUTING.md, "Release a version", step 1):
//
//	KOMANDO_CONTRACT_RECORD=v0.19.0 go test ./internal/cli -run '^TestContractNumber$'
//
// KOMANDO_CONTRACT_FROM=<folder> records from another source tree than this
// one, for example a release unpacked with `git archive v0.18.1 | tar -x -C <folder>`.

const contractBaselineFile = "testdata/contract_baseline.txt"

// contractAllowed: documented keys the last release had that may go without
// a new contract number, each with the reason. Empty after the number moves:
// an entry for a key the last release did not have, or one that is still
// there, fails as stale.
var contractAllowed = map[string]string{}

func TestContractNumber(t *testing.T) {
	if release := os.Getenv("KOMANDO_CONTRACT_RECORD"); release != "" {
		root := filepath.Join("..", "..")
		if f := os.Getenv("KOMANDO_CONTRACT_FROM"); f != "" {
			root = f
		}
		keys, contract := contractKeysOf(t, root)
		writeContractBaseline(t, release, contract, keys)
		return
	}
	cur, curContract := contractKeysOf(t, filepath.Join("..", ".."))
	base := readContractBaseline(t)
	cl, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if p := contractReleaseProblem(base.release, newestChangelogTag(t, string(cl))); p != "" {
		t.Error(p)
	}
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
	shapes := contractBaseline{release: "v1.0.0", contract: 2, keys: []string{
		"data_field a: items", "data_field a: items[].name", "data_field b: name", "shape_case a", "shape_case b",
	}}
	for _, c := range []struct {
		name     string
		base     *contractBaseline
		cur      []string
		contract int
		allowed  map[string]string
		want     []string // a part of each problem, in order
	}{
		{"nothing removed, same number", nil, append(all, "command c"), 2, nil, nil},
		{"a key removed, same number", nil, noB, 2, nil, []string{"command b: in v1.0.0 (contract 2), gone now"}},
		{"a key renamed, same number", nil, []string{"command a", "command b2", "error_code X"}, 2, nil, []string{"command b: in v1.0.0"}},
		{"a key removed, number up by one", nil, noB, 3, nil, nil},
		{"number up by one, nothing removed", nil, all, 3, nil, nil},
		{"a key removed and allowed with a reason", nil, noB, 2, map[string]string{"command b": "never worked"}, nil},
		{"allowed without a reason", nil, noB, 2, map[string]string{"command b": " "}, []string{"command b: allowed without a reason"}},
		{"allowed but still there", nil, all, 2, map[string]string{"command b": "never worked"}, []string{"command b: allowed to go but still there"}},
		{"allowed but not in the release", nil, all, 2, map[string]string{"command z": "never worked"}, []string{"command z: allowed to go but not in v1.0.0"}},
		{"allowed while the number moved", nil, noB, 3, map[string]string{"command b": "never worked"}, []string{"command b: allowed to go, but contract 3 already says it"}},
		{"number up by two", nil, noB, 4, nil, []string{"out.Contract is 4: one more than v1.0.0's 2 at most"}},
		{"number down", nil, all, 1, nil, []string{"out.Contract is 1, lower than v1.0.0's 2"}},
		{"a data field renamed", &shapes, []string{"data_field a: entries", "data_field a: entries[].name", "data_field b: name", "shape_case a", "shape_case b"}, 2, nil,
			[]string{"data_field a: items: in v1.0.0", "data_field a: items[].name: in v1.0.0"}},
		{"a recorded answer gone: one line, not one per field", &shapes, []string{"data_field a: items", "data_field a: items[].name", "shape_case a"}, 2, nil,
			[]string{"shape_case b: in v1.0.0"}},
	} {
		b := base
		if c.base != nil {
			b = *c.base
		}
		got := contractProblems(b, c.cur, c.contract, c.allowed)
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

// TestContractReleaseRecorded: the baseline belongs to the newest release
// of the changelog, so a release commit that does not record it fails.
func TestContractReleaseRecorded(t *testing.T) {
	if p := contractReleaseProblem("v0.18.1", "v0.18.1"); p != "" {
		t.Errorf("same release: %q", p)
	}
	for _, c := range [][2]string{{"v0.18.1", "v0.19.0"}, {"v0.19.0", "v0.18.1"}} {
		p := contractReleaseProblem(c[0], c[1])
		if !strings.Contains(p, "recorded from "+c[0]) || !strings.Contains(p, "newest release in CHANGELOG.md is "+c[1]) || !strings.Contains(p, "KOMANDO_CONTRACT_RECORD="+c[1]) {
			t.Errorf("baseline %s, changelog %s: %q", c[0], c[1], p)
		}
	}
}

// TestContractKeys pins which parts of a source tree are documented keys.
func TestContractKeys(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/cli/testdata/schema_golden.json", `{"ok":true,"command":"schema","data":{
		"contract":2,
		"envelope":{"ok":"bool","meta":"{contract}"},
		"exit_codes":{"0":"success","3":"not found"},
		"error_codes":[{"code":"NOT_FOUND","exit":3,"hint":"h"}],
		"global_flags":[{"name":"dry-run","type":"bool"}],
		"env":{"KOMANDO_HOME":"where"},
		"target_selectors":{"@GROUP":"a group"},
		"commands":[{"path":"komando host ssh list","flags":[{"name":"limit","type":"int"}],"confirm":[{"tier":"read"}]}]
	},"meta":{"contract":2}}`)
	write("internal/cli/testdata/shapes.json", `{
		"host ssh list": {"ok":"bool","data":{"hosts":[{"name":"string","tags":["string"]}],"params":{"*":"string"}},"meta":{"contract":"number"}},
		"version": {"ok":"bool","data":{"version":"string"}},
		"host ssh show nope": {"ok":"bool","error":{"code":"code HOST_NOT_FOUND"}}
	}`)
	write("internal/out/out.go", "package out\n\n"+
		"type Meta struct {\n\tContract int `json:\"contract\"`\n\tSkipped []Skipped `json:\"skipped,omitempty\"`\n\tBlocked *Error `json:\"would_be_blocked,omitempty\"`\n\tlocal int\n}\n\n"+
		"type Skipped struct {\n\tName string `json:\"name\"`\n}\n\n"+
		"type Error struct {\n\tCode string `json:\"code\"`\n\tHint string `json:\"hint,omitempty\"`\n\tExit int `json:\"-\"`\n}\n")
	write("internal/out/out_test.go", "package out\n\ntype Meta struct {\n\tTestOnly int `json:\"test_only\"`\n}\n")
	keys, contract := contractKeysOf(t, root)
	want := []string{
		"command host ssh list",
		"data_field host ssh list: hosts",
		"data_field host ssh list: hosts[].name",
		"data_field host ssh list: hosts[].tags",
		"data_field host ssh list: params",
		"data_field host ssh list: params.*", // a map keyed by data (dataKeyed): any key
		"data_field version: version",
		"envelope meta", "envelope ok",
		"error code", "error hint",
		"error_code NOT_FOUND",
		"exit_code 0", "exit_code 3",
		"global_flag dry-run",
		"meta contract",
		"meta skipped",
		"meta skipped[].name",
		"meta would_be_blocked",
		"meta would_be_blocked.code",
		"meta would_be_blocked.hint",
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
		"shape_case host ssh list",
		"shape_case host ssh show nope",
		"shape_case version",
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
// in allowed with a reason. A recorded answer that is gone (shape_case) is
// one line, not one per field of its data.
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
		if c, _, ok := strings.Cut(strings.TrimPrefix(k, "data_field "), ": "); ok && strings.HasPrefix(k, "data_field ") && !have["shape_case "+c] && slices.Contains(base.keys, "shape_case "+c) {
			continue // the line for the whole answer says it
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

// contractReleaseProblem says what is wrong when the baseline was not
// recorded from the newest release of the changelog.
func contractReleaseProblem(baseline, newest string) string {
	if baseline == newest {
		return ""
	}
	return fmt.Sprintf("%s is recorded from %s, but the newest release in CHANGELOG.md is %s: the release commit records it with KOMANDO_CONTRACT_RECORD=%s (CONTRIBUTING.md, \"Release a version\", step 1)",
		contractBaselineFile, baseline, newest, newest)
}

// contractDataKeyed are the maps of the schema whose keys are data, not
// field names: their keys are listed by kind (exit_code) or not at all
// (env and target_selectors describe input, not output).
var contractDataKeyed = map[string]bool{"envelope": true, "exit_codes": true, "env": true, "target_selectors": true}

// contractKeysOf reads the documented keys of the source tree at root,
// sorted, and the contract number its schema golden names.
func contractKeysOf(t *testing.T, root string) ([]string, int) {
	t.Helper()
	file := filepath.Join(root, "internal", "cli", "testdata", "schema_golden.json")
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
	add := func(k string) { set[k] = true }
	for k := range doc.Envelope {
		add("envelope " + k)
	}
	for k := range doc.ExitCodes {
		add("exit_code " + k)
	}
	for _, e := range doc.ErrorCodes {
		add("error_code " + e.Code)
	}
	for _, f := range doc.Global {
		add("global_flag " + f.Name)
	}
	for _, c := range doc.Commands {
		add("command " + strings.TrimPrefix(c.Path, "komando "))
	}
	contractFields("", data, contractDataKeyed, func(p string) { add("schema_field " + p) })
	contractShapeKeys(t, filepath.Join(root, "internal", "cli", "testdata", "shapes.json"), add)
	contractOutKeys(t, filepath.Join(root, "internal", "out"), add)
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, doc.Contract
}

// contractFields calls add with the path of every field name under path; an
// array's elements share the path with "[]". The values of the top-level
// fields named in skip are not walked.
func contractFields(path string, v any, skip map[string]bool, add func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			add(p)
			if path == "" && skip[k] {
				continue
			}
			contractFields(p, e, skip, add)
		}
	case []any:
		for _, e := range x {
			contractFields(path+"[]", e, skip, add)
		}
	}
}

// contractShapeKeys adds, for every recorded answer of shapes.json, a
// shape_case key and a data_field key per field name inside its data.
func contractShapeKeys(t *testing.T, file string, add func(string)) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var shapes map[string]map[string]any
	if err := json.Unmarshal(b, &shapes); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	for name, answer := range shapes {
		add("shape_case " + name)
		if data, ok := answer["data"]; ok {
			contractFields("", data, nil, func(p string) { add("data_field " + name + ": " + p) })
		}
	}
}

// contractOutKeys adds the JSON names of the fields of out.Meta and
// out.Error, and of the structs of that package they hold, read from the
// package's Go files (not its tests), so a release unpacked from a tag is
// read the same way as this tree.
func contractOutKeys(t *testing.T, dir string, add func(string)) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	structs := map[string]*ast.StructType{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				for _, s := range g.Specs {
					if ts, ok := s.(*ast.TypeSpec); ok {
						if st, ok := ts.Type.(*ast.StructType); ok {
							structs[ts.Name.Name] = st
						}
					}
				}
			}
		}
	}
	var walk func(prefix string, st *ast.StructType, depth int)
	walk = func(prefix string, st *ast.StructType, depth int) {
		for _, fl := range st.Fields.List {
			if fl.Tag == nil || len(fl.Names) == 0 {
				continue
			}
			tag, err := strconv.Unquote(fl.Tag.Value)
			if err != nil {
				t.Fatal(err)
			}
			name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			add(prefix + name)
			typ, list := fl.Type, ""
			for done := false; !done; {
				switch x := typ.(type) {
				case *ast.StarExpr:
					typ = x.X
				case *ast.ArrayType:
					typ, list = x.Elt, list+"[]"
				default:
					done = true
				}
			}
			if id, ok := typ.(*ast.Ident); ok && structs[id.Name] != nil && depth < 3 {
				walk(prefix+name+list+".", structs[id.Name], depth+1)
			}
		}
	}
	for _, top := range []string{"Meta", "Error"} {
		st := structs[top]
		if st == nil {
			t.Fatalf("%s: no type %s", dir, top)
		}
		walk(strings.ToLower(top)+" ", st, 0)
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
	b.WriteString("# The documented keys of komando's JSON output at the newest release.\n")
	b.WriteString("# TestContractNumber (contract_test.go) compares this tree with it.\n")
	b.WriteString("# Recorded, never edited by hand: see the comment above TestContractNumber.\n")
	fmt.Fprintf(&b, "release %s\ncontract %d\n", release, contract)
	for _, k := range keys {
		b.WriteString(k + "\n")
	}
	if err := os.WriteFile(contractBaselineFile, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
