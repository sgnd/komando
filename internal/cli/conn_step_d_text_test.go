package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

var (
	engineHintCmd  = regexp.MustCompile("`komando ([^`]+)`")
	enginePathWord = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// connStepDTextFiles are the program files of this package whose texts name
// commands as literals and have moved to the entry's path.
var connStepDTextFiles = map[string]bool{"cluster_kctl_usage.go": true, "queue_sqs.go": true, "import_apps.go": true}

// connStepDWaiting are files whose old conn text is not yet rewritten
// because another open branch edits the same file (D5c: format3_state.go).
// The entry goes with the rewrite, which lands once that branch is on main.
var connStepDWaiting = map[string]bool{"../store/format3_state.go": true}

// connStepDOlderRelease are files whose texts name commands of the last
// format 2 release, which the person runs there: migrate3_fix.go's steps
// (the vault command of that release), as root_removed_test.go allows them too.
var connStepDOlderRelease = map[string]bool{"../store/migrate3_fix.go": true}

// Row C488 (step D), risk R6: a command an engine's text names is one the
// tree has, and it is never the old conn noun. The engines cannot import
// this package, so the check reads their source, and so for the files of
// this package in connStepDTextFiles. A hint that does not know its entry
// writes TYPE or PROVIDER, which fillHint fills.
func TestEngineTextNamesCommandsOfTheTree(t *testing.T) {
	root := newRoot(tcl)
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Base(filepath.Dir(path)) == "cli" && !connStepDTextFiles[d.Name()] {
			return nil
		}
		if connStepDWaiting[filepath.ToSlash(path)] || connStepDOlderRelease[filepath.ToSlash(path)] {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			for _, m := range engineHintCmd.FindAllStringSubmatch(line, -1) {
				var path2 []string
				for _, w := range strings.Fields(sampleEntryPath(m[1])) {
					if !enginePathWord.MatchString(w) {
						break
					}
					path2 = append(path2, w)
				}
				where := path + ":" + strconv.Itoa(i+1) + ": komando " + m[1]
				if len(path2) == 0 {
					continue
				}
				if path2[0] == "conn" || path2[0] == "conns" {
					t.Errorf("%s: the old conn noun", where)
					continue
				}
				if c, _, err := root.Find(path2); err != nil || c == root {
					t.Errorf("%s: names no command", where)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A hint or a warning that knows its entry names the entry's own path: the
// type and provider come from its URL, and the verb is the table's.
func TestTextBuiltFromAnEntryNamesItsPath(t *testing.T) {
	pg := &store.Conn{Name: "pg", URL: "postgres://app@db.internal:5432/app"}
	k, err := driver.Parse(pg.URL)
	if err != nil {
		t.Fatal(err)
	}
	hint := func(err error) string {
		var e *out.Error
		if !errors.As(err, &e) {
			t.Fatalf("not an *out.Error: %v", err)
		}
		return e.Hint
	}
	check := func(what, got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Errorf("%s: %q does not hold %q", what, got, want)
		}
	}
	check("login word", hint(checkConnLogin(&store.Conn{Name: "pg", URL: pg.URL, Login: "bogus"}, k.Kind)),
		"`komando database postgres edit pg --login WORD`")
	check("tool failure", hint(toolFailed("pg_dump", "web1", 1, "Access denied", pg, dumpTool{})), "(`komando database postgres show pg`)")
	check("restore failure", toolHint("password authentication failed", pg), "(`komando database postgres show pg`)")
	check("unreachable", unreachableHint("pg_dump", "web1", pg),
		"(`komando database postgres add pg-local postgres://app@127.0.0.1:5432/app --via web1 --credential NAME`)")
	invHome(t)
	_, err = resolvePassword(tcl, &store.State{}, &store.Conn{Name: "pg", URL: pg.URL, PasswordRef: "credential:nope"})
	check("password", hint(err), "`komando database postgres edit pg --credential NAME`")
	// fillHint fills a conn's words, so the next step can be copied
	mustRun(t, "database", "postgres", "add", "pg", pg.URL)
	e := errAskStored("conn", "pg")
	fillHint(e, "pg")
	check("ask stored", e.Hint, "`komando database postgres edit pg --login ask`")
}
