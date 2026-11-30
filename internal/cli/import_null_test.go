package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// oneOfEach is one valid entry of each list of an export file.
var oneOfEach = map[string]string{
	"hosts":   `{"name":"web","address":"10.0.0.5","user":"u"}`,
	"conns":   `{"name":"shop","kind":"postgres","url":"postgres://app@db.example.com/shop"}`,
	"vpns":    `{"name":"office","kind":"ikev2","server":"vpn.example.com","user":"alice"}`,
	"recipes": `{"name":"my-df","command":"df -h"}`,
}

// runNoPanic is invRun that turns a panic into the test's failure.
func runNoPanic(t *testing.T, args ...string) (d map[string]any, e *errorOrPanic) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			e = &errorOrPanic{panic: fmt.Sprint(r)}
		}
	}()
	d, oe := invRun(t, args...)
	if oe != nil {
		e = &errorOrPanic{code: oe.Code, message: oe.Message}
	}
	return d, e
}

type errorOrPanic struct{ code, message, panic string }

// An export file with a null entry in a list (a file komando never
// writes) is refused whole with USAGE naming the list and the entry,
// plain or sealed, and nothing comes in.
func TestImportRefusesNullEntries(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		for _, list := range []string{"hosts", "conns", "vpns", "recipes"} {
			t.Run(fmt.Sprintf("%s sealed=%v", list, sealed), func(t *testing.T) {
				invHome(t)
				content := `{"format":"komando-export/1","` + list + `":[` + oneOfEach[list] + `,null]}`
				file := writeTemp(t, "exp.json", content)
				if sealed {
					file = sealedExport(t, content)
					sealPerson(t, sealPass)
				}
				_, e := runNoPanic(t, "import", "komando", file)
				if e == nil || e.panic != "" || e.code != "USAGE" || !strings.Contains(e.message, list+"[1] is null") {
					t.Fatalf("%+v", e)
				}
				st := storedState(t)
				if n := len(st.Hosts) + len(st.Conns) + len(st.Vpns) + len(st.Snippets); n != 0 {
					t.Errorf("%d entries came in", n)
				}
			})
		}
	}
}

// Every kind an export holds comes back in by import, from a plain file
// and from a sealed one.
func TestImportExportRoundTripEveryKind(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.5")
	mustRun(t, "database", "postgres", "add", "shop", "postgres://app@db.example.com/shop")
	mustRun(t, "vpn", "ikev2", "add", "office", "--server", "vpn.example.com", "--user", "alice")
	mustRun(t, "snippet", "create", "my-df", "df -h")
	if err := store.Update(tcl.storeWrite(), func(s *store.State) error {
		s.Settings.ExtraDenyPattern = []string{"rm -rf /srv"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	plain, sealed := filepath.Join(dir, "plain.json"), filepath.Join(dir, "move.kmdseal")
	mustRun(t, "export", "--to", plain)
	sealPerson(t, sealPass, sealPass)
	mustRun(t, "export", "--sealed", "--to", sealed)
	for _, file := range []string{plain, sealed} {
		invHome(t)
		noAgent(t)
		sealPerson(t, sealPass)
		d := mustRun(t, "import", "komando", file)
		got := asJSON([]any{d["hosts"], d["conns"], d["vpns"], d["recipes"], d["deny_rules_added"]})
		if got != `[["web"],["shop"],["office"],["my-df"],["rm -rf /srv"]]` {
			t.Errorf("%s: %s", filepath.Base(file), got)
		}
	}
}
