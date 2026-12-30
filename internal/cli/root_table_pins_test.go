package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// Every built leaf of the table is a command that runs. The builder skips
// a built leaf with no handler, so without this a leaf the table, the help
// and the schema promise could be missing from the tree unseen. A
// top-level leaf that today's constructors still give counts too.
func TestEveryLeafHasHandler(t *testing.T) {
	runs := map[string]bool{}
	for _, c := range allCommands(newRoot(tcl)) {
		if c.Runnable() && c.Annotations[groupOnly] != "true" { // a group only prints its help
			runs[strings.Join(strings.Fields(c.CommandPath())[1:], " ")] = true
		}
	}
	built := 0
	for _, l := range capability.All() {
		if l.State != capability.Built {
			continue
		}
		built++
		if !runs[l.Key.String()] {
			t.Errorf("%s: the table says it is built, but no command runs it", l.Key)
		}
	}
	if built == 0 {
		t.Error("the table has no built leaf: this test checked nothing")
	}
}

// safetyStops are the stops that live in command code, not in a table: each
// is named by at least one built leaf, so a table change cannot drop one
// unseen.
var safetyStops = []string{
	"guardProtection", "guardConns", "protectedUsers", "protectedTwinHost", "protectedTwinConn",
	"guardKubePlugin", "guardCloudLogin", "localWriteProtected", "protectedFilesOf", "RefGuard",
	"refuseEncodedSecret", "reservedSecret",
}

// stopsWithNoFunction are names the table still gives though no function has
// them. An entry goes when the table or the code is put right.
var stopsWithNoFunction = map[string]bool{"protectedTargets": true}

// Every stop a leaf names is a function of the program, so a stop that is
// renamed or removed fails here until the table follows.
func TestStopsNamed(t *testing.T) {
	funcs := map[string]bool{}
	for _, dir := range []string{".", "../vault", "../inventory"} {
		if err := addFuncNames(dir, funcs); err != nil {
			t.Fatal(err)
		}
	}
	named := map[string]bool{}
	for _, l := range capability.All() {
		for _, s := range l.Stops {
			if l.State == capability.Built {
				named[s] = true
			}
			if !funcs[lowerFirst(s)] && !stopsWithNoFunction[s] {
				t.Errorf("%s: names the stop %s, and no function has that name", l.Key, s)
			}
		}
	}
	for _, s := range safetyStops {
		if !named[s] {
			t.Errorf("no built leaf names the stop %s", s)
		}
	}
	for s := range stopsWithNoFunction {
		if funcs[lowerFirst(s)] || !named[s] {
			t.Errorf("%s is no gap any more: take it out of stopsWithNoFunction", s)
		}
	}
}

// addFuncNames adds the package-level functions, and variables that hold one,
// of the program files under dir to names. The first letter's case does not
// count: a move to another package exports the name.
func addFuncNames(dir string, names map[string]bool) error {
	fset := token.NewFileSet()
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			switch x := decl.(type) {
			case *ast.FuncDecl:
				if x.Recv == nil {
					names[lowerFirst(x.Name.Name)] = true
				}
			case *ast.GenDecl:
				for _, spec := range x.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						if _, isFunc := v.Type.(*ast.FuncType); isFunc {
							names[lowerFirst(v.Names[0].Name)] = true
						}
					}
				}
			}
		}
		return nil
	})
}
