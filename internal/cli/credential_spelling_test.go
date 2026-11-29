package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// eachProgramString calls fn for every string literal of the program: the
// .go files outside tests, testdata and vendor, for which skip says false.
func eachProgramString(t *testing.T, skip func(path string) bool, fn func(path, pos, s string)) {
	t.Helper()
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || skip(path) {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if s, err := strconv.Unquote(lit.Value); err == nil {
				fn(path, fset.Position(lit.Pos()).String(), s)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// inMigration is the format-3 move of old stores: it names what v0.17 took.
func inMigration(path string) bool {
	base := filepath.Base(path)
	return strings.HasPrefix(base, "migrate3") && filepath.Base(filepath.Dir(path)) == "store"
}

// Owner O-09: references are spelled credential:NAME everywhere, and no
// code reads or writes the old secret:NAME spelling, apart from the one
// place that moves old stores (the format-3 migration), the F10 check
// that refuses a leftover and HasHidden's refusal of v0.17's [secret:NAME]
// label. A string literal that holds "secret:" anywhere else is a reader,
// a builder or a help text of the old spelling.
func TestNoSecretSpellingLeft(t *testing.T) {
	refusal := func(path, s string) bool {
		return filepath.ToSlash(path) == "../../internal/out/mask.go" && s == `\[secret:[A-Za-z0-9_.@/-]+\]`
	}
	var found []string
	eachProgramString(t, inMigration, func(path, pos, s string) {
		if strings.Contains(s, "secret:") && !refusal(path, s) {
			found = append(found, pos)
		}
	})
	if len(found) > 0 {
		t.Errorf("%d string literals still spell secret: (first: %s)", len(found), strings.Join(found[:min(5, len(found))], ", "))
	}
}

// The saved-secret flags are --credential, --sudo-credential,
// --psk-credential and --passphrase-credential. A text a person or an agent
// reads (a hint, a message, a flag's help) never names the old *-ref flags:
// they are not in the tree, so the text sends the reader to a flag that does
// not exist (C787). The format-3 move names them on purpose: it tells a
// person to use the last v0.17, which still has them.
func TestNoRefFlagInProgramText(t *testing.T) {
	oldFlag := regexp.MustCompile(`--(password|sudo|psk|passphrase)-ref\b`)
	var found []string
	eachProgramString(t, inMigration, func(path, pos, s string) {
		if m := oldFlag.FindString(s); m != "" {
			found = append(found, pos+" "+m)
		}
	})
	if len(found) > 0 {
		t.Errorf("%d texts name a flag that is not in the tree (say --credential, --sudo-credential, --psk-credential, --passphrase-credential): %s",
			len(found), strings.Join(found[:min(5, len(found))], ", "))
	}
}
