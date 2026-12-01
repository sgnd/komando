package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

var flagInText = regexp.MustCompile(`--[a-z][a-z0-9]*(?:-[a-z0-9]+)*`)

// execInHint is a `komando host ssh exec ...` a hint tells the person to run
// instead: its flags are exec's, not copy's.
var execInHint = regexp.MustCompile("`komando host ssh exec[^`]*`")

// Every --flag a copy hint or error names is a flag of `komando copy` (or
// one every command has), so a removed flag such as --to never comes back
// in a hint. A `komando host ssh exec` line in a hint is held to exec's flags.
func TestCopyHintsNameOnlyFlagsOfCopy(t *testing.T) {
	c, _, err := newRoot(tcl).Find([]string{"copy"})
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	add := func(f *pflag.Flag) { known["--"+f.Name] = true }
	c.Flags().VisitAll(add)
	c.InheritedFlags().VisitAll(add)
	ex, _, err := newRoot(tcl).Find([]string{"host", "ssh", "exec"})
	if err != nil {
		t.Fatal(err)
	}
	execKnown := map[string]bool{}
	addExec := func(f *pflag.Flag) { execKnown["--"+f.Name] = true }
	ex.Flags().VisitAll(addExec)
	ex.InheritedFlags().VisitAll(addExec)
	files, _ := filepath.Glob("copy*.go")
	files = append(files, "storage_download.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, seg := range execInHint.FindAllString(line, -1) {
				for _, f := range flagInText.FindAllString(seg, -1) {
					if !execKnown[f] {
						t.Errorf("%s:%d names %s, which host ssh exec does not have", name, i+1, f)
					}
				}
			}
			for _, f := range flagInText.FindAllString(execInHint.ReplaceAllString(line, ""), -1) {
				if !known[f] {
					t.Errorf("%s:%d names %s, which copy does not have", name, i+1, f)
				}
			}
		}
	}
}
