package cli

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// formRunSpec runs the commands the form built for sp, with the spec's own
// step for what an import returned (protecting a cluster it added).
func formRunSpec(cl *call, self string, st *store.State, sp formSpec, a formAnswers, cmds [][]string) (int, string, error) {
	return formRunAll(cl, self, cmds, func(imported []string) [][]string { return formAfter(st, sp, a, imported) })
}

// formRunAll runs the commands here, each shown first, until one fails:
// its exit code and, when the one that failed is the check after an add
// (test, login, vpn KIND start), the last line it printed. An import runs
// with its result read, not shown as JSON: its text is printed as the import
// prints it, and after returns the commands to run next for the names it
// returned (nil: none).
func formRunAll(cl *call, self string, cmds [][]string, after func(imported []string) [][]string) (int, string, error) {
	for i := 0; i < len(cmds); i++ {
		c := cmds[i]
		fmt.Fprintf(cl.out.Err, "$ komando %s\n", pickCommandLine(c))
		var buf, got bytes.Buffer
		imp := c[0] == "import" && after != nil
		x := pickCommand(cl, self, c)
		if imp {
			x = pickCommand(cl, self, append(slices.Clone(c), "-o", "json"))
			x.Stdout = &got
		}
		x.Stderr = io.MultiWriter(cl.out.Err, &buf)
		code, err := formExitCode(x.Run())
		if imp {
			res, e, ok := formImportResult(got.Bytes())
			switch {
			case ok && e != nil:
				fmt.Fprintf(cl.out.Err, "%s\n", cmp.Or(strings.TrimSpace(e.Message+" "+e.Hint), e.Code))
				formSayImportUnread(cl, after)
				if err == nil && code == 0 {
					return out.ExitError, "", nil
				}
			case ok && res.Action == "added":
				fmt.Fprint(cl.out.W, res.Text())
				cmds = slices.Insert(cmds, i+1, after(res.Conns)...)
			default:
				// fail closed: without the names the protect step cannot run
				_, _ = cl.out.W.Write(got.Bytes())
				if err == nil && code == 0 {
					formSayImportUnread(cl, after)
					return out.ExitError, "", nil
				}
			}
		}
		if err != nil || code == 0 {
			if err != nil {
				return 0, "", err
			}
			continue
		}
		if left := formUnprotected(cmds[i:]); left != "" {
			fmt.Fprintln(cl.out.Err, left)
		}
		reason := ""
		if i == len(cmds)-1 && i > 0 && formIsCheck(c) {
			reason = formLastLine(buf.String())
			if reason == "" {
				reason = "komando could not reach it"
			}
		}
		return code, reason, nil
	}
	return 0, "", nil
}

// formImportUnread is what the form says when it cannot read what an import
// added: no result, a result that did not add, or an error.
const formImportUnread = "komando could not read what the import added, so the form stops here: it did not protect or test what came in. See what came in with `komando list`."

// formSayImportUnread says formImportUnread and, when the form has a protect
// step, the command that protects each entry the import added.
func formSayImportUnread(cl *call, after func(imported []string) [][]string) {
	fmt.Fprintln(cl.out.Err, formImportUnread)
	if steps := after([]string{"NAME"}); len(steps) > 0 {
		fmt.Fprintf(cl.out.Err, "Protect each one it added with `komando %s`.\n", strings.Join(steps[0], " "))
	}
}

func formExitCode(err error) (int, error) {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		return ee.ExitCode(), nil
	}
	return 0, err
}

// formIsCheck: the command shows that what was just added works.
func formIsCheck(c []string) bool {
	switch {
	case len(c) >= 1 && c[0] == "test":
		return true
	case len(c) >= 3 && c[0] == "vpn" && c[2] == "start":
		return true
	}
	return false
}

// connTypes are the types whose entries are conns, each with the seven
// inventory verbs per provider.
var connTypes = []string{"database", "cache", "queue", "storage", "cluster", "registry"}

// formRemoveCmd takes out again what the add in cmds added (TYPE PROVIDER
// remove NAME), or nil when it is not one add of one name.
func formRemoveCmd(cmds [][]string) []string {
	for _, c := range cmds {
		if len(c) >= 4 && c[2] == "add" && (c[0] == "host" || c[0] == "vpn" || slices.Contains(connTypes, c[0])) {
			return []string{c[0], c[1], "remove", c[3]}
		}
	}
	return nil
}

var formANSI = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// formLastLine is the last line of text with something in it, without
// colors.
func formLastLine(s string) string {
	lines := strings.Split(formANSI.ReplaceAllString(s, ""), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// formUnprotected names the clusters the protect step has not protected, from
// the commands that were still to run when one stopped, and the command that
// protects each. "" when none of them is a protect edit.
func formUnprotected(cmds [][]string) string {
	var names []string
	for _, c := range cmds {
		if len(c) == 5 && c[0] == "cluster" && c[1] == "kubernetes" && c[2] == "edit" && c[4] == "--protected" {
			names = append(names, c[3])
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "not protected yet: run `komando cluster kubernetes edit NAME --protected` for each of: " + strings.Join(names, ", ")
}
