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
)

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
				fmt.Fprintln(cl.out.Err, formImportUnread)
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
					fmt.Fprintln(cl.out.Err, formImportUnread)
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
	case len(c) >= 1 && (c[0] == "test" || c[0] == "login"):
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
