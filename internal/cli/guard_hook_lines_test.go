package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

type refusingWriter struct{}

func (refusingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// The hook's exit code says the answer was not written, and a tool call
// read only in part is refused even when its first part is valid JSON.
func TestGuardHookInputAndAnswer(t *testing.T) {
	home, _ := guardLineHome(t)
	in := `{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":` + jsonString(home) + `}`

	cl := testCall()
	cl.stdin = strings.NewReader(in)
	cl.out.W, cl.out.Err = refusingWriter{}, io.Discard
	if code := runGuardHook(cl, "claude"); code != 1 {
		t.Errorf("an answer that cannot be written: exit code %d, want 1", code)
	}

	cl = testCall()
	cl.stdin = io.MultiReader(strings.NewReader(in), failingReader{})
	if d := guardDecide(cl, "claude"); !d.Deny || !strings.Contains(d.Reason, "could not read the tool call (") {
		t.Errorf("a read error after valid JSON: deny=%v %q", d.Deny, d.Reason)
	}
}

// Lines whose written files the hook reads from options, redirects and
// link targets.
func TestGuardHookLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lines name /tmp and POSIX paths, which Windows reads otherwise")
	}
	home, _ := guardLineHome(t)
	clean := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		line string
		deny bool
	}{
		// less writes its log file
		{`less -o ~/.bashrc /tmp/f`, true},
		// only a copying program writes names into its last folder
		{`touch /tmp/.bashrc ~`, false},
		// a reader's -o is no output file
		{`grep -o ~/.bashrc /tmp/f`, false},
		// a redirect's file is the whole word
		{`echo x > a=~/.bashrc`, false},
		{"echo x > a=" + filepath.Join(home, ".bashrc"), false},
		// a short option's glued value is a written file
		{`sort -o~/.bashrc /tmp/f`, true},
		{"cp -S" + filepath.Join(home, ".bashrc") + " /tmp/a /tmp/b", true},
		// a relative link target leads from the link's folder
		{`ln -s ../.ssh/id_rsa ~/x/l`, true},
		{`ln -s ../.claude ~/x/l`, true},
	}
	for _, c := range cases {
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, clean)
		if d.Deny != c.deny {
			t.Errorf("%s: want deny=%v, got deny=%v %q", c.line, c.deny, d.Deny, d.Reason)
		}
	}
}

// With two guard homes, a refusal from the first home stands: checking the
// second home, where the same call is harmless, does not undo it.
func TestGuardHookTwoHomesKeepTheFirstRefusal(t *testing.T) {
	home, _ := guardLineHome(t)
	t.Setenv("USERPROFILE", home) // the first home on Windows
	other := t.TempDir()
	saved := store.AccountHome
	store.AccountHome = func() (string, error) { return other, nil }
	t.Cleanup(func() { store.AccountHome = saved })
	if got := guardHomes(); len(got) != 2 || got[0] != home || got[1] != other {
		t.Fatalf("guardHomes() = %q, want [%q %q]", got, home, other)
	}
	// .bashrc in the working folder is the first home's; for the second
	// home it is a plain file, so only the first home refuses the line.
	in := `{"tool_name":"Bash","tool_input":{"command":"echo x > .bashrc"},"cwd":` + jsonString(home) + `}`
	cl := testCall()
	cl.stdin = strings.NewReader(in)
	if d := guardDecide(cl, "claude"); !d.Deny {
		t.Errorf("a write to the first home's .bashrc, with a second home: %+v", d)
	}
}
