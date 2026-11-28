package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeHelperEnv: when set, this test binary stands in for osascript,
// zenity or kdialog (fakeHelperChild) and adds what it was given to the
// file it names, as the same program on every system.
const fakeHelperEnv = "KOMANDO_TEST_FAKE_HELPER"

// helperRun is what one run of the stand-in was given.
type helperRun struct {
	Args  []string `json:"args"`
	Stdin string   `json:"stdin"`
	Path  string   `json:"path"` // the file after --textbox
	File  string   `json:"file"` // its text
	Mode  uint32   `json:"mode"` // its permission bits
}

// fakeHelperChild runs as the window program when fakeHelperEnv is set:
// it notes its arguments, its input and the --textbox file, and prints a
// code for a hidden field. Called first in TestMain.
func fakeHelperChild() {
	log := os.Getenv(fakeHelperEnv)
	if log == "" {
		return
	}
	r := helperRun{Args: os.Args[1:]}
	b, _ := io.ReadAll(os.Stdin)
	r.Stdin = string(b)
	if i := slices.Index(os.Args, "--textbox"); i > 0 && i+1 < len(os.Args) {
		r.Path = os.Args[i+1]
		if fi, err := os.Stat(r.Path); err == nil {
			r.Mode = uint32(fi.Mode().Perm())
		}
		f, _ := os.ReadFile(r.Path)
		r.File = string(f)
	}
	line, _ := json.Marshal(r)
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	f.Write(append(line, '\n'))
	f.Close()
	if slices.Contains(os.Args, "--entry") || slices.Contains(os.Args, "--password") {
		fmt.Println("123456")
	}
	os.Exit(0)
}

// helperRuns reads and clears the stand-in's notes.
func helperRuns(t *testing.T, log string) []helperRun {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(log)
	var runs []helperRun
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r helperRun
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("%v: %q", err, l)
		}
		runs = append(runs, r)
	}
	return runs
}

// The window's text reaches osascript, zenity and kdialog on their input
// or in a private file, never on their command line, and the window still
// gets all of it.
func TestWindowTextNotOnHelperCommandLine(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// no hyphen: the macOS window shows each one as U+2011
	const mark = "onlyInTheWindow7b1e"
	v := testView("Codex", nil, "", []string{"it runs on db1.example.test"},
		`komando database postgres query db1 --write "SELECT '`+mark+`'"`, "It also sends a body with "+mark)
	text := v.text()

	noMark := func(t *testing.T, runs []helperRun) {
		t.Helper()
		for _, r := range runs {
			for _, a := range r.Args {
				if strings.Contains(a, mark) {
					t.Errorf("the window text is on the command line: %q", a)
				}
			}
		}
	}

	t.Run("macOS panel", func(t *testing.T) {
		for _, debug := range []bool{false, true} {
			if _, err := macPanelCmd(ctx, self, v, debug).Output(); err != nil {
				t.Fatal(err)
			}
			runs := helperRuns(t, log)
			noMark(t, runs)
			var got []string
			if err := json.Unmarshal([]byte(runs[0].Stdin), &got); err != nil {
				t.Fatalf("the panel's input is not its list of texts: %v: %q", err, runs[0].Stdin)
			}
			if !slices.Contains(got, noBreakHyphens(v.shown())) {
				t.Errorf("the panel's input lacks what runs: %q", got)
			}
		}
	})

	t.Run("macOS password window", func(t *testing.T) {
		if _, err := loginDialogCmd(ctx, self, text).Output(); err != nil {
			t.Fatal(err)
		}
		runs := helperRuns(t, log)
		noMark(t, runs)
		if runs[0].Stdin != text {
			t.Errorf("the window's input is %q, want the whole text", runs[0].Stdin)
		}
	})

	t.Run("zenity", func(t *testing.T) {
		b, err := dialogTool{path: self}.ask(ctx, "komando: allow?", text, codePrompt, "Allow once", "Deny")
		if err != nil || string(b) != "123456\n" {
			t.Fatalf("typed %q, %v", b, err)
		}
		runs := helperRuns(t, log)
		noMark(t, runs)
		if len(runs) != 2 || runs[0].Stdin != text || !slices.Contains(runs[1].Args, "--text="+codePrompt) {
			t.Errorf("want the text on the first window's input, then the code field: %+v", runs)
		}
	})

	t.Run("kdialog", func(t *testing.T) {
		b, err := dialogTool{path: self, kde: true}.ask(ctx, "komando: password", text, loginAskPrompt, "Log in", "Cancel")
		if err != nil || string(b) != "123456\n" {
			t.Fatalf("typed %q, %v", b, err)
		}
		runs := helperRuns(t, log)
		noMark(t, runs)
		if len(runs) != 2 || runs[0].File != text || !slices.Contains(runs[1].Args, loginAskPrompt) {
			t.Fatalf("want the text in the first window's file, then the password field: %+v", runs)
		}
		// Windows has no Unix permission bits: rundir.Create limits the file to this user there
		if runtime.GOOS != "windows" && runs[0].Mode != 0o600 {
			t.Errorf("the file was %o, want 600", runs[0].Mode)
		}
		if _, err := os.Stat(runs[0].Path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the file is still there after the window: %v", err)
		}
	})
}
