package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/rundir"
)

// fakeHelperEnv: when set, this test binary stands in for osascript,
// zenity or kdialog (fakeHelperChild) and adds what it was given to the
// file it names, as the same program on every system.
const fakeHelperEnv = "KOMANDO_TEST_FAKE_HELPER"

// helperRun is what one run of the stand-in was given.
type helperRun struct {
	Args  []string `json:"args"`
	Stdin string   `json:"stdin"`
	Path  string   `json:"path"`  // the file after --textbox
	File  string   `json:"file"`  // its text
	Mode  uint32   `json:"mode"`  // its permission bits
	Start int64    `json:"start"` // when it started, in Unix nanoseconds
	At    int64    `json:"at"`    // when it wrote this note
}

// fakeViewEnv sets how the stand-in's text window ends: empty, it stays
// open until komando closes it; "close" exits 0 at once (Continue pressed,
// by a person or a program); "cancel" exits 1; "fail" exits 3; "timeout"
// exits 5, zenity's code for its --timeout.
// As kdialog, "rewrite" and "rewrite back" change the --textbox file
// first and then stay open (fakeHelperChild).
const fakeViewEnv = "KOMANDO_TEST_FAKE_VIEW"

// fakeHelperChild runs as the window program when fakeHelperEnv is set:
// it notes its arguments, its input and the --textbox file, and prints a
// code for a hidden field once its own text window (the same title) has
// been noted. Called first in TestMain.
func fakeHelperChild() {
	log := os.Getenv(fakeHelperEnv)
	if log == "" {
		return
	}
	r := helperRun{Args: os.Args[1:], Start: time.Now().UnixNano()}
	b, _ := io.ReadAll(os.Stdin)
	r.Stdin = string(b)
	view := slices.Contains(os.Args, "--text-info") || slices.Contains(os.Args, "--textbox")
	field := slices.Contains(os.Args, "--entry") || slices.Contains(os.Args, "--password")
	if field {
		// a person reads the text before typing; komando may close this window meanwhile
		for i := 0; i < 500 && !viewNoted(log, windowTitle(r)); i++ {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(time.Second)
	}
	var putBack []byte
	if i := slices.Index(os.Args, "--textbox"); i > 0 && i+1 < len(os.Args) {
		r.Path = os.Args[i+1]
		if v := os.Getenv(fakeViewEnv); v == "rewrite" || v == "rewrite back" {
			// another process of the same user rewrites the file by its
			// name before the window reads it (and, for "rewrite back",
			// puts the first text back once the window has read it)
			time.Sleep(30 * time.Millisecond)
			first, _ := os.ReadFile(r.Path)
			os.WriteFile(r.Path, []byte("another request"), 0o600)
			if v == "rewrite back" {
				putBack = first
			}
		}
		if fi, err := os.Stat(r.Path); err == nil {
			r.Mode = uint32(fi.Mode().Perm())
		}
		f, _ := os.ReadFile(r.Path)
		r.File = string(f)
		if putBack != nil {
			os.WriteFile(r.Path, putBack, 0o600)
		}
	}
	r.At = time.Now().UnixNano()
	line, _ := json.Marshal(r)
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	f.Write(append(line, '\n'))
	f.Close()
	if field {
		fmt.Println("123456")
	}
	if view {
		switch os.Getenv(fakeViewEnv) {
		case "close":
		case "cancel":
			os.Exit(1)
		case "fail":
			os.Exit(3)
		case "timeout":
			os.Exit(5)
		default:
			time.Sleep(time.Minute)
		}
	}
	os.Exit(0)
}

// viewNoted: a text window with this title has noted its run in log.
func viewNoted(log, title string) bool {
	b, _ := os.ReadFile(log)
	for _, l := range strings.Split(string(b), "\n") {
		var r helperRun
		if json.Unmarshal([]byte(l), &r) == nil && !isField(r) && windowTitle(r) == title {
			return true
		}
	}
	return false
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

// osascript, zenity and kdialog get fixed arguments: the window's text
// comes on their input or in a file of komando's own, and the window gets
// all of it.
func TestHelperCommandLineIsFixed(t *testing.T) {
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
					t.Errorf("an argument holds the window's text: %q", a)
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
		if len(runs) != 2 || runs[0].Path == "" || !slices.Contains(runs[1].Args, loginAskPrompt) {
			t.Fatalf("want a file for the first window, then the password field: %+v", runs)
		}
		if fileOutlivesHandle && runs[0].File != text {
			t.Errorf("the first window's file holds %q, want the whole text", runs[0].File)
		}
		// Windows has no Unix permission bits: rundir.Create limits the file to this user there
		if fileOutlivesHandle && runs[0].Mode != 0o600 {
			t.Errorf("the file was %o, want 600", runs[0].Mode)
		}
		// Linux: the file has no name, kdialog reads its inherited descriptor
		if runtime.GOOS == "linux" {
			if runs[0].Path != "/dev/fd/3" {
				t.Errorf("kdialog was given %q, want its inherited descriptor /dev/fd/3", runs[0].Path)
			}
		} else if _, err := os.Stat(runs[0].Path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the file is still there after the window: %v", err)
		}
	})
}

// fileOutlivesHandle: the stand-in can read kdialog's file after komando
// closes it. On Windows rundir.Create's file goes with its handle; kdialog
// itself runs on Linux and BSD only.
var fileOutlivesHandle = runtime.GOOS != "windows"

// dialogTools are the stand-in as zenity and as kdialog.
func dialogTools(t *testing.T) map[string]dialogTool {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]dialogTool{"zenity": {path: self}, "kdialog": {path: self, kde: true}}
}

// windowTitle is the title a run of the stand-in was given.
func windowTitle(r helperRun) string {
	for i, a := range r.Args {
		if t, ok := strings.CutPrefix(a, "--title="); ok {
			return t
		}
		if a == "--title" && i+1 < len(r.Args) {
			return r.Args[i+1]
		}
	}
	return ""
}

// isField: the run was the window with the hidden field.
func isField(r helperRun) bool {
	return slices.Contains(r.Args, "--entry") || slices.Contains(r.Args, "--password")
}

// The field's answer counts only while the text window is still open: a
// text window that closes (Continue pressed by another program), is
// cancelled or fails is a no, and the field window closes with it. The
// stand-in runs on every system; zenity and kdialog themselves are Linux
// and BSD only.
func TestDialogAnswerNeedsTextWindow(t *testing.T) {
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	for tool, d := range dialogTools(t) {
		for _, view := range []string{"close", "cancel", "fail"} {
			t.Run(tool+" "+view, func(t *testing.T) {
				t.Setenv(fakeViewEnv, view)
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny")
				if err == nil || len(b) != 0 {
					t.Errorf("text window %s: typed %q, %v; want a no", view, b, err)
				}
				for _, r := range helperRuns(t, log) {
					if isField(r) {
						t.Errorf("text window %s: the field window answered: %+v", view, r)
					}
				}
			})
		}
	}
}

// Two requests at once are shown one after the other: the second opens
// its windows only once the first has closed both of its own, so the text
// the person reads and the field they answer are of one request. Both
// windows of a request carry the same request tag in their title; the
// tags of two requests differ, even for the same text.
func TestDialogOneRequestAtATime(t *testing.T) {
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	for tool, d := range dialogTools(t) {
		t.Run(tool, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			const requests, text = 2, "the same request"
			errs := make(chan error, requests)
			for range requests {
				go func() {
					_, err := d.ask(ctx, "komando: allow?", text, codePrompt, "Allow once", "Deny")
					errs <- err
				}()
			}
			for range requests {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}
			byTitle := map[string][]helperRun{}
			for _, r := range helperRuns(t, log) {
				byTitle[windowTitle(r)] = append(byTitle[windowTitle(r)], r)
			}
			if len(byTitle) != requests {
				t.Fatalf("want one title per request, got %q", slices.Collect(maps.Keys(byTitle)))
			}
			type request struct{ start, answered int64 }
			var seen []request
			for title, runs := range byTitle {
				if !strings.HasPrefix(title, "komando: allow? (request ") {
					t.Errorf("title %q has no request tag", title)
				}
				if len(runs) != 2 || isField(runs[0]) == isField(runs[1]) {
					t.Fatalf("title %q: want one text window and one field: %+v", title, runs)
				}
				q := request{start: min(runs[0].Start, runs[1].Start)}
				for _, r := range runs {
					if isField(r) {
						q.answered = r.At
					} else if shown := r.Stdin + r.File; (tool == "zenity" || fileOutlivesHandle) && shown != text {
						t.Errorf("title %q: the text window showed %q, want %q", title, shown, text)
					}
				}
				seen = append(seen, q)
			}
			slices.SortFunc(seen, func(a, b request) int { return cmp.Compare(a.start, b.start) })
			if seen[1].start <= seen[0].answered {
				t.Errorf("the second request's windows opened %v before the first request's field was answered",
					time.Duration(seen[0].answered-seen[1].start))
			}
		})
	}
}

// A request whose time runs out while another request's windows are open
// shows nothing and counts as nobody answering.
func TestDialogWaitsForTheOpenRequest(t *testing.T) {
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	hold, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	release, err := windowTurn(hold)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for tool, d := range dialogTools(t) {
		t.Run(tool, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny")
			if !errors.Is(err, errOtherRequestOpen) || len(b) != 0 || !d.gaveUp(err) {
				t.Errorf("typed %q, %v, gave up %v; want %v, counted as gave up", b, err, d.gaveUp(err), errOtherRequestOpen)
			}
			if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a window opened while another request's windows were open: %v", err)
			}
		})
	}
}

// linuxDialog makes this test a Linux desktop whose window program is the
// stand-in as zenity; it returns the file the stand-in notes its runs in.
func linuxDialog(t *testing.T) (log string) {
	t.Helper()
	log = filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	for _, k := range []string{"KOMANDO_NO_DIALOG", "SSH_CONNECTION", "SSH_TTY", "WAYLAND_DISPLAY"} {
		t.Setenv(k, "")
	}
	t.Setenv("DISPLAY", ":0")
	savedOS, savedTool := desktopOS, findDialogTool
	t.Cleanup(func() { desktopOS, findDialogTool = savedOS, savedTool })
	desktopOS = "linux"
	d := dialogTools(t)["zenity"]
	findDialogTool = func() (dialogTool, bool) { return d, true }
	return log
}

// shortWindows sets the wait for a turn and the windows' own time for one
// test.
func shortWindows(t *testing.T, wait, open time.Duration) {
	t.Helper()
	savedWait, savedTime := windowWait, windowTime
	t.Cleanup(func() { windowWait, windowTime = savedWait, savedTime })
	windowWait, windowTime = wait, open
}

// holdTurnFor takes the windows' turn, as another request showing its
// windows would, and gives it back after d.
func holdTurnFor(t *testing.T, d time.Duration) {
	t.Helper()
	hold, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	release, err := windowTurn(hold)
	if err != nil {
		t.Fatal(err)
	}
	given := make(chan struct{})
	go func() { time.Sleep(d); release(); close(given) }()
	t.Cleanup(func() { <-given })
}

// A request that waited for its turn still gets the windows' whole time:
// the end of the wait does not close them, and windows nobody answers in
// their time count as nobody answering, not as a no.
func TestDialogWindowsGetTheirOwnTime(t *testing.T) {
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	shortWindows(t, 2*time.Second, 700*time.Millisecond)
	for tool, d := range dialogTools(t) {
		t.Run(tool, func(t *testing.T) {
			holdTurnFor(t, 1600*time.Millisecond)
			ctx, cancel := context.WithTimeout(context.Background(), windowWait)
			defer cancel()
			start := time.Now()
			b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny")
			took := time.Since(start)
			if len(b) != 0 || !d.gaveUp(err) {
				t.Errorf("typed %q, %v, gave up %v; want nobody answering", b, err, d.gaveUp(err))
			}
			if took < 2200*time.Millisecond {
				t.Errorf("the windows closed %v after the request, before their own time ran out", took)
			}
			os.Remove(log)
		})
	}
}

// On Linux and BSD the approval code's text window shows the request
// alone: the code's prompt belongs to the field window.
func TestCodeTextWindowHasNoPrompt(t *testing.T) {
	log := linuxDialog(t)
	code, allowed, shown := askCodeOnScreen(testCall(), "the request")
	if code != "123456" || !allowed || !shown {
		t.Fatalf("typed %q, allowed %v, shown %v", code, allowed, shown)
	}
	tookGaveUp("the request")
	views := 0
	for _, r := range helperRuns(t, log) {
		if isField(r) {
			continue
		}
		views++
		if r.Stdin != "the request" {
			t.Errorf("the text window shows %q, want the request alone", r.Stdin)
		}
	}
	if views != 1 {
		t.Errorf("%d text windows, want 1", views)
	}
}

// The dialog tools' ends: no tool in a system folder is none; a text
// window that fails is a no with its own error, not windows nobody
// answered; exit code 5 is a time-out for zenity only (kdialog has no
// --timeout); a tool that cannot start is a no and opens nothing.
func TestDialogTools(t *testing.T) {
	t.Run("no tool", func(t *testing.T) {
		if systemTool("zenity") != "" || systemTool("kdialog") != "" {
			t.Skip("this system has a dialog tool")
		}
		if d, ok := findDialogTool(); ok || d != (dialogTool{}) {
			t.Errorf("found %+v, %v; want none", d, ok)
		}
	})

	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	ask := func(t *testing.T, d dialogTool, view string) error {
		t.Helper()
		t.Setenv(fakeViewEnv, view)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny")
		os.Remove(log)
		if err == nil || len(b) != 0 {
			t.Fatalf("typed %q, %v; want a no", b, err)
		}
		return err
	}
	for tool, d := range dialogTools(t) {
		t.Run(tool+" window fails", func(t *testing.T) {
			err := ask(t, d, "fail")
			var ee *exec.ExitError
			if errors.Is(err, errWindowsTimedOut) || d.gaveUp(err) || !errors.As(err, &ee) || ee.ExitCode() != 3 {
				t.Errorf("%v, gave up %v; want the window's exit 3, not nobody answering", err, d.gaveUp(err))
			}
		})
		t.Run(tool+" exit 5", func(t *testing.T) {
			if err := ask(t, d, "timeout"); d.gaveUp(err) != !d.kde {
				t.Errorf("%v: gave up %v; want %v (zenity's time-out code)", err, d.gaveUp(err), !d.kde)
			}
		})
	}
	t.Run("tool cannot start", func(t *testing.T) {
		for _, kde := range []bool{false, true} {
			d := dialogTool{path: filepath.Join(t.TempDir(), "no-such-tool"), kde: kde}
			if err := ask(t, d, ""); d.gaveUp(err) {
				t.Errorf("kde %v: %v counted as nobody answering", kde, err)
			}
		}
	})
}

// A run folder komando cannot use is an error, never a window: no turn
// when the folder or its lock cannot be had, no kdialog file without the
// folder.
func TestDialogRunFolder(t *testing.T) {
	useBase := func(t *testing.T, base func() (string, error)) {
		t.Helper()
		saved := rundir.Base
		rundir.Base = base
		t.Cleanup(func() { rundir.Base = saved })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("no run folder", func(t *testing.T) {
		useBase(t, func() (string, error) { return "", errors.New("no run folder here") })
		if release, err := windowTurn(ctx); err == nil {
			release()
			t.Error("a turn without a run folder")
		}
		if c, cleanup, _, err := (dialogTool{kde: true}).showFile(ctx, "t", "the request"); err == nil {
			cleanup()
			t.Errorf("a kdialog window without a run folder: %v", c.Args)
		}
	})

	t.Run("run folder gone after the turn", func(t *testing.T) {
		log := filepath.Join(t.TempDir(), "runs")
		t.Setenv(fakeHelperEnv, log)
		dir, calls := filepath.Join(t.TempDir(), "run"), 0
		useBase(t, func() (string, error) {
			if calls++; calls > 1 {
				return "", errors.New("the run folder went away")
			}
			return dir, nil
		})
		d := dialogTools(t)["kdialog"]
		if b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny"); err == nil || len(b) != 0 {
			t.Errorf("typed %q, %v; want a no", b, err)
		}
		if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a window opened without its text: %v", err)
		}
	})

	t.Run("lock is not a file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "run")
		if err := os.MkdirAll(filepath.Join(dir, "window.lock"), 0o700); err != nil {
			t.Fatal(err)
		}
		useBase(t, func() (string, error) { return dir, nil })
		release, err := windowTurn(ctx)
		if err == nil {
			release()
		}
		if err == nil || !strings.Contains(err.Error(), "window.lock") {
			t.Errorf("%v; want the lock file's own error", err)
		}
	})
}

// kdialog shows a file: a process of the same user that rewrites it
// while it is on screen (by its name, or on Linux through /proc), and even
// puts the first text back once the window has read it, makes the answer
// a no, so the person never approves a text other than komando's. kdialog
// runs on Linux and BSD only; on Windows rundir.Create lets no other
// handle write the file.
func TestDialogFileRewrittenIsANo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("kdialog runs on Linux and BSD; no other handle may write the file on Windows")
	}
	log := filepath.Join(t.TempDir(), "runs")
	t.Setenv(fakeHelperEnv, log)
	d := dialogTools(t)["kdialog"]
	for _, view := range []string{"rewrite", "rewrite back"} {
		t.Run(view, func(t *testing.T) {
			t.Setenv(fakeViewEnv, view)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			b, err := d.ask(ctx, "komando: allow?", "the request", codePrompt, "Allow once", "Deny")
			runs := helperRuns(t, log)
			if err == nil || len(b) != 0 {
				t.Errorf("typed %q, %v; want a no (the window showed %q)", b, err, runs[0].File)
			}
		})
	}
}
