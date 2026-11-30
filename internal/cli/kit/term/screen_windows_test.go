//go:build windows

package term

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests run a Screen on the fake console of winconsole_test.go: the
// whole path from the console queue to a Key, and the way out of each
// error. No real console is opened.

func fakeScreen(t *testing.T, f *fakeConsole, opt ScreenOptions) (*Screen, *bytes.Buffer) {
	t.Helper()
	c, err := f.open()
	if err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	s := &Screen{out: out, opt: opt, raw: true}
	s.sys = screenSys{con: c, sigs: make(chan os.Signal, 1), stop: make(chan struct{})}
	return s, out
}

func TestScreenWindowsKeys(t *testing.T) {
	f := newFake(t)
	f.queue = append(append(chars("\x1b[B"), fakeEvent{kind: eventOther}), chars("\r\x03")...)
	s, _ := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10})
	for _, want := range []KeyKind{KeyDown, KeyEnter, KeyInterrupt} {
		k, err := s.ReadKey()
		if err != nil || k.Kind != want {
			t.Fatalf("ReadKey = %+v, %v, want kind %d", k, err, want)
		}
	}
}

func TestScreenWindowsEscAloneIsEsc(t *testing.T) {
	f := newFake(t)
	f.queue = chars("\x1b")
	s, _ := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10})
	if k, err := s.ReadKey(); err != nil || k.Kind != KeyEsc {
		t.Fatalf("ReadKey = %+v, %v, want Esc", k, err)
	}
}

func TestScreenWindowsResize(t *testing.T) {
	f := newFake(t)
	f.queue = []fakeEvent{{kind: eventResize}}
	s, _ := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10})
	if k, err := s.ReadKey(); err != nil || k.Kind != KeyResize {
		t.Fatalf("ReadKey = %+v, %v, want KeyResize", k, err)
	}
	// the window is now too small: the screen ends and the console is back
	f.size = [2]int{30, 24}
	f.queue = []fakeEvent{{kind: eventResize}}
	if _, err := s.ReadKey(); !errors.Is(err, ErrTooSmall) {
		t.Fatalf("ReadKey error = %v, want ErrTooSmall", err)
	}
	if f.mode != cookedMode {
		t.Errorf("console mode %#x after the screen ended, want %#x", f.mode, cookedMode)
	}
}

func TestScreenWindowsIdleRestores(t *testing.T) {
	f := newFake(t)
	s, out := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10, Idle: 50 * time.Millisecond})
	if _, err := s.ReadKey(); !errors.Is(err, ErrIdle) {
		t.Fatalf("ReadKey error = %v, want ErrIdle", err)
	}
	if f.mode != cookedMode || !strings.Contains(out.String(), screenOff) {
		t.Errorf("not restored: mode %#x, output %q", f.mode, out.String())
	}
}

func TestScreenWindowsRestoreOnceAndNoReadAfter(t *testing.T) {
	f := newFake(t)
	s, out := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10})
	s.Restore()
	s.Restore()
	if strings.Count(out.String(), screenOff) != 1 {
		t.Errorf("screenOff written %d times: %q", strings.Count(out.String(), screenOff), out.String())
	}
	if f.reads != 0 {
		t.Errorf("%d reads on the console, want none after the screen closed", f.reads)
	}
	if f.outBack != 1 {
		t.Errorf("the output mode was put back %d times, want once", f.outBack)
	}
}

func TestScreenWindowsEOFRestores(t *testing.T) {
	f := newFake(t)
	f.queue = chars("x")
	f.readEmpty = true
	s, out := fakeScreen(t, f, ScreenOptions{MinWidth: 40, MinHeight: 10})
	if _, err := s.ReadKey(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadKey error = %v, want io.EOF", err)
	}
	if f.mode != cookedMode || !strings.Contains(out.String(), screenOff) {
		t.Errorf("not restored: mode %#x, output %q", f.mode, out.String())
	}
}

func TestClassify(t *testing.T) {
	for name, tc := range map[string]struct {
		rec  inputRecord
		want consoleEventKind
	}{
		"a key press with a character": {inputRecord{eventType: keyEvent, keyDown: 1, char: 'a'}, eventChar},
		"a key release":                {inputRecord{eventType: keyEvent, keyDown: 0, char: 'a'}, eventOther},
		"a key with no character":      {inputRecord{eventType: keyEvent, keyDown: 1}, eventOther},
		"a mouse record":               {inputRecord{eventType: 0x0002}, eventOther},
		"a focus record":               {inputRecord{eventType: 0x0010}, eventOther},
		"a menu record":                {inputRecord{eventType: 0x0008}, eventOther},
		"the window changed size":      {inputRecord{eventType: windowBufferSizeEvent}, eventResize},
	} {
		if got := classify(tc.rec); got != tc.want {
			t.Errorf("%s: classify = %d, want %d", name, got, tc.want)
		}
	}
}
