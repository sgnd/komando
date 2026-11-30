//go:build windows

package term

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procReadConsoleInputW = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")

const (
	windowBufferSizeEvent = 0x0004
	waitTimeout           = 0x00000102
	// peekMax is how many records Pending looks at: the screen needs only
	// the first ones (what comes before the first character).
	peekMax = 128
)

// realConsole is the Windows console: the input handle, and the output
// handle for the window size.
type realConsole struct {
	in, out windows.Handle
}

func (c *realConsole) InputMode() (uint32, error) {
	var m uint32
	err := windows.GetConsoleMode(c.in, &m)
	return m, err
}

func (c *realConsole) SetInputMode(m uint32) error { return windows.SetConsoleMode(c.in, m) }

func (c *realConsole) CodePage() (uint32, error) { return windows.GetConsoleCP() }

func (c *realConsole) SetCodePage(cp uint32) error { return windows.SetConsoleCP(cp) }

func (c *realConsole) Pending() ([]consoleEventKind, error) {
	var total uint32
	if err := windows.GetNumberOfConsoleInputEvents(c.in, &total); err != nil {
		return nil, err
	}
	if total == 0 {
		return nil, nil
	}
	recs := make([]inputRecord, min(int(total), peekMax))
	var got uint32
	r, _, err := procPeekConsoleInputW.Call(uintptr(c.in), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&got)))
	if r == 0 {
		return nil, err
	}
	kinds := make([]consoleEventKind, 0, got)
	for _, e := range recs[:got] {
		kinds = append(kinds, classify(e))
	}
	return kinds, nil
}

// classify says what a record is to the screen: a typed character is a key
// press that has one (a key release, a modifier and a key with no
// character are not), and a change of the window size is a resize.
func classify(e inputRecord) consoleEventKind {
	switch {
	case e.eventType == keyEvent && e.keyDown != 0 && e.char != 0:
		return eventChar
	case e.eventType == windowBufferSizeEvent:
		return eventResize
	}
	return eventOther
}

func (c *realConsole) Drop(n int) error {
	for n > 0 {
		recs := make([]inputRecord, min(n, peekMax))
		var got uint32
		r, _, err := procReadConsoleInputW.Call(uintptr(c.in), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&got)))
		if r == 0 {
			return err
		}
		if got == 0 {
			return nil
		}
		n -= int(got)
	}
	return nil
}

func (c *realConsole) WaitInput(d time.Duration) (bool, error) {
	ms := uint32(windows.INFINITE)
	if d >= 0 {
		ms = uint32((d + time.Millisecond - 1) / time.Millisecond)
	}
	ev, err := windows.WaitForSingleObject(c.in, ms)
	if err != nil {
		return false, err
	}
	return ev != waitTimeout, nil
}

func (c *realConsole) ReadInput(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(c.in, b, &n, nil)
	return int(n), err
}

func (c *realConsole) WindowSize() (int, int, error) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(c.out, &info); err != nil {
		return 0, 0, err
	}
	w := int(info.Window.Right-info.Window.Left) + 1
	h := int(info.Window.Bottom-info.Window.Top) + 1
	return w, h, nil
}
