package term

import "time"

// The input of the interactive screen on a Windows console. The logic is
// here and has no Windows code in it, so a fake console tests it on every
// system; screen_windows.go gives it the real console.
//
// A console in escape-sequence input mode (ENABLE_VIRTUAL_TERMINAL_INPUT)
// sends keys as the same bytes a Unix terminal does (ESC [ A for the up
// arrow, 0x03 for Ctrl-C), so the one decoder in keys.go reads them. What
// is different is the wait. The console input handle is signalled for
// every record in its queue, not only for typed characters: a focus
// change, a mouse move or a key release wakes a wait too, and a read made
// after such a wake blocks until a key comes. So the screen looks at the
// queue itself: it throws away the records that are no characters, reports
// a window resize, and lets a read happen only when a character is first
// in the queue. That keeps the promise of the screen: no read is left on
// the console after Restore, and the question a command asks next gets
// every key typed after the screen closed.

// The console input mode flags (the values of the Windows console API).
const (
	consProcessedInput = 0x0001 // the console handles Ctrl-C itself
	consLineInput      = 0x0002
	consEchoInput      = 0x0004
	consWindowInput    = 0x0008 // resize records come into the queue
	consMouseInput     = 0x0010
	consInsertMode     = 0x0020
	consQuickEdit      = 0x0040
	consExtendedFlags  = 0x0080 // needed for quick edit to be set off
	consVTInput        = 0x0200 // keys come as escape sequences
)

// cpUTF8 is the code page the screen reads text in.
const cpUTF8 = 65001

// rawInputMode is the input mode of the screen, from the mode the console
// had: no line editing, no echo, no Ctrl-C handling by the console (Ctrl-C
// comes as a key and the screen ends cleanly), no mouse, no quick-edit
// selection (a click would freeze the screen); escape sequences and window
// resize records in. Every other flag stays as it was.
func rawInputMode(saved uint32) uint32 {
	m := saved &^ (consProcessedInput | consLineInput | consEchoInput | consMouseInput | consQuickEdit)
	return m | consWindowInput | consExtendedFlags | consVTInput
}

// consoleEventKind is what a record of the console input queue is to the
// screen.
type consoleEventKind uint8

const (
	eventOther  consoleEventKind = iota // focus, mouse, menu, a key release, a key with no character
	eventChar                           // a typed character (a key press that has one)
	eventResize                         // the window changed size
)

// consoleDevice is the console under the screen: the real one on Windows,
// a fake in tests.
type consoleDevice interface {
	InputMode() (uint32, error)
	SetInputMode(uint32) error
	CodePage() (uint32, error)
	SetCodePage(uint32) error
	// Pending is the kind of each record in the input queue, first first,
	// without taking any (it may give only the first records).
	Pending() ([]consoleEventKind, error)
	// Drop takes the first n records out of the queue.
	Drop(n int) error
	// WaitInput waits until the queue holds a record of any kind, for at
	// most d (d < 0: no limit). False means the time ran out.
	WaitInput(d time.Duration) (bool, error)
	// ReadInput reads waiting characters. It blocks when the first record
	// in the queue is not a character: callers check first.
	ReadInput(b []byte) (int, error)
	WindowSize() (w, h int, err error)
}

// winConsole is a console held in raw mode for the screen.
type winConsole struct {
	dev       consoleDevice
	savedMode uint32
	savedCP   uint32
	cpChanged bool
	done      bool
}

// openWinConsole puts the console in raw mode and reads text in UTF-8.
// ErrNoScreen says the console cannot carry the screen (not a console, an
// old one without escape sequences in, no UTF-8); it leaves the console as
// it was, and komando asks in lines.
func openWinConsole(dev consoleDevice) (*winConsole, error) {
	mode, err := dev.InputMode()
	if err != nil {
		return nil, ErrNoScreen
	}
	if err := dev.SetInputMode(rawInputMode(mode)); err != nil {
		return nil, ErrNoScreen
	}
	c := &winConsole{dev: dev, savedMode: mode}
	cp, err := dev.CodePage()
	if err != nil {
		c.restore()
		return nil, ErrNoScreen
	}
	if cp != cpUTF8 {
		if err := dev.SetCodePage(cpUTF8); err != nil {
			c.restore()
			return nil, ErrNoScreen
		}
		c.savedCP, c.cpChanged = cp, true
	}
	return c, nil
}

// restore puts the console back as it was. The second call does nothing.
func (c *winConsole) restore() {
	if c.done {
		return
	}
	c.done = true
	_ = c.dev.SetInputMode(c.savedMode)
	if c.cpChanged {
		_ = c.dev.SetCodePage(c.savedCP)
	}
}

// wait waits until a character can be read or the window changed size, for
// at most d (d < 0: no limit). Neither ready nor resized means the time
// ran out. Records that are no characters are thrown away on the way; a
// resize is reported before the characters behind it, which stay in the
// queue for the next wait.
func (c *winConsole) wait(d time.Duration) (ready, resized bool, err error) {
	var deadline time.Time
	if d >= 0 {
		deadline = time.Now().Add(d)
	}
	for {
		kinds, err := c.dev.Pending()
		if err != nil {
			return false, false, err
		}
		lead := 0
		for lead < len(kinds) && kinds[lead] != eventChar {
			if kinds[lead] == eventResize {
				resized = true
			}
			lead++
		}
		if lead > 0 {
			if err := c.dev.Drop(lead); err != nil {
				return false, false, err
			}
		}
		if resized {
			return false, true, nil
		}
		if lead < len(kinds) {
			return true, false, nil // a character is first in the queue
		}
		left := time.Duration(-1)
		if d >= 0 {
			if left = time.Until(deadline); left <= 0 {
				return false, false, nil
			}
		}
		if _, err := c.dev.WaitInput(left); err != nil {
			return false, false, err
		}
	}
}

// read reads the characters that wait. Call it only after wait said ready.
func (c *winConsole) read(b []byte) (int, error) { return c.dev.ReadInput(b) }

// size is the window's width and height; 0, 0 when it cannot be read.
func (c *winConsole) size() (w, h int) {
	w, h, err := c.dev.WindowSize()
	if err != nil {
		return 0, 0
	}
	return w, h
}
