package term

import (
	"errors"
	"os"
	"testing"
	"time"
	"unicode/utf16"
)

// The tests below run the Windows console input logic against a fake
// console. They run on every system: no real console is opened, so a
// person's console and window are never touched.

// fakeEvent is one record in the fake console's input queue.
type fakeEvent struct {
	kind consoleEventKind
	u    uint16 // for a character: the UTF-16 unit the console gives a read
}

// chars are the records of typing s: one per UTF-16 unit, as the console
// makes them (a character outside the basic plane is two).
func chars(s string) []fakeEvent {
	var evs []fakeEvent
	for _, u := range utf16.Encode([]rune(s)) {
		evs = append(evs, fakeEvent{kind: eventChar, u: u})
	}
	return evs
}

// fakeConsole is a console whose input queue behaves as the real one:
// waiting wakes for any record, and a read blocks (here: fails the test)
// when the first record is not a character.
type fakeConsole struct {
	t        *testing.T
	mode     uint32
	queue    []fakeEvent
	arrivals [][]fakeEvent // what the next waits bring, in order
	size     [2]int
	sizeErr  error

	modeErr   error // GetConsoleMode fails: not a console
	setErr    func(mode uint32) error
	modeSets  []uint32
	waits     []time.Duration
	waitDelay time.Duration
	reads     int
	drops     []int
	readEmpty bool // a read gives no characters and no error: the console closed
	readMax   int  // most units one read gives; 0 means all that wait
	outBack   int  // how often the output mode was put back
	stuck     int  // waits in a row that found records still in the queue
}

func (f *fakeConsole) restoreOut() { f.outBack++ }

func (f *fakeConsole) InputMode() (uint32, error) { return f.mode, f.modeErr }

func (f *fakeConsole) SetInputMode(m uint32) error {
	if f.setErr != nil {
		if err := f.setErr(m); err != nil {
			return err
		}
	}
	f.mode = m
	f.modeSets = append(f.modeSets, m)
	return nil
}

func (f *fakeConsole) Pending() ([]consoleEventKind, error) {
	kinds := make([]consoleEventKind, len(f.queue))
	for i, e := range f.queue {
		kinds[i] = e.kind
	}
	return kinds, nil
}

func (f *fakeConsole) Drop(n int) error {
	f.drops = append(f.drops, n)
	f.queue = f.queue[n:]
	return nil
}

func (f *fakeConsole) WaitInput(d time.Duration) (bool, error) {
	f.waits = append(f.waits, d)
	if f.waitDelay > 0 {
		time.Sleep(f.waitDelay)
	}
	if len(f.queue) > 0 {
		// the logic took every record it could before it waited: a wait
		// that finds some means a record was not taken. The real console
		// would wake at once, for ever; fail here instead of hanging.
		if f.stuck++; f.stuck > 3 {
			f.t.Fatalf("waited %d times in a row with records still in the queue: the logic does not take them", f.stuck)
		}
		return true, nil
	}
	f.stuck = 0
	if len(f.arrivals) > 0 {
		f.queue = append(f.queue, f.arrivals[0]...)
		f.arrivals = f.arrivals[1:]
		return true, nil
	}
	return false, nil // time ran out
}

func (f *fakeConsole) ReadChars(u []uint16) (int, error) {
	f.reads++
	if f.readEmpty {
		return 0, nil
	}
	if len(f.queue) == 0 || f.queue[0].kind != eventChar {
		f.t.Errorf("read with no character first in the queue: on a console this read blocks")
		return 0, errors.New("would block")
	}
	limit := len(u)
	if f.readMax > 0 {
		limit = min(limit, f.readMax)
	}
	n := 0
	for n < limit && len(f.queue) > 0 && f.queue[0].kind == eventChar {
		u[n] = f.queue[0].u
		f.queue = f.queue[1:]
		n++
	}
	return n, nil
}

func (f *fakeConsole) WindowSize() (int, int, error) { return f.size[0], f.size[1], f.sizeErr }

const cookedMode = consProcessedInput | consLineInput | consEchoInput | consQuickEdit | consInsertMode | 0x100

func newFake(t *testing.T) *fakeConsole {
	return &fakeConsole{t: t, mode: cookedMode, size: [2]int{80, 24}}
}

func (f *fakeConsole) open() (*winConsole, error) { return openWinConsole(f, f.restoreOut) }

// Raw mode: no line editing, no echo, no Ctrl-C handling by the console
// (Ctrl-C arrives as a key), no mouse, no quick-edit selection; escape
// sequences and window events in; everything else as it was.
func TestRawInputMode(t *testing.T) {
	got := rawInputMode(cookedMode)
	for name, bit := range map[string]uint32{
		"line input": consLineInput, "echo": consEchoInput, "processed input": consProcessedInput,
		"mouse": consMouseInput, "quick edit": consQuickEdit,
	} {
		if got&bit != 0 {
			t.Errorf("raw mode keeps %s on: %#x", name, got)
		}
	}
	for name, bit := range map[string]uint32{
		"escape sequences in": consVTInput, "window events": consWindowInput, "extended flags": consExtendedFlags,
		"insert mode, as it was": consInsertMode, "auto position, as it was": 0x100,
	} {
		if got&bit == 0 {
			t.Errorf("raw mode lacks %s: %#x", name, got)
		}
	}
}

func TestWinConsoleRawAndRestore(t *testing.T) {
	f := newFake(t)
	c, err := f.open()
	if err != nil {
		t.Fatal(err)
	}
	if f.mode != rawInputMode(cookedMode) {
		t.Errorf("mode after open = %#x, want raw %#x", f.mode, rawInputMode(cookedMode))
	}
	c.restore()
	c.restore()
	if f.mode != cookedMode {
		t.Errorf("after restore mode %#x, want %#x", f.mode, cookedMode)
	}
	if len(f.modeSets) != 2 {
		t.Errorf("mode set %d times, want 2 (raw, then back once): %#x", len(f.modeSets), f.modeSets)
	}
	if f.outBack != 1 {
		t.Errorf("the output mode was put back %d times, want once: escape sequences would stay on", f.outBack)
	}
}

// What cannot be turned on says ErrNoScreen and leaves the console as it
// was, input and output: komando then asks in lines.
func TestWinConsoleOpenRefusals(t *testing.T) {
	notConsole := newFake(t)
	notConsole.modeErr = errors.New("the handle is not a console")

	oldConsole := newFake(t) // no escape sequences in
	oldConsole.setErr = func(m uint32) error {
		if m&consVTInput != 0 {
			return errors.New("invalid parameter")
		}
		return nil
	}

	for name, f := range map[string]*fakeConsole{"not a console": notConsole, "old console": oldConsole} {
		saved := f.mode
		c, err := f.open()
		if !errors.Is(err, ErrNoScreen) || c != nil {
			t.Errorf("%s: got %v, %v, want ErrNoScreen", name, c, err)
		}
		if f.mode != saved {
			t.Errorf("%s: mode left at %#x, was %#x", name, f.mode, saved)
		}
		if f.outBack != 1 {
			t.Errorf("%s: the output mode was put back %d times, want once", name, f.outBack)
		}
	}
}

// Text outside ASCII reaches the decoder as UTF-8: the console gives
// UTF-16 and the logic converts it. A character outside the basic plane is
// two units; if the two come in separate reads, the first waits for the
// second; if the second never comes, the half is a replacement character,
// never an end of the screen.
func TestWinConsoleText(t *testing.T) {
	const replacement = "\ufffd"
	for _, tc := range []struct {
		name    string
		queue   []fakeEvent
		arrival []fakeEvent // what comes during the wait after the first read
		readMax int
		want    string
	}{
		{"two-byte letter", chars("é"), nil, 0, "é"},
		{"three-byte character", chars("世"), nil, 0, "世"},
		{"emoji, both units in one read", chars("😀"), nil, 0, "😀"},
		{"emoji, units in separate reads", chars("😀"), nil, 1, "😀"},
		{"emoji, second unit comes later", chars("😀")[:1], chars("😀")[1:], 0, "😀"},
		{"a lone high half is a replacement", chars("😀")[:1], nil, 0, replacement},
		{"a lone low half is a replacement", chars("😀")[1:], nil, 0, replacement},
		// the half waits for the next read, where it turns into a replacement
		{"a high half that ends a read waits for the next one", append(chars("a"), chars("😀")[0]), chars("b"), 0, "a" + replacement + "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.queue = tc.queue
			f.readMax = tc.readMax
			if tc.arrival != nil {
				f.arrivals = [][]fakeEvent{tc.arrival}
			}
			c, _ := f.open()
			var got []byte
			for range 6 {
				ready, _, err := c.wait(EscWait)
				if err != nil {
					t.Fatal(err)
				}
				if !ready {
					break
				}
				buf := make([]byte, 64)
				n, err := c.read(buf)
				if err != nil {
					t.Fatalf("read: %v: a half of a character must not end the screen", err)
				}
				got = append(got, buf[:n]...)
			}
			if string(got) != tc.want {
				t.Errorf("read %q, want %q", got, tc.want)
			}
		})
	}
}

// Through the decoder: a person types a letter with an accent, a
// character of another script, and an emoji; each is one key.
func TestWinConsoleTextKeys(t *testing.T) {
	for _, r := range []rune{'é', '世', '😀'} {
		f := newFake(t)
		f.queue = chars(string(r))
		f.readMax = 1
		c, _ := f.open()
		if got := nextKey(t, c); got != (Key{Kind: KeyRune, Rune: r}) {
			t.Errorf("%q gave %+v", string(r), got)
		}
	}
}

// A zero read with no error is a console that closed: the screen ends.
func TestWinConsoleClosedConsoleReadsNothing(t *testing.T) {
	f := newFake(t)
	f.queue = chars("x")
	f.readEmpty = true
	c, _ := f.open()
	n, err := c.read(make([]byte, 16))
	if n != 0 || err != nil {
		t.Errorf("read = %d, %v, want 0, nil (Screen.ReadKey turns that into io.EOF)", n, err)
	}
}

// A resize that comes while a half of a character waits for its other
// half is not lost: the next wait reports it.
func TestWinConsoleResizeDuringHalfCharacter(t *testing.T) {
	f := newFake(t)
	f.queue = chars("😀")[:1]
	f.arrivals = [][]fakeEvent{{{kind: eventResize}}, chars("😀")[1:]}
	c, _ := f.open()
	if ready, _, _ := c.wait(EscWait); !ready {
		t.Fatal("no character")
	}
	buf := make([]byte, 16)
	n, _ := c.read(buf)
	if string(buf[:n]) != "😀" {
		t.Errorf("read %q, want the emoji", buf[:n])
	}
	if _, resized, _ := c.wait(0); !resized {
		t.Error("the resize that came during the read was lost")
	}
}

// What the signal watcher does: on a signal the console is put back first,
// then the process ends; with no signal, a stop ends the watcher and
// nothing is put back or ended.
func TestWatchEnd(t *testing.T) {
	sigs := make(chan os.Signal, 1)
	stop := make(chan struct{})
	var order []string
	done := make(chan struct{})
	go func() {
		watchEnd(sigs, stop, func() { order = append(order, "restore") }, func(os.Signal) { order = append(order, "end") })
		close(done)
	}()
	sigs <- os.Interrupt
	<-done
	if len(order) != 2 || order[0] != "restore" || order[1] != "end" {
		t.Errorf("on a signal: %v, want restore then end", order)
	}

	order = nil
	done = make(chan struct{})
	go func() {
		watchEnd(sigs, stop, func() { order = append(order, "restore") }, func(os.Signal) { order = append(order, "end") })
		close(done)
	}()
	close(stop)
	<-done
	if len(order) != 0 {
		t.Errorf("on stop: %v, want nothing", order)
	}
}

// The reason for the whole design: a wait on the console input wakes for
// focus and mouse records, and a read after that would block. Those are
// thrown away; no read is made until a character is first in the queue.
func TestWinConsoleWaitIgnoresFocusAndMouse(t *testing.T) {
	f := newFake(t)
	f.queue = []fakeEvent{{kind: eventOther}, {kind: eventOther}}
	c, _ := f.open()
	ready, resized, err := c.wait(0)
	if ready || resized || err != nil {
		t.Fatalf("wait = %v %v %v, want nothing ready", ready, resized, err)
	}
	if f.reads != 0 {
		t.Errorf("%d reads with no character waiting", f.reads)
	}
	if len(f.queue) != 0 {
		t.Errorf("%d focus or mouse records left in the queue", len(f.queue))
	}
}

func TestWinConsoleWaitThenRead(t *testing.T) {
	f := newFake(t)
	f.queue = append([]fakeEvent{{kind: eventOther}}, chars("\x1b[A")...)
	c, _ := f.open()
	ready, resized, err := c.wait(time.Second)
	if !ready || resized || err != nil {
		t.Fatalf("wait = %v %v %v, want ready", ready, resized, err)
	}
	buf := make([]byte, 16)
	n, err := c.read(buf)
	if err != nil || string(buf[:n]) != "\x1b[A" {
		t.Errorf("read %q, %v, want the arrow sequence", buf[:n], err)
	}
}

// A key that arrives after a focus record that woke the wait.
func TestWinConsoleWaitKeepsWaitingAfterFocus(t *testing.T) {
	f := newFake(t)
	f.arrivals = [][]fakeEvent{{{kind: eventOther}}, chars("x")}
	c, _ := f.open()
	ready, _, err := c.wait(-1)
	if !ready || err != nil {
		t.Fatalf("wait = %v, %v, want ready", ready, err)
	}
	if len(f.waits) != 2 {
		t.Errorf("waited %d times, want 2 (one that brought a focus record, one that brought the key)", len(f.waits))
	}
	for _, d := range f.waits {
		if d >= 0 {
			t.Errorf("a wait with no limit was given the limit %v", d)
		}
	}
}

func TestWinConsoleResize(t *testing.T) {
	f := newFake(t)
	f.queue = []fakeEvent{{kind: eventResize}, {kind: eventResize}}
	c, _ := f.open()
	ready, resized, err := c.wait(time.Second)
	if ready || !resized || err != nil {
		t.Fatalf("wait = %v %v %v, want resized only", ready, resized, err)
	}
	if len(f.queue) != 0 {
		t.Errorf("%d resize records left: the next wait would report them again", len(f.queue))
	}
	// a key typed in the same moment is not lost: the next wait has it
	f.queue = append([]fakeEvent{{kind: eventResize}}, chars("q")...)
	ready, resized, _ = c.wait(time.Second)
	if ready || !resized {
		t.Fatalf("wait = %v %v, want resized first", ready, resized)
	}
	ready, resized, _ = c.wait(time.Second)
	if !ready || resized {
		t.Fatalf("wait = %v %v, want the key", ready, resized)
	}
}

// Nothing typed: the wait ends when its time does, and says so by
// reporting neither a key nor a resize (that is how the Esc wait and the
// idle limit work).
func TestWinConsoleWaitTimesOut(t *testing.T) {
	f := newFake(t)
	c, _ := f.open()
	ready, resized, err := c.wait(50 * time.Millisecond)
	if ready || resized || err != nil {
		t.Errorf("wait = %v %v %v, want a time-out", ready, resized, err)
	}
}

// A stream of records that are no keys must not stretch the wait past its
// limit: each round waits only for the time that is left.
func TestWinConsoleWaitLimitHoldsAmongFocusRecords(t *testing.T) {
	f := newFake(t)
	f.waitDelay = 20 * time.Millisecond
	for range 50 {
		f.arrivals = append(f.arrivals, []fakeEvent{{kind: eventOther}})
	}
	c, _ := f.open()
	start := time.Now()
	ready, resized, err := c.wait(100 * time.Millisecond)
	if ready || resized || err != nil {
		t.Fatalf("wait = %v %v %v, want a time-out", ready, resized, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("a 100ms wait took %v", took)
	}
	for i := 1; i < len(f.waits); i++ {
		if f.waits[i] > f.waits[i-1] {
			t.Errorf("wait %d was given %v, more than the %v before it", i, f.waits[i], f.waits[i-1])
		}
	}
}

func TestWinConsoleSize(t *testing.T) {
	f := newFake(t)
	f.size = [2]int{100, 30}
	c, _ := f.open()
	if w, h := c.size(); w != 100 || h != 30 {
		t.Errorf("size = %d, %d, want 100, 30", w, h)
	}
	f.sizeErr = errors.New("no buffer info")
	if w, h := c.size(); w != 0 || h != 0 {
		t.Errorf("size = %d, %d when it cannot be read, want 0, 0", w, h)
	}
}

// The keys of the design (section 2.2) as a console in escape-sequence
// input mode sends them, through the console logic and the decoder.
func TestWinConsoleKeys(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  Key
	}{
		{"arrow up", "\x1b[A", Key{Kind: KeyUp}},
		{"arrow down", "\x1b[B", Key{Kind: KeyDown}},
		{"arrow left", "\x1b[D", Key{Kind: KeyLeft}},
		{"arrow right", "\x1b[C", Key{Kind: KeyRight}},
		{"Home", "\x1b[H", Key{Kind: KeyHome}},
		{"End", "\x1b[F", Key{Kind: KeyEnd}},
		{"Page Up", "\x1b[5~", Key{Kind: KeyPageUp}},
		{"Page Down", "\x1b[6~", Key{Kind: KeyPageDown}},
		{"Enter", "\r", Key{Kind: KeyEnter}},
		{"Tab", "\t", Key{Kind: KeyTab}},
		{"Shift-Tab", "\x1b[Z", Key{Kind: KeyBackTab}},
		{"Backspace", "\x7f", Key{Kind: KeyBackspace}},
		{"Delete", "\x1b[3~", Key{Kind: KeyDelete}},
		{"Esc on its own", "\x1b", Key{Kind: KeyEsc}},
		{"Ctrl-C", "\x03", Key{Kind: KeyInterrupt}},
		{"Ctrl-U", "\x15", Key{Kind: KeyClear}},
		{"a digit", "7", Key{Kind: KeyRune, Rune: '7'}},
		{"a letter", "q", Key{Kind: KeyRune, Rune: 'q'}},
		{"a question mark", "?", Key{Kind: KeyRune, Rune: '?'}},
		{"a paste", "\x1b[200~pw\x1b[201~", Key{Kind: KeyPaste, Text: "pw"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.queue = chars(tc.input)
			c, _ := f.open()
			got := nextKey(t, c)
			if got != tc.want {
				t.Errorf("%q gave %+v, want %+v", tc.input, got, tc.want)
			}
		})
	}
}

// A key and the focus records around it: the key is not lost or doubled.
func TestWinConsoleKeysBetweenFocusRecords(t *testing.T) {
	f := newFake(t)
	f.queue = append(append([]fakeEvent{{kind: eventOther}}, chars("\x1b[B")...), fakeEvent{kind: eventOther})
	c, _ := f.open()
	if got := nextKey(t, c); got.Kind != KeyDown {
		t.Errorf("got %+v, want KeyDown", got)
	}
}

// nextKey is what Screen.ReadKey does with the console, without the idle
// and resize handling: wait, read, decode; a lone ESC is decided when no
// more comes within EscWait.
func nextKey(t *testing.T, c *winConsole) Key {
	t.Helper()
	var d decoder
	for range 20 {
		if k, ok := d.next(false); ok && k.Kind != KeyNone {
			return k
		}
		wait := time.Duration(-1)
		if d.pending() {
			wait = EscWait
		}
		ready, _, err := c.wait(wait)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			buf := make([]byte, FieldMax)
			n, err := c.read(buf)
			if err != nil {
				t.Fatal(err)
			}
			d.add(buf[:n])
			continue
		}
		if d.pending() {
			if k, ok := d.next(true); ok && k.Kind != KeyNone {
				return k
			}
		}
	}
	t.Fatal("no key came")
	return Key{}
}
