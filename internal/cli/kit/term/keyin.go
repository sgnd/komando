package term

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"time"

	xterm "golang.org/x/term"
)

// MaxKeyText is the most a private key given as its text may hold: an RSA
// key of 16384 bits, the largest komando takes, is about 13 KiB.
const MaxKeyText = 32 << 10

// How a read of a pasted key ends without a key.
var (
	ErrKeyEsc         = errors.New("stopped by Esc")
	ErrKeyEmpty       = errors.New("nothing was pasted")
	ErrKeyInterrupted = errors.New("stopped by Ctrl-C")
	ErrKeyTooLong     = errors.New("the key text is longer than 32 KiB")
)

// endLine is the last line of a PEM private key: OPENSSH, RSA, EC, DSA,
// ENCRYPTED or none before PRIVATE KEY.
var endLine = regexp.MustCompile(`^-----END [A-Z0-9 ]*PRIVATE KEY-----$`)

// keyText collects a private key from the bytes a terminal in raw mode
// hands over, typed or pasted:
//
//   - the text ends by itself at the key's END line, with or without a line
//     break after it; text that is no PEM block (a public key, a PuTTY
//     file) ends at its first line end, or where a bracketed paste ends
//   - \r\n and a lone \r become \n; blank lines before the key are dropped
//   - the bracketed-paste marks and other escape sequences (an arrow key)
//     are dropped; Esc alone stops, Ctrl-C stops, Ctrl-D stops on nothing
//     and ends the text after something
//   - Backspace takes back a character of the line, never a line end
type keyText struct {
	b   []byte // the text so far
	esc []byte // an escape sequence still arriving
	cr  bool   // the byte before was \r: a \n now is the same line end
}

// feed takes the next bytes; done says the text is whole.
func (k *keyText) feed(p []byte) (done bool, err error) {
	for _, c := range p {
		if len(k.esc) > 0 {
			if done, err := k.escape(c); done || err != nil {
				return done, err
			}
			continue
		}
		wasCR := k.cr
		k.cr = false
		switch {
		case c == 0x1b:
			k.esc = []byte{c}
		case c == 0x03:
			return false, ErrKeyInterrupted
		case c == 0x04 && !k.hasText():
			return false, ErrKeyEmpty
		case c == 0x04:
			return k.finish(), nil
		case c == 0x7f || c == 0x08:
			if n := len(k.b); n > 0 && k.b[n-1] != '\n' {
				k.b = k.b[:n-1]
			}
		case c == '\n' && wasCR: // the \n of \r\n
		case c == '\r' || c == '\n':
			k.cr = c == '\r'
			if done, err := k.lineEnd(); done || err != nil {
				return done, err
			}
		case c < 0x20 && c != '\t': // another control key: no part of a key
		default:
			k.b = append(k.b, c)
			if len(k.b) > MaxKeyText {
				return false, ErrKeyTooLong
			}
			if c == '-' && k.atEndLine() {
				return k.finish(), nil
			}
		}
	}
	return false, nil
}

// escape takes the next byte of an escape sequence. Esc and a byte other
// than [ is Esc pressed; ESC [ starts a sequence a key or a paste sends.
func (k *keyText) escape(c byte) (done bool, err error) {
	k.esc = append(k.esc, c)
	switch {
	case len(k.esc) == 2 && c != '[':
		return false, ErrKeyEsc
	case len(k.esc) == 2:
		return false, nil
	case c >= 0x40 && c <= 0x7e: // the final byte
		seq := string(k.esc)
		k.esc = nil
		if seq == pasteEnd && k.hasText() && !k.pem() {
			return k.finish(), nil
		}
	case len(k.esc) > 16: // no sequence komando knows: dropped
		k.esc = nil
	}
	return false, nil
}

// lineEnd ends a line. Text that is no PEM block ends here.
func (k *keyText) lineEnd() (done bool, err error) {
	if !k.hasText() {
		return false, nil
	}
	k.b = append(k.b, '\n')
	if len(k.b) > MaxKeyText {
		return false, ErrKeyTooLong
	}
	return !k.pem(), nil
}

func (k *keyText) hasText() bool { return len(bytes.TrimSpace(k.b)) > 0 }

func (k *keyText) pem() bool {
	return bytes.HasPrefix(bytes.TrimLeft(k.b, " \t\n"), []byte("-----BEGIN"))
}

// atEndLine: the line being typed is a whole END line of a PEM key.
func (k *keyText) atEndLine() bool {
	line := k.b[bytes.LastIndexByte(k.b, '\n')+1:]
	return k.pem() && endLine.Match(bytes.TrimSpace(line))
}

// finish ends the text with one line break.
func (k *keyText) finish() bool {
	if n := len(k.b); n > 0 && k.b[n-1] != '\n' {
		k.b = append(k.b, '\n')
	}
	return true
}

// loneEsc: the last byte that came is an Esc on its own, maybe the start
// of a paste mark whose rest is still on its way.
func (k *keyText) loneEsc() bool { return len(k.esc) == 1 }

func (k *keyText) text() string { return string(k.b) }

// The terminal's bracketed-paste mode, on and off: a paste then arrives
// between pasteStart and pasteEnd.
const pasteOn, pasteOff = "\x1b[?2004h", "\x1b[?2004l"

// escWait is how long an Esc alone waits for the rest of a paste mark.
const escWait = 50 * time.Millisecond

// ReadKeyText prints label on errw and reads a private key from the
// terminal, nothing shown, as keyText says. The terminal is in raw mode
// for the read and is put back on every way out; what was pasted after
// the key is thrown away, so the shell never runs it.
func ReadKeyText(errw io.Writer, interrupted *bool, label string) (string, error) {
	if *interrupted {
		return "", InterruptedAtQuestion()
	}
	fd := int(os.Stdin.Fd())
	saved, err := xterm.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt)
	defer signal.Stop(sigs)
	paste := onTerminal(errw)
	end := func() {
		_ = xterm.Restore(fd, saved)
		if paste {
			fmt.Fprint(errw, pasteOff)
		}
	}
	defer end()
	fmt.Fprint(errw, label)
	if paste {
		fmt.Fprint(errw, pasteOn)
	}
	type answer struct {
		s   string
		err error
	}
	got := make(chan answer, 1)
	go func() { // left behind on a signal; it ends with the command
		s, err := readKeyText(fd)
		got <- answer{s, err}
	}()
	var a answer
	select {
	case <-sigs:
		a.err = ErrKeyInterrupted
	case a = <-got:
		drainTerminal(fd)
	}
	end()
	fmt.Fprintln(errw) // the last line end was not shown
	if errors.Is(a.err, ErrKeyInterrupted) {
		*interrupted = true
		return "", InterruptedAtQuestion()
	}
	return a.s, a.err
}

// readKeyText reads the terminal fd in raw mode until keyText has a whole
// key, or stops.
func readKeyText(fd int) (string, error) {
	var k keyText
	buf := make([]byte, 4096)
	for {
		n, err := readTTY(fd, buf)
		if n > 0 {
			done, ferr := k.feed(buf[:n])
			if ferr != nil {
				return "", ferr
			}
			if done {
				return k.text(), nil
			}
			if k.loneEsc() {
				time.Sleep(escWait)
				if TypedAhead(fd) == 0 {
					return "", ErrKeyEsc
				}
			}
			continue
		}
		if err != nil || n == 0 { // the terminal went away: as Ctrl-D
			if !k.hasText() {
				return "", ErrKeyEmpty
			}
			k.finish()
			return k.text(), nil
		}
	}
}

// drainTerminal throws away what still arrives after the read (the end of
// a paste), until nothing comes for a moment, at most for a second.
func drainTerminal(fd int) {
	for range 20 {
		time.Sleep(escWait)
		if TypedAhead(fd) == 0 {
			return
		}
		_ = dropTypedAhead(fd)
	}
}

// onTerminal says whether w is a terminal, which then takes the
// bracketed-paste mode.
func onTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && xterm.IsTerminal(int(f.Fd()))
}
