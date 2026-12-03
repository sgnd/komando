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
	b       []byte // the text so far
	esc     []byte // an escape sequence still arriving
	cr      bool   // the byte before was \r: a \n now is the same line end
	pasting bool   // inside a bracketed paste: its start mark came, its end not yet
	rest    []byte // what came after the end of the text in the same read
}

// feed takes the next bytes; done says the text is whole. What came after
// its end in p is kept in rest.
func (k *keyText) feed(p []byte) (done bool, err error) {
	for i, c := range p {
		if done, err := k.take(c); err != nil || done {
			if done {
				k.rest = append(k.rest[:0], p[i+1:]...)
			}
			return done, err
		}
	}
	return false, nil
}

// take takes one byte.
func (k *keyText) take(c byte) (done bool, err error) {
	if len(k.esc) > 0 {
		return k.escape(c)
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
		k.pasting = seq == pasteStart || k.pasting && seq != pasteEnd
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
// the key is thrown away (dropRest), and one line says how much.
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
		k   *keyText
		s   string
		err error
	}
	got := make(chan answer, 1)
	go func() { // left behind on a signal; it ends with the command
		k, s, err := readKeyText(fd)
		got <- answer{k, s, err}
	}()
	var a answer
	dropped, ended := 0, true
	select {
	case <-sigs:
		a.err = ErrKeyInterrupted
	case a = <-got:
		dropped, ended = dropRest(fd, a.k)
	}
	end()
	fmt.Fprintln(errw) // the last line end was not shown
	switch {
	case !ended:
		fmt.Fprintf(errw, "Note: the paste went on after the key for more than %s; komando threw away %d bytes of it, and what still comes goes to your shell: read the prompt before you press Enter.\n", restWait, dropped)
	case dropped > 0:
		fmt.Fprintf(errw, "Note: %d bytes were pasted after the key; komando threw them away, so none of them ran.\n", dropped)
	}
	if errors.Is(a.err, ErrKeyInterrupted) {
		*interrupted = true
		return "", InterruptedAtQuestion()
	}
	return a.s, a.err
}

// readKeyText reads the terminal fd in raw mode until keyText has a whole
// key, or stops.
func readKeyText(fd int) (*keyText, string, error) {
	k := &keyText{}
	buf := make([]byte, 4096)
	for {
		n, err := readTTY(fd, buf)
		if n > 0 {
			done, ferr := k.feed(buf[:n])
			if ferr != nil {
				return k, "", ferr
			}
			if done {
				return k, k.text(), nil
			}
			if k.loneEsc() {
				time.Sleep(escWait)
				if TypedAhead(fd) == 0 {
					return k, "", ErrKeyEsc
				}
			}
			continue
		}
		if err != nil || n == 0 { // the terminal went away: as Ctrl-D
			if !k.hasText() {
				return k, "", ErrKeyEmpty
			}
			k.finish()
			return k, k.text(), nil
		}
	}
}

// How dropRest ends: the most it waits and drops, and the quiet time that
// ends the rest of a paste without marks.
const (
	restWait  = 5 * time.Second
	restMax   = 1 << 20
	quietWait = 300 * time.Millisecond
)

// dropRest throws away the rest of a paste after the key, so the shell
// never runs it, and says how many bytes that was. In a bracketed paste
// the rest ends at the paste's end mark: komando reads until it comes, at
// most restWait and restMax bytes (ended is false when it did not come).
// A terminal that sends no marks gives no end to wait for: the rest is
// what arrives until nothing has come for quietWait, at most restWait.
func dropRest(fd int, k *keyText) (dropped int, ended bool) {
	var s endScan
	dropped = len(k.rest)
	inPaste := k.pasting && !s.see(k.rest)
	quiet := quietWait
	if k.pasting {
		quiet = escWait // after the end mark only what was typed after it
	}
	buf := make([]byte, 4096)
	start, last := time.Now(), time.Now()
	for time.Since(start) < restWait && dropped < restMax {
		if n := TypedAhead(fd); n > 0 {
			m, _ := readTTY(fd, buf[:min(n, len(buf))])
			dropped += max(m, 0)
			last = time.Now()
			if inPaste && s.see(buf[:max(m, 0)]) {
				inPaste = false
			}
			continue
		}
		if !inPaste && time.Since(last) >= quiet {
			return dropped, true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return dropped, !inPaste
}

// endScan finds a paste's end mark in what is read, also split over reads.
type endScan struct{ tail []byte }

func (s *endScan) see(p []byte) bool {
	b := append(s.tail, p...)
	if bytes.Contains(b, []byte(pasteEnd)) {
		return true
	}
	s.tail = append([]byte(nil), b[max(len(b)-len(pasteEnd)+1, 0):]...)
	return false
}

// onTerminal says whether w is a terminal, which then takes the
// bracketed-paste mode.
func onTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && xterm.IsTerminal(int(f.Fd()))
}
