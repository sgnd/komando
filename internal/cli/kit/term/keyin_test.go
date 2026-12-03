package term

import (
	"errors"
	"strings"
	"testing"
)

const testKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\n"

// feedAll gives the reader the chunks in order, as a terminal hands them
// over, and returns what it made of them.
func feedAll(chunks ...string) (text string, done bool, err error) {
	var k keyText
	for _, c := range chunks {
		if done, err = k.feed([]byte(c)); done || err != nil {
			break
		}
	}
	return k.text(), done, err
}

// The read ends by itself at the key's END line, with or without a line
// break after it; what comes after it is not part of the key.
func TestKeyTextEndsAtEndLine(t *testing.T) {
	for name, chunks := range map[string][]string{
		"one paste":           {testKey},
		"no final line break": {strings.TrimSuffix(testKey, "\n")},
		"line by line":        strings.SplitAfter(testKey, "\n"),
		"byte by byte":        strings.Split(testKey, ""),
		"bracketed paste":     {pasteStart + testKey + pasteEnd},
		"trailing junk":       {testKey + "rm -rf ~\n"},
		"Windows line ends":   {strings.ReplaceAll(testKey, "\n", "\r\n")},
		"old Mac line ends":   {strings.ReplaceAll(testKey, "\n", "\r")},
		"typed Enter (raw)":   {strings.ReplaceAll(strings.TrimSuffix(testKey, "\n"), "\n", "\r")},
		"blank lines first":   {"\r\n\n" + testKey},
		"tab and spaces kept": {"-----BEGIN OPENSSH PRIVATE KEY-----\nAA\tA \n-----END OPENSSH PRIVATE KEY-----"},
	} {
		got, done, err := feedAll(chunks...)
		if err != nil || !done {
			t.Errorf("%s: done %v, err %v", name, done, err)
			continue
		}
		if strings.Contains(got, "\r") || !strings.HasSuffix(got, "-----END OPENSSH PRIVATE KEY-----\n") || strings.Contains(got, "rm -rf") {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// Every END line of a PEM private key ends the read; a line that only
// starts like one does not.
func TestKeyTextEndLines(t *testing.T) {
	for _, kind := range []string{"OPENSSH ", "RSA ", "EC ", "DSA ", "ENCRYPTED ", ""} {
		key := "-----BEGIN " + kind + "PRIVATE KEY-----\nAAAA\n-----END " + kind + "PRIVATE KEY-----"
		if _, done, err := feedAll(key); !done || err != nil {
			t.Errorf("%q: done %v, err %v", kind, done, err)
		}
	}
	if _, done, _ := feedAll("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY----"); done {
		t.Error("an END line one dash short ended the read")
	}
}

// Text that is no PEM block (a public key, a PuTTY file, a word) ends at
// its first line end, so komando can say what it is instead of waiting.
func TestKeyTextNoPEMEndsAtLine(t *testing.T) {
	for _, s := range []string{"ssh-ed25519 AAAAC3Nza comment\n", "PuTTY-User-Key-File-3: ssh-ed25519\r", "hello\n"} {
		got, done, err := feedAll(s)
		if !done || err != nil || got != strings.TrimRight(s, "\r\n")+"\n" {
			t.Errorf("%q: got %q, done %v, err %v", s, got, done, err)
		}
	}
	// a bracketed paste that ends without a BEGIN line ends the read too
	if _, done, err := feedAll(pasteStart + "ssh-ed25519 AAAAC3Nza" + pasteEnd); !done || err != nil {
		t.Errorf("paste with no line end: done %v, err %v", done, err)
	}
}

// Esc and Ctrl-C stop; Ctrl-D stops on nothing and ends the text after
// something; an arrow key is no Esc.
func TestKeyTextKeys(t *testing.T) {
	half := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA"
	cases := []struct {
		name   string
		chunks []string
		want   error
		done   bool
	}{
		{"Esc", []string{half, "\x1bx"}, ErrKeyEsc, false},
		{"Ctrl-C", []string{half, "\x03"}, ErrKeyInterrupted, false},
		{"Ctrl-D on nothing", []string{"\x04"}, ErrKeyEmpty, false},
		{"Ctrl-D on blank lines", []string{"\n\n\x04"}, ErrKeyEmpty, false},
		{"Ctrl-D after text", []string{half, "\x04"}, nil, true},
		{"arrow key", []string{half, "\x1b[A", "\n-----END OPENSSH PRIVATE KEY-----"}, nil, true},
	}
	for _, c := range cases {
		_, done, err := feedAll(c.chunks...)
		if !errors.Is(err, c.want) || done != c.done {
			t.Errorf("%s: done %v, err %v; want done %v, err %v", c.name, done, err, c.done, c.want)
		}
	}
}

// An Esc alone at the end of what arrived may be the start of a paste
// mark: the reader says so, and the terminal reader waits a moment.
func TestKeyTextLoneEsc(t *testing.T) {
	var k keyText
	if done, err := k.feed([]byte("abc\x1b")); done || err != nil || !k.loneEsc() {
		t.Fatalf("done %v, err %v, lone %v", done, err, k.loneEsc())
	}
	if done, err := k.feed([]byte("[200~x")); done || err != nil || k.loneEsc() {
		t.Errorf("a paste mark split after Esc: done %v, err %v, lone %v", done, err, k.loneEsc())
	}
}

// Backspace takes back the last character of the line, never a line end.
func TestKeyTextBackspace(t *testing.T) {
	got, _, _ := feedAll("-----BEGIN OPENSSH PRIVATE KEY-----\nAAX\x7fA\n\x7f\x08-----END OPENSSH PRIVATE KEY-----")
	if !strings.Contains(got, "\nAAA\n-----END") {
		t.Errorf("got %q", got)
	}
}

// More than MaxKeyText stops the read.
func TestKeyTextTooLong(t *testing.T) {
	big := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat("A", MaxKeyText)
	if _, _, err := feedAll(big); !errors.Is(err, ErrKeyTooLong) {
		t.Errorf("err %v", err)
	}
	ok := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat("A", MaxKeyText-80) + "\n-----END OPENSSH PRIVATE KEY-----"
	if _, done, err := feedAll(ok); !done || err != nil {
		t.Errorf("a key just under the limit: done %v, err %v", done, err)
	}
}

// The size limit holds also where a line end is the byte over it.
func TestKeyTextTooLongAtLineEnd(t *testing.T) {
	head := "-----BEGIN OPENSSH PRIVATE KEY-----\n"
	if _, _, err := feedAll(head + strings.Repeat("A", MaxKeyText-len(head)) + "\n"); !errors.Is(err, ErrKeyTooLong) {
		t.Errorf("err %v", err)
	}
}

// A key read from a bracketed paste says so, and keeps what came after its
// END line in the same read, so the rest of the paste can be dropped up to
// the paste's end mark.
func TestKeyTextPasteRest(t *testing.T) {
	var k keyText
	done, err := k.feed([]byte(pasteStart + testKey + "rm -rf ~\n"))
	if !done || err != nil || !k.pasting || string(k.rest) != "\nrm -rf ~\n" {
		t.Errorf("done %v, err %v, pasting %v, rest %q", done, err, k.pasting, k.rest)
	}
	k = keyText{}
	if done, _ := k.feed([]byte(testKey + "x")); !done || k.pasting {
		t.Errorf("no paste mark: pasting %v", k.pasting)
	}
}

// An error inside a read keeps what came after it, so the drain still
// finds the paste's end mark there.
func TestKeyTextRestOnError(t *testing.T) {
	var k keyText
	_, err := k.feed([]byte(pasteStart + "-----BEGIN OPENSSH PRIVATE KEY-----\nAA\x1bxrest" + pasteEnd))
	if !errors.Is(err, ErrKeyEsc) || string(k.rest) != "rest"+pasteEnd {
		t.Errorf("err %v, rest %q", err, k.rest)
	}
}

// restDrop counts only text: the line end and the end mark of an ordinary
// paste are none. Ctrl-C stops, also before the paste's end mark: that
// wait is the one a person sees, and a paste holds no Ctrl-C.
func TestRestDrop(t *testing.T) {
	cases := []struct {
		name         string
		inPaste      bool
		chunks       []string
		real         int
		stillPasting bool
		stop         bool
	}{
		{"plain paste", true, []string{"\n" + pasteEnd}, 0, false, false},
		{"plain, no marks", false, []string{"\r\n"}, 0, false, false},
		{"split end mark", true, []string{"\n\x1b[2", "01~"}, 0, false, false},
		{"text after", true, []string{"\nrm -rf ~\n" + pasteEnd}, 6, false, false},
		{"end mark still to come", true, []string{"\nls"}, 2, true, false},
		{"Ctrl-C after the paste", true, []string{pasteEnd + "\x03"}, 0, false, true},
		{"Ctrl-C, no marks", false, []string{"\x03"}, 0, false, true},
		{"Ctrl-C before the end mark", true, []string{"\x03"}, 0, true, true},
		{"another escape is text", false, []string{"\x1b[A"}, 3, false, false},
		{"a second paste", false, []string{pasteStart + "x"}, 1, true, false},
	}
	for _, c := range cases {
		r := restDrop{inPaste: c.inPaste}
		for _, ch := range c.chunks {
			r.see([]byte(ch))
		}
		if r.real != c.real || r.inPaste != c.stillPasting || r.stop != c.stop {
			t.Errorf("%s: real %d, in paste %v, stop %v", c.name, r.real, r.inPaste, r.stop)
		}
	}
}
