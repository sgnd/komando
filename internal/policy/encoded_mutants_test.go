package policy

import (
	"strings"
	"testing"
)

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in encoded.go.

const (
	b64Unit = "Gh1Ij2Kl" // 8 characters of base64 that are not hex
)

func scan(t *testing.T, text string) []Encoded {
	t.Helper()
	return ScanEncoded(text)
}

func TestScanEncodedPrivateKeyBlock(t *testing.T) {
	text := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("A", 10) + "\n" + strings.Repeat("B", 10) + "\n-----END RSA PRIVATE KEY-----\n"
	got := scan(t, text)
	want := []Encoded{{Kind: "private key", Chars: 20, Decoded: 15, First: 1, Last: 4}}
	if len(got) != 1 || got[0] != want[0] {
		t.Errorf("ScanEncoded(private key) = %+v, want %+v", got, want)
	}
}

func TestScanEncodedPublicPEMIsNotCounted(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\n" + strings.Repeat(b64Unit, 8) + "\n-----END CERTIFICATE-----\n"
	if got := scan(t, cert); len(got) != 0 {
		t.Errorf("a certificate counted: %+v", got)
	}
	// a block after it starts a block of its own: the certificate leaves nothing behind
	got := scan(t, cert+strings.Repeat(b64Unit, 8)+"\n")
	if len(got) != 1 || got[0].Kind != "base64" || got[0].First != 4 {
		t.Errorf("an encoded line after a certificate = %+v, want one base64 block starting at line 4", got)
	}
}

func TestScanEncodedUnclosedPrivateKeyStillCounts(t *testing.T) {
	got := scan(t, "-----BEGIN OPENSSH PRIVATE KEY-----\nshortbody")
	if len(got) != 1 || got[0].Kind != "private key" || got[0].Chars != len("shortbody") {
		t.Errorf("an unclosed private key block = %+v, want one private key block of 9 characters", got)
	}
}

func TestScanEncodedEscapesAreNotCountedTwice(t *testing.T) {
	line := strings.Repeat(`\x41`, 16) + " " + strings.Repeat(b64Unit, 3)
	got := scan(t, line)
	if len(got) != 1 || got[0].Kind != "hex escapes" || got[0].Chars != 64 {
		t.Errorf("escapes with a token after them = %+v, want one block of 64 hex escape characters", got)
	}
}

func TestScanEncodedKindIsTheBiggerShare(t *testing.T) {
	hex := "a1" + strings.Repeat("b2c3", 9) + "d4" // 40 hex characters
	b64 := strings.Repeat(b64Unit, 4)              // 32 base64 characters
	for i := 0; i < 40; i++ {                      // the kind comes from a map: look many times
		got := scan(t, hex+" "+b64+" "+hex)
		if len(got) != 1 || got[0].Kind != "hex" {
			t.Fatalf("round %d: ScanEncoded = %+v, want one hex block", i, got)
		}
	}
}

func TestScanEncodedBlockKindFollowsTheBiggerShare(t *testing.T) {
	b64 := strings.Repeat(b64Unit, 10)     // 80 base64 characters
	hex := strings.Repeat("a1b2c3d4", 10)  // 80 hex characters
	short := strings.Repeat("a1b2c3d4", 9) // 72 hex characters
	for _, c := range []struct {
		name, text, want string
	}{
		{"the second line is bigger", strings.Repeat(b64Unit, 8) + "\n" + hex + "\n" + hex, "hex"},
		{"the second line is smaller", b64 + "\n" + short, "base64"},
	} {
		got := scan(t, c.text)
		if len(got) != 1 || got[0].Kind != c.want {
			t.Errorf("%s: ScanEncoded = %+v, want one %s block", c.name, got, c.want)
		}
	}
}

func TestScanEncodedARunInProse(t *testing.T) {
	line := strings.Repeat("word ", 60) + strings.Repeat(b64Unit, 8)
	got := scan(t, line)
	if len(got) != 1 || got[0].Chars != 64 {
		t.Errorf("a 64-character run inside prose = %+v, want one block of 64", got)
	}
	short := strings.Repeat("word ", 60) + strings.Repeat(b64Unit, 7)
	if got := scan(t, short); len(got) != 0 {
		t.Errorf("a 56-character run inside prose counted: %+v", got)
	}
}
