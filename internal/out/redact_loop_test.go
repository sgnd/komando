package out

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
)

// redactJSONByReplaceAll is redactJSON as it was before the loop skipped a
// pattern that is not in the output: bytes.ReplaceAll for every pattern.
func redactJSONByReplaceAll(p *Printer, b []byte, envelope bool) []byte {
	if b = hideRedirectJSON(b); p.NoRedact {
		return b
	}
	b = p.hideBase64JSON(p.sentJSON(b))
	for _, h := range p.hideList() {
		b = bytes.ReplaceAll(b, []byte(h.json), []byte(h.label))
	}
	if p.Mask {
		b = maskJSON(b, envelope)
		if p.Personal {
			b = maskPersonalJSON(b)
		}
	}
	return b
}

// The loop gives the same bytes as ReplaceAll for every pattern, on outputs
// with the secrets in the forms they travel in, overlapping values (one inside
// another), values that are in the output twice and values that are not in it.
func TestRedactJSONSkippingAbsentPatternsEqualsReplaceAll(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	word := func() string { return fmt.Sprintf("w%dx%d", rng.IntN(50), rng.IntN(50)) }
	for round := range 40 {
		p := &Printer{Mask: round%2 == 0}
		var secrets []string
		for range 1 + rng.IntN(12) {
			s := "s-" + word() + "-" + word()
			if rng.IntN(4) == 0 && len(secrets) > 0 {
				s = secrets[rng.IntN(len(secrets))] + "+" + word() // one that contains another
			}
			secrets = append(secrets, s)
			p.AddValue(s)
		}
		var o strings.Builder
		o.WriteString(`{"data":[`)
		for i := range 5 + rng.IntN(60) {
			if i > 0 {
				o.WriteByte(',')
			}
			switch rng.IntN(5) {
			case 0:
				fmt.Fprintf(&o, `"%s"`, secrets[rng.IntN(len(secrets))])
			case 1:
				fmt.Fprintf(&o, `"%s"`, base64.StdEncoding.EncodeToString([]byte(secrets[rng.IntN(len(secrets))])))
			case 2:
				fmt.Fprintf(&o, `"?k=%s"`, url.QueryEscape(secrets[rng.IntN(len(secrets))]))
			case 3:
				fmt.Fprintf(&o, `"%s %s"`, secrets[rng.IntN(len(secrets))], secrets[rng.IntN(len(secrets))])
			default:
				fmt.Fprintf(&o, `"%s"`, word())
			}
		}
		o.WriteString(`]}`)
		in := []byte(o.String())
		got := p.redactJSON(bytes.Clone(in), true)
		want := redactJSONByReplaceAll(p, bytes.Clone(in), true)
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d:\n got %s\nwant %s", round, got, want)
		}
	}
}

// The same, with the typed-address rule in place: an error text has its typed URLs
// shown by scheme and hosts (scrubText, first), and then the hide list works on the
// document that carries it. The two meet in that order only, and the loop still gives
// the bytes ReplaceAll gave.
func TestRedactJSONAfterTheTypedAddressRuleEqualsReplaceAll(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for round := range 30 {
		p := &Printer{Mask: round%2 == 0}
		secret := fmt.Sprintf("s-pw%d-%d", rng.IntN(100), rng.IntN(100))
		p.AddValue(secret)
		typed := "https://deploy@git.example/repo?ref=main" // a login name, a path and a query: shown by scheme and host
		p.ShowInErrors(typed)
		text := fmt.Sprintf("cannot reach %s: %s is refused; %s", typed, secret, base64.StdEncoding.EncodeToString([]byte(secret)))
		in := []byte(`{"error":{"message":"` + p.scrubText(text) + `"},"data":["` + secret + `"]}`)
		got := p.redactJSON(bytes.Clone(in), true)
		want := redactJSONByReplaceAll(p, bytes.Clone(in), true)
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d:\n got %s\nwant %s", round, got, want)
		}
		if bytes.Contains(got, []byte(secret)) {
			t.Fatalf("round %d: the secret is in the output: %s", round, got)
		}
		if !bytes.Contains(got, []byte("https://git.example")) {
			t.Fatalf("round %d: the typed address is not shown by its host: %s", round, got)
		}
	}
}
