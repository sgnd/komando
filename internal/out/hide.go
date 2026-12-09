package out

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strings"
)

type hidden struct {
	raw, json, label string
	added            bool // by AddValue: forgotten when the next command starts (ForgetAdded)
	vault            bool // from Secrets: forgotten when they change (SetSecrets)
}

// minSecret is the shortest value hidden: shorter ones would match
// ordinary words and garble output.
const minSecret = 6

func (p *Printer) load() {
	p.hmu.RLock()
	loaded := p.loaded
	p.hmu.RUnlock()
	if loaded {
		return
	}
	p.hmu.Lock()
	defer p.hmu.Unlock()
	if p.loaded {
		return
	}
	p.loaded = true
	if p.Secrets == nil {
		return
	}
	for name, v := range p.Secrets() {
		p.addLocked(v, "[credential:"+name+"]", false)
	}
}

// SetSecrets makes f the printer's Secrets: the values of the one before
// are no longer hidden as [credential:NAME], and f is called on first use.
// It locks by itself, so it is safe while AddValue runs elsewhere.
func (p *Printer) SetSecrets(f func() map[string]string) {
	p.hmu.Lock()
	defer p.hmu.Unlock()
	p.Secrets, p.loaded = f, false
	p.hide = keepOnly(p.hide, func(h *hidden) bool {
		if !h.added {
			return false
		}
		// AddValue hid it too: it stays hidden, under no vault's name
		h.vault, h.label = false, Hidden
		return true
	})
}

// keepOnly is a new list of the entries of hide that keep (which may
// change them) says to keep: a hideList taken before goes on reading the
// old one.
func keepOnly(hide []hidden, keep func(*hidden) bool) []hidden {
	kept := make([]hidden, 0, len(hide))
	for _, h := range hide {
		if keep(&h) {
			kept = append(kept, h)
		}
	}
	return kept
}

// addLocked adds v, as it is and as it often travels, under label: by
// AddValue (added) or from the vault. A value both hid stays hidden until
// both forget it (ForgetAdded, SetSecrets), under the vault's name while
// the vault holds it. p.hmu is held.
func (p *Printer) addLocked(v, label string, added bool) {
	if len(v) < minSecret {
		return
	}
	vault := !added
	var known *hidden
	for _, h := range p.hide {
		if h.raw == v {
			if (added && h.added) || (vault && h.vault) {
				return // known already, in the way it is asked for
			}
			known = &h
			if h.vault {
				label = h.label // the vault named it already: AddValue keeps that name
			}
			added, vault = added || h.added, vault || h.vault
			break
		}
	}
	encs := []string{base64.StdEncoding.EncodeToString([]byte(v)), url.QueryEscape(v)}
	// inside a single-quoted word of a command line (exec's words, a
	// pod's argument vector): sh's two usual ways, and PowerShell's, which
	// doubles the typographic single quotes too (PSQ)
	if strings.Contains(v, "'") {
		encs = append(encs, strings.ReplaceAll(v, "'", `'"'"'`), strings.ReplaceAll(v, "'", `'\''`))
	}
	if strings.ContainsAny(v, psQuotes) {
		var b strings.Builder
		for _, r := range v {
			if strings.ContainsRune(psQuotes, r) {
				b.WriteRune(r)
			}
			b.WriteRune(r)
		}
		encs = append(encs, b.String())
	}
	// a new list: a hideList taken before goes on reading the old one
	hide := slices.Clone(p.hide)
	if known != nil {
		// AddValue hid it first and now the vault holds it (it takes the
		// vault's name, and HoldsVaultValue sees it), or the other way
		// round (it survives SetSecrets)
		hide = slices.DeleteFunc(hide, func(o hidden) bool {
			return o.added == known.added && o.vault == known.vault && (o.raw == v || slices.Contains(encs, o.raw))
		})
	}
	hide = append(hide, hidden{raw: v, json: jsonText(v), label: label, added: added, vault: vault})
	// the same value as it often travels: base64 (HTTP basic auth,
	// Kubernetes secrets), URL-encoded (connection strings) and quoted
	for _, enc := range encs {
		if enc != v {
			hide = append(hide, hidden{raw: enc, json: jsonText(enc), label: label, added: added, vault: vault})
		}
	}
	// longest first, so a secret that contains another is hidden whole
	sort.Slice(hide, func(i, j int) bool { return len(hide[i].raw) > len(hide[j].raw) })
	p.hide = hide
}

// psQuotes are the characters PowerShell reads as a single quote, which
// its quoting doubles inside a single-quoted string.
const psQuotes = "'\u2018\u2019\u201a\u201b"

// jsonText is s as it stands inside a JSON string that komando prints
// (no HTML escaping), without the quotes around it.
func jsonText(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(b.String()), `"`), `"`)
}

// AddValue hides v in this command's output from now on, as [hidden]: a secret
// komando read from somewhere other than its vault (env:, file:, op://,
// bw://, kdbx:, vault:, a cloud secret manager), which the vault's list
// does not have.
func (p *Printer) AddValue(v string) {
	p.load()
	p.hmu.Lock()
	defer p.hmu.Unlock()
	p.addLocked(v, Hidden, true)
}

// hideList is the values to hide, loaded on first use.
func (p *Printer) hideList() []hidden {
	p.load()
	p.hmu.RLock()
	defer p.hmu.RUnlock()
	return p.hide
}

// Longest is the length of the longest value this printer hides.
func (p *Printer) Longest() int {
	n := 0
	for _, h := range p.hideList() {
		n = max(n, len(h.raw), len(jsonEscaped(h.raw)))
	}
	return n
}

// ForgetAdded drops what AddValue added: a value one command read is not
// hidden in the next one's output (tests run many in one process). The
// CLI calls it before the command counts as running, never while it runs:
// another command's secret added after that must stay hidden.
func (p *Printer) ForgetAdded() {
	p.hmu.Lock()
	defer p.hmu.Unlock()
	p.hide = keepOnly(p.hide, func(h *hidden) bool {
		h.added = false
		return h.vault
	})
	p.stores = nil // StoreAs lines are one command's too
}

// storedLine is a line a person reads whole and its twin built from the
// same words masked (StoreAs).
type storedLine struct{ shown, stored string }

// StoreAs says that shown, a line a person reads whole before they decide
// (a login program's words, a proxy URL), is stored and sent away as
// stored: the same line built from its words as a record holds them
// (StoreRun), which knows that the word after --client-secret is its value. Text masking
// cannot know that once the words are joined. From now on in this command,
// every copy that holds shown carries stored instead in the audit log and
// syslog (Stored) and in what an AI agent reads (Redact, the JSON
// envelope); a person's own terminal and the approval window keep shown.
func (p *Printer) StoreAs(shown, stored string) {
	if shown == "" || shown == stored {
		return
	}
	p.hmu.Lock()
	defer p.hmu.Unlock()
	stores := append(slices.Clone(p.stores), storedLine{shown, stored})
	// longest first, so a line that holds another is swapped whole
	sort.SliceStable(stores, func(i, j int) bool { return len(stores[i].shown) > len(stores[j].shown) })
	p.stores = stores
}

// Stored is s as komando stores it or sends it to a syslog server: the
// lines StoreAs named carry their masked twin, the values komando keeps
// secret are hidden exactly, and what looks like a secret is masked.
func (p *Printer) Stored(s string) string {
	return MaskSecrets(p.RedactExact(p.swapStored(HideRedirectText(s), false)))
}

// sentText is s as this printer sends it to an AI agent (Mask): each
// StoreAs line swapped for its twin. A person's own output is unchanged.
func (p *Printer) sentText(s string) string {
	if !p.Mask {
		return s
	}
	return p.swapStored(s, false)
}

// sentJSON is sentText for a JSON document, where each line stands as
// jsonText writes it.
func (p *Printer) sentJSON(b []byte) []byte {
	if !p.Mask {
		return b
	}
	return []byte(p.swapStored(string(b), true))
}

// swapStored replaces, in s, each StoreAs line with its twin, as jsonText
// writes both when s is a JSON document.
func (p *Printer) swapStored(s string, inJSON bool) string {
	p.hmu.RLock()
	stores := p.stores
	p.hmu.RUnlock()
	for _, l := range stores {
		if inJSON {
			s = strings.ReplaceAll(s, jsonText(l.shown), jsonText(l.stored))
		} else {
			s = strings.ReplaceAll(s, l.shown, l.stored)
		}
	}
	return s
}

// Spare stops hiding, in this printer's output, the vault values that s
// holds (and their encoded forms): s is what an AI agent typed itself. A
// [credential:NAME] in place of its own guess would tell it the guess is a
// secret; shown as typed, a right guess and a wrong one look the same.
func (p *Printer) Spare(s string) {
	p.load()
	p.hmu.Lock()
	defer p.hmu.Unlock()
	labels := map[string]bool{}
	for _, h := range p.hide {
		if h.vault && !h.added && len(h.raw) >= minSecret && strings.Contains(s, h.raw) {
			labels[h.label] = true
		}
	}
	if len(labels) == 0 {
		return
	}
	p.hide = keepOnly(p.hide, func(h *hidden) bool { return h.added || !labels[h.label] })
}

// HoldsVaultValue reports whether s holds a value from the vault
// (Printer.Secrets), raw, never what only looks like a secret.
func (p *Printer) HoldsVaultValue(s string) bool {
	if p.NoRedact || len(s) < minSecret {
		return false
	}
	for _, h := range p.hideList() {
		if h.vault && strings.Contains(s, h.raw) {
			return true
		}
	}
	return false
}

// jsonEscaped is raw as it appears inside a JSON string, which can be
// longer than raw (quotes, control characters, < > &).
func jsonEscaped(raw string) string {
	b, _ := json.Marshal(raw)
	return string(b[1 : len(b)-1])
}

// RedactExact hides only the exact values komando keeps secret, never
// what merely looks like one: for text a person must see whole (the
// approval window), where a pattern could hide more than a value.
func (p *Printer) RedactExact(s string) string {
	if p.NoRedact {
		return s
	}
	for _, h := range p.hideList() {
		s = strings.ReplaceAll(s, h.raw, h.label)
	}
	return s
}
