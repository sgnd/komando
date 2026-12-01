package interactive

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

func keyLineOf(f *Form, w int) string {
	lines := DrawForm(f, Style{Width: w})
	return lines[len(lines)-1]
}

// The key line says Tab keeps the default where a field has one, and does
// not mention Tab where it has none (UX pass 1, item 10).
func TestFormKeyLineTabKeepsTheDefault(t *testing.T) {
	unicodeMarks(t, true)
	with := NewForm("komando x", []Field{{Key: "flag:port", Ask: "Port", Default: fixed("22")}})
	if got := keyLineOf(with, 80); got != "Enter next | Esc back | Tab keep default | ? help | Ctrl-C quit" {
		t.Errorf("with a default: %q", got)
	}
	without := NewForm("komando x", []Field{{Key: "arg0", Ask: "Name", Required: true}})
	if got := keyLineOf(without, 80); strings.Contains(got, "Tab") || strings.Contains(got, "skip") {
		t.Errorf("without a default: %q, want no Tab", got)
	}
	if got := keyLineOf(without, 80); got != "Enter next | Esc back | ? help | Ctrl-C quit" {
		t.Errorf("without a default: %q", got)
	}
}

// What the key line says is true: Tab on a field with a default takes it,
// as Enter does on an empty field.
func TestFormTabTakesTheDefault(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "flag:port", Ask: "Port", Default: fixed("22")}, {Key: "flag:user", Ask: "User"}})
	fkey(f, term.KeyTab)
	if f.text["flag:port"] != "22" {
		t.Errorf("Tab left the port as %q, want the default 22", f.text["flag:port"])
	}
	if f.Field().Key != "flag:user" {
		t.Errorf("Tab stayed on %s", f.Field().Key)
	}
	if got := f.answeredLine(0); got != "Port [22]: 22" {
		t.Errorf("answered line %q", got)
	}
}

// The line still fits narrow windows: the least needed hints go first.
func TestFormKeyLineFitsNarrow(t *testing.T) {
	unicodeMarks(t, true)
	f := NewForm("komando x", []Field{{Key: "flag:port", Ask: "Port", Default: fixed("22")}})
	for w := 20; w <= 80; w++ {
		if got := keyLineOf(f, w); term.DisplayWidth(got) > w {
			t.Fatalf("width %d: %q is %d wide", w, got, term.DisplayWidth(got))
		}
	}
}
