package cli

import (
	"strings"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/store"
)

// keySourceRows are the ways a form offers a private key komando did not
// make: its file, or its text pasted at a hidden question. Every form that
// offers a key file offers both, from this one list
// (TestFormKeyFileHasPaste).
func keySourceRows() []pickRow {
	return []pickRow{
		{label: "A key file", detail: "a file somewhere else, like a .pem from your cloud provider", value: "file"},
		{label: "A key I paste", detail: "komando keeps it in its own store; no key file needed", value: "paste"},
	}
}

// keyNameQ asks the name of a key komando adds; def is its default.
func keyNameQ(key, help string, def func(st *store.State, a formAnswers) string) formQ {
	return formQ{key: key, label: "Key name", ask: "What name should the key have in komando?", example: "web1-key", help: help, def: def,
		check: func(st *store.State, _ formAnswers, v string) string {
			v = strings.TrimSpace(v)
			if err := inventory.ValidName("key", v); err != nil {
				return "letters, digits, dot, dash and underscore, starting with a letter or digit"
			}
			if st.Keys[v] != nil {
				return "taken: komando has a key called " + v + " already; type another name"
			}
			return ""
		}}
}

// keyPasteHelp is the help under the name of a key that is pasted next.
const keyPasteHelp = "When the line runs, komando asks you to paste the key, hidden. It keeps the key in its own store; no file is needed."

// keyAddForms is the form of `credential key add`: which way the key comes
// first (keySourceRows), then that way's questions.
func keyAddForms(*call) []formGroup {
	var kinds []formKind
	for _, r := range keySourceRows() {
		kinds = append(kinds, formKind{label: r.label, detail: r.detail, spec: func(*call) formSpec { return keyAddSpec(r.value) }})
	}
	return []formGroup{{label: "SSH key", detail: "a private key you already have", kinds: kinds, ask: "How do you give komando the key?"}}
}

// keyAddSpec is the questions of one way to add a key.
func keyAddSpec(source string) formSpec {
	if source != "file" {
		return formSpec{title: "Add an SSH key you paste", qs: []formQ{keyNameQ("name", keyPasteHelp, nil)},
			build: func(_ *store.State, a formAnswers) [][]string {
				return [][]string{{"credential", "key", "add", strings.TrimSpace(a["name"])}}
			}}
	}
	return formSpec{title: "Add an SSH key file", qs: []formQ{
		keyNameQ("name", "Letters, digits, dot, dash and underscore, starting with a letter or digit.", nil),
		{key: "file", label: "Key file", ask: "Where is the private key file on this computer?", example: "~/.ssh/id_ed25519",
			help: "The file without .pub at the end. It stays where it is. ~/ means your home folder.",
			check: func(_ *store.State, _ formAnswers, v string) string {
				if strings.HasSuffix(v, ".pub") {
					return "that is the public half (.pub); give the private key file next to it"
				}
				return formFileProblem(v)
			}},
		{key: "pass", label: "Passphrase", ask: accPassRef.ask, example: accPassRef.example, help: accPassRef.help, optional: true},
	}, build: func(_ *store.State, a formAnswers) [][]string {
		args := []string{"credential", "key", "add", strings.TrimSpace(a["name"]), formAbs(a["file"])}
		if p := strings.TrimSpace(a["pass"]); p != "" {
			args = append(args, "--passphrase-credential", p)
		}
		return [][]string{args}
	}}
}
