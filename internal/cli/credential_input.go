package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/cli/kit/keytext"
	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// An AI agent sees every vault value as [credential:NAME]. That masking would
// tell it which of its guesses is a secret: `credential password show GUESS` or `exec
// web1 -- echo GUESS` print [credential:NAME] on a hit; and refusing such
// input would tell it the same. So an agent's arguments, script or input
// that hold a vault value get the answer any other value gets: the value
// it typed is not hidden in that command's output (Printer.Spare), which
// shows it nothing it did not type. The audit log records it, where a
// person sees the guessing; the record never says which secret matched.

// noteSecretInput records that what holds a vault value, and stops hiding
// the values in s in this command's output.
func noteSecretInput(cl *call, cmd *cobra.Command, what, s string) {
	name := "komando"
	if cmd != nil {
		name = commandName(cmd)
	}
	audit(cl, nil, name, nil, "", true, map[string]any{"secret_value_in_input": what})
	cl.out.Spare(s)
}

// secretInArgs notes an agent's command line that holds a vault value:
// its arguments (the remote command after -- too) and the flags it gave.
func secretInArgs(cmd *cobra.Command, args []string) {
	cl := callOf(cmd)
	if !cl.isAgent() || cl.out.Secrets == nil {
		return
	}
	words := append([]string{}, args...)
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			words = append(words, sv.GetSlice()...)
			return
		}
		words = append(words, f.Value.String())
	})
	if s := strings.Join(words, "\x00"); cl.out.HoldsVaultValue(s) {
		noteSecretInput(cl, cmd, "the arguments", s)
	}
}

// secretInBody notes an agent's script, --stdin-file or SQL file that
// holds a vault value.
func secretInBody(cl *call, what string, b []byte) {
	if cl.isAgent() && len(b) <= hiddenScanMax && cl.out.Secrets != nil && cl.out.HoldsVaultValue(string(b)) {
		noteSecretInput(cl, nil, what, string(b))
	}
}

// secretValueLeaves are the commands whose one argument names a secret and
// that read its value from input (typed hidden, --from-env or a pipe).
var secretValueLeaves = map[string]bool{"credential.password.add": true, "credential.token.add": true}

// secretValueInArgs refuses a value typed after the secret's name on a
// secretValueLeaves command, before the arguments are counted, so the
// person learns why: it would stay in shell history and in ps. The hint
// says NAME: the value may be the argument given first.
func secretValueInArgs(id string, args []string) error {
	if id == "credential.key.add" && slices.ContainsFunc(args, holdsKeyText) {
		return keyTextInArgs(id)
	}
	if !secretValueLeaves[id] || len(args) < 2 {
		return nil
	}
	const why = "refusing a secret value on the command line: it would be saved in shell history"
	words := strings.ReplaceAll(id, ".", " ")
	return out.Errf(out.ExitUsage, "SECRET_IN_ARGS", "run `komando "+words+" NAME` and type it (hidden), use --from-env VAR, or pipe it in (stdin)", why)
}

// hideBeforeStart is the pre-run's hiding for an error that comes before it
// (an argument or flag error, a typo under a group), whose answer may repeat
// what was typed: the stored values for all, and the mask for an AI agent.
func hideBeforeStart(cl *call, cmd *cobra.Command) {
	if cmd != nil && leavesHomeNow(cmd) {
		return // its output holds no secrets, and the vault is in ~/.komando
	}
	cl.out.SetSecrets(vaultValues)
	cl.out.Mask = cl.io.Caller().IsAgent()
}

// holdsKeyText: a word of a command line that is a private key's text, or
// the start of it, split into words by the shell.
func holdsKeyText(w string) bool {
	return strings.Contains(w, "-----BEGIN") || strings.Contains(w, "PRIVATE KEY")
}

// keyTextInArgs refuses a private key's text on the command line of the
// command id, without repeating it: it would be saved in shell history,
// and seen in ps.
func keyTextInArgs(id string) *out.Error {
	words := strings.ReplaceAll(id, ".", " ")
	return out.Errf(out.ExitUsage, "SECRET_IN_ARGS",
		"clear it from your shell history, then run `komando "+words+" NAME` and paste the key at the question, or pipe it in: `komando "+words+" NAME < FILE`",
		"refusing a private key on the command line: it would be saved in shell history")
}

// keyTextAsPath refuses a private key's text given where a file's path
// goes (--cert, --identity, --stdin-file, a FILE argument), without
// repeating it; nil for a path. Every refusal that would name the path
// asks it first (localFileErr, formFileProblem, the path options).
func keyTextAsPath(p string) *out.Error {
	if !holdsKeyText(p) {
		return nil
	}
	return keyTextInArgs("credential.key.add")
}

// keyTextFlagError is the flag error of every command: a private key on the
// command line starts with dashes, so the flag parser takes it for a flag
// and its error would repeat the key. The commands with a flag error of
// their own (config set, database KIND query) call it first
// (TestKeyAddTextAsArgument).
func keyTextFlagError(_ *cobra.Command, err error) error {
	if holdsKeyText(err.Error()) {
		return keyTextInArgs("credential.key.add") // where a private key goes
	}
	return err
}

// An SSH key given as its text: `credential key add NAME` with no FILE.

const keyAddLong = `Adds a private key you already have to komando's key list. With FILE,
komando keeps its path and the file stays where it is. Without FILE, it
takes the key itself, pasted at a hidden question or piped in (stdin), and
keeps it in its sealed store as a key it made: no file is left anywhere, and
` + "`credential key show --reveal`" + ` gives it back to a person.

For a key with a passphrase, save the passphrase as a password credential
and pass --passphrase-credential NAME. Without it, for a key pasted at the
question, komando asks the passphrase and saves it as NAME-passphrase.

An OpenSSH user certificate next to the key file (FILE-cert.pub) is used at
login, as ssh does; --cert names one kept somewhere else. An AI agent never
gives a private key's text, also not in a pipe: it asks the user to run
the command in their own terminal.`

// keyTextQuestion is the hidden question for a pasted key.
const keyTextQuestion = "Paste the private key (it starts with -----BEGIN). Nothing is shown; it ends by itself after its END line. Esc stops: "

// keyIn is the text of a private key, and how it came.
type keyIn struct {
	text     string
	asked    bool   // pasted at the hidden question (else piped in)
	pass     string // its passphrase, typed at the question
	passName string // the credential the passphrase is saved as
}

// keyAddText is `credential key add NAME` with no FILE: the key's own text,
// piped in or pasted at a hidden question, kept in komando's sealed store
// as a key it made. The text never shows in output, an error or the audit.
func keyAddText(cl *call, name, passRef, cert string) error {
	if cl.isAgent() {
		return keyTextNeedsPerson(cl, name)
	}
	st, err := loadState()
	if err != nil {
		return err
	}
	if _, ok := st.Keys[name]; ok {
		return keyExists(name) // before anyone pastes a key for nothing
	}
	in, err := keyTextInput(cl, name, passRef)
	if err != nil {
		return err
	}
	one, rest, err := keytext.One(in.text)
	if err != nil {
		return err
	}
	in.text = one
	p, err := keytext.Parse(in.text)
	if err != nil {
		return err
	}
	res := keyResult{Action: addVerb(cl, false)}
	if rest {
		res.Warnings = append(res.Warnings, "the text after the key's END line was left out: komando keeps the key alone")
	}
	if err := keyPassphrase(cl, name, &in, &p, passRef, &res.Warnings); err != nil {
		return err
	}
	k := &store.Key{Name: name, Path: store.SealedKeyPrefix, Type: p.Pub.Type(), Fingerprint: ssh.FingerprintSHA256(p.Pub),
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p.Pub))), PassphraseRef: passRef, Managed: true, CreatedAt: time.Now().UTC()}
	if in.passName != "" {
		k.PassphraseRef = "credential:" + in.passName
	}
	res.Key = k
	if err := keyCert(k, cert, "", &res.Warnings); err != nil {
		return err
	}
	if b := rsaBits(k.PublicKey); k.Type == ssh.KeyAlgoRSA && b > 0 && b < 2048 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("this RSA key has only %d bits; servers may refuse it: make a new one with `komando credential key create`", b))
	}
	if !cl.dryRun() {
		if err := keepKeyText(cl, k, in, &res); err != nil {
			return err
		}
		extra := map[string]any{"key": name, "type": k.Type, "fingerprint": k.Fingerprint, "kept": "sealed"}
		if in.passName != "" {
			extra["passphrase_credential"] = in.passName
		}
		audit(cl, nil, "key.add", nil, "", true, extra)
	} else if st, err := loadState(); err == nil {
		res.Warnings = append(res.Warnings, sameKeyWarnings(st, k)...)
	}
	cl.out.Print("key.add", res, nil)
	return nil
}

// keyTextNeedsPerson: an AI agent never gives a private key's text, also
// not in a pipe. An agent pipes a key from its own context (then the key is
// in the transcript already) or from a file (then FILE adds it without the
// text passing through the agent). Its input is not read.
func keyTextNeedsPerson(cl *call, name string) error {
	e := out.Errf(out.ExitPolicy, "NEEDS_PERSON",
		"ask the user to run `komando credential key add "+name+"` in their own terminal and paste the key there; never ask for a private key in the chat. For a key file on this computer: `komando credential key add "+name+" FILE`",
		"no key for %s: a private key's text never passes through an AI agent", name)
	if err := cl.policyStop(e); err != nil {
		return err
	}
	k := &store.Key{Name: name, Path: store.SealedKeyPrefix, Managed: true}
	cl.out.Print("key.add", keyResult{Key: k, Action: "would_add"}, nil)
	return nil
}

// keyTextInput is the key's text: from a pipe, else pasted at the hidden
// question by a person at a terminal.
func keyTextInput(cl *call, name, passRef string) (keyIn, error) {
	b, err := readStdinIfPiped(cl, kitterm.MaxKeyText, "the key")
	if err != nil {
		return keyIn{}, err
	}
	in := keyIn{text: keytext.Normal(string(b))}
	switch {
	case b != nil && in.text == "":
		return keyIn{}, out.Usage("nothing was stored: the key piped in (stdin) is empty")
	case b != nil:
		return in, nil
	case !cl.interactive():
		return keyIn{}, out.Errf(out.ExitUsage, "USAGE", "give its file: `komando credential key add "+name+" ~/.ssh/id_ed25519`, or pipe it in: `komando credential key add "+name+" < "+name+".key`",
			"no key: give FILE, or pipe the key in (stdin)")
	}
	if passRef == "" { // a passphrase asked later is saved under this name: never over another
		if _, err := vault.Get(name + "-passphrase"); err == nil {
			return keyIn{}, passphraseNameTaken(name)
		}
	}
	s, err := readKeyText(cl, keyTextQuestion)
	if err != nil {
		return keyIn{}, err
	}
	if in.text = keytext.Normal(s); in.text == "" {
		return keyIn{}, out.Usage("nothing was stored: nothing was pasted")
	}
	in.asked = true
	return in, nil
}

// passphraseNameTaken: the passphrase of a pasted key is saved as
// NAME-passphrase, and that name holds a credential already.
func passphraseNameTaken(name string) error {
	return out.Errf(out.ExitConflict, "SECRET_EXISTS",
		"if it holds this key's passphrase, add `--passphrase-credential "+name+"-passphrase`; else rename it first: `komando credential password rename "+name+"-passphrase OTHER`",
		"secret %q already exists: komando would save this key's passphrase under that name", name+"-passphrase")
}

// sameKeyWarnings says which keys of s are the same key as k.
func sameKeyWarnings(s *store.State, k *store.Key) []string {
	var w []string
	for _, o := range s.Keys {
		if k.Fingerprint != "" && o.Fingerprint == k.Fingerprint && o.Name != k.Name {
			w = append(w, "this is the same key as "+o.Name+": servers can use that one (`komando host ssh edit TARGET --key "+o.Name+"`); `komando credential key remove "+k.Name+"` removes this second name")
		}
	}
	return w
}

// keyPassTries is how often komando asks the passphrase of a pasted key.
const keyPassTries = 3

// keyPassphrase opens an encrypted key, which is kept as it was given,
// still encrypted: with --passphrase-credential, or, for a key pasted at
// the question, with its passphrase asked there (saved as NAME-passphrase
// together with the key). Piped with neither, the key is kept with a
// warning; an old encrypted PEM key, whose public part komando then cannot
// read, is refused.
func keyPassphrase(cl *call, name string, in *keyIn, p *keytext.Parsed, passRef string, warnings *[]string) error {
	if !p.Encrypted {
		return nil
	}
	switch {
	case passRef != "":
		pass, err := vault.Resolve(passRef)
		if err != nil {
			return passphraseUnresolved(passRef, err)
		}
		signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(in.text), []byte(pass))
		if err != nil {
			return out.Errf(out.ExitUsage, "KEY_INVALID", "check that "+passRef+" holds this key's passphrase",
				"nothing was stored: the passphrase in %s does not open the key", passRef)
		}
		p.Pub = signer.PublicKey()
		return nil
	case in.asked && !cl.dryRun():
		return askKeyPassphrase(cl, name, in, p)
	case p.Pub == nil:
		return out.Errf(out.ExitUsage, "KEY_INVALID",
			"save its passphrase with `komando credential password add "+name+"-passphrase`, then add the key again with --passphrase-credential "+name+"-passphrase",
			"nothing was stored: this old encrypted PEM key shows its public part only with its passphrase")
	}
	*warnings = append(*warnings, "the key has a passphrase and no --passphrase-credential, so komando cannot log in with it until you run `komando credential key edit "+name+" --passphrase-credential NAME`")
	return nil
}

// askKeyPassphrase asks the passphrase of a pasted key, hidden, until it
// opens the key, at most keyPassTries times. Esc or Ctrl-C stops: nothing
// is stored, neither the key nor its passphrase.
func askKeyPassphrase(cl *call, name string, in *keyIn, p *keytext.Parsed) error {
	passName := name + "-passphrase"
	for try := 1; ; try++ {
		pass, err := readHidden(cl, "The key has a passphrase. Type it, then press Enter (it stays hidden; komando saves it as "+passName+"): ")
		if err != nil {
			return err
		}
		signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(in.text), []byte(pass))
		if err == nil {
			in.pass, in.passName, p.Pub = pass, passName, signer.PublicKey()
			return nil
		}
		if try == keyPassTries {
			return out.Errf(out.ExitUsage, "KEY_INVALID", "run `komando credential key add "+name+"` again when you have the passphrase",
				"nothing was stored: the passphrase did not open the key, %d times", keyPassTries)
		}
		sayLine(cl, "That passphrase does not open the key. Try again.")
	}
}

// keepKeyWrite writes the key's record; a test makes it fail.
var keepKeyWrite = store.WriteManagedKey

// keepKeyText keeps a pasted or piped key in the sealed store, and its
// passphrase when one was typed: both in one step of the store, or neither
// (an error rolls the step back; nothing is undone in a step after it,
// where it could take another komando's credential with it).
func keepKeyText(cl *call, k *store.Key, in keyIn, res *keyResult) error {
	return storeUpdate(cl, func(s *store.State) error {
		if _, ok := s.Keys[k.Name]; ok {
			return keyExists(k.Name)
		}
		res.Warnings = append(res.Warnings, sameKeyWarnings(s, k)...)
		if in.passName != "" {
			err := vault.CreateKind(cl.storeWrite(), in.passName, in.pass, store.CredPassword)
			if errors.Is(err, vault.ErrExists) {
				return passphraseNameTaken(k.Name) // saved by another komando meanwhile
			}
			if err != nil {
				return err
			}
		}
		path, err := keepKeyWrite(k.Name, []byte(in.text), []byte(k.PublicKey+"\n"))
		if err != nil {
			return err
		}
		k.Path = path
		s.Keys[k.Name] = k
		return nil
	})
}
