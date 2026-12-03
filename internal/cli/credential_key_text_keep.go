package cli

import (
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// keyPassTries is how often komando asks the passphrase of a pasted key.
const keyPassTries = 3

// keyPassphrase opens an encrypted key, which is kept as it was given,
// still encrypted: with --passphrase-credential, or, for a key pasted at
// the question, with its passphrase asked there (saved as NAME-passphrase
// together with the key). Piped with neither, the key is kept with a
// warning; an old encrypted PEM key, whose public part komando then cannot
// read, is refused.
func keyPassphrase(cl *call, name string, in *keyIn, p *keyParsed, passRef string, warnings *[]string) error {
	if !p.encrypted {
		return nil
	}
	switch {
	case passRef != "":
		pass, err := vault.Resolve(passRef)
		if err != nil {
			return out.Errf(out.ExitNotFound, "SECRET_UNRESOLVED", "store it with `komando credential password add NAME` or fix --passphrase-credential", "passphrase reference %s: %v", passRef, err)
		}
		signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(in.text), []byte(pass))
		if err != nil {
			return out.Errf(out.ExitUsage, "KEY_INVALID", "check that "+passRef+" holds this key's passphrase",
				"nothing was stored: the passphrase in %s does not open the key", passRef)
		}
		p.pub = signer.PublicKey()
		return nil
	case in.asked && !cl.dryRun():
		return askKeyPassphrase(cl, name, in, p)
	case p.pub == nil:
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
func askKeyPassphrase(cl *call, name string, in *keyIn, p *keyParsed) error {
	passName := name + "-passphrase"
	for try := 1; ; try++ {
		pass, err := readHidden(cl, "The key has a passphrase. Type it, then press Enter (it stays hidden; komando saves it as "+passName+"): ")
		if err != nil {
			return err
		}
		signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(in.text), []byte(pass))
		if err == nil {
			in.pass, in.passName, p.pub = pass, passName, signer.PublicKey()
			return nil
		}
		if try == keyPassTries {
			return out.Errf(out.ExitUsage, "KEY_INVALID", "run `komando credential key add "+name+"` again when you have the passphrase",
				"nothing was stored: the passphrase did not open the key, %d times", keyPassTries)
		}
		sayLine(cl, "That passphrase does not open the key. Try again.")
	}
}

// keepKeyText keeps a pasted or piped key in the sealed store, and its
// passphrase when one was typed: both in one step, or neither.
func keepKeyText(cl *call, k *store.Key, in keyIn, res *keyResult) error {
	savedPass := false
	err := storeUpdate(cl, func(s *store.State) error {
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
			savedPass = true
		}
		path, err := store.WriteManagedKey(k.Name, []byte(in.text), []byte(k.PublicKey+"\n"))
		if err != nil {
			return err
		}
		k.Path = path
		s.Keys[k.Name] = k
		return nil
	})
	if err != nil { // the state was not saved: what was written goes again
		if k.Path != store.SealedKeyPrefix {
			_ = store.RemoveManagedKey(k)
			k.Path = store.SealedKeyPrefix
		}
		if savedPass {
			_ = vault.Delete(cl.storeWrite(), in.passName)
		}
	}
	return err
}
