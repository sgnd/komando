package cli

import (
	"fmt"
	"strings"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// keyFileWords is what komando says about a store whose key is the file
// store.key next to it: in the command that made such a store, and in
// doctor. A person is told the command that protects it; an AI agent, which
// never chooses the passphrase, is told to tell the person.
func keyFileWords(agent bool) string {
	s := "everything is sealed in " + store.StoreFile + ", but its key is a file next to it (store.key): anyone with a copy of " + store.Home() + " (a backup) can open it. "
	if agent {
		s += "Tell the person to run `komando config vault passphrase` (or `komando config vault keychain` where a keychain works) in their own terminal"
	} else {
		s += "Use a passphrase of 15+ characters with `komando config vault passphrase`, or move the key into the OS keychain with `komando config vault keychain` where one works"
	}
	return s + ". Either way, a program that runs as your user, an AI agent too, can read the key or the passphrase"
}

// newStorePassphrase is vault.NewStorePassphrase: before a new store's key
// goes into store.key because no keychain answered, a person at a terminal
// may choose a passphrase instead, also in a dry run, whose audit record
// makes the store too. Nobody else is asked (an AI agent, a script, CI,
// --yes): "" keeps the key file, as no does.
func newStorePassphrase() (string, error) {
	cl := soleCall()
	if cl == nil || !cl.interactive() || cl.yes() {
		return "", nil
	}
	fmt.Fprintln(cl.out.Err, "komando: no keychain answers here, so the new store's key would be the file")
	fmt.Fprintln(cl.out.Err, "  "+store.Path("store.key"))
	fmt.Fprintln(cl.out.Err, "With a passphrase instead, every script, cron job and CI run on this computer")
	fmt.Fprintln(cl.out.Err, "needs KOMANDO_VAULT_PASS set; no keeps the key file.")
	if a := strings.ToLower(ask(cl, "Protect the store with a passphrase? [y/N] ")); a != "y" && a != "yes" {
		return "", nil
	}
	p, err := askNewPassphrase(cl)
	if err != nil {
		return "", err
	}
	fmt.Fprintln(cl.out.Err, "komando: your passphrase protects the store. Set KOMANDO_VAULT_PASS in every")
	fmt.Fprintln(cl.out.Err, "shell that runs komando, in a terminal no AI agent uses, not in a shell profile.")
	return p, nil
}

// newKeyFileWarning is store.NewKeyFile: the running call that made a
// store with its key in store.key says so once.
func newKeyFileWarning() {
	for _, cl := range runningCalls() {
		cl.out.Warn(keyFileWords(cl.isAgent()))
	}
}

func init() {
	vault.NewStorePassphrase = newStorePassphrase
	store.NewKeyFile = newKeyFileWarning
}
