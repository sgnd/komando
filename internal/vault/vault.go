// Package vault stores secrets (passwords, key passphrases, tokens) encrypted
// with AES-256-GCM, each bound to its name. The key is derived with scrypt
// from $KOMANDO_VAULT_PASS when set (N=2^17, r=8, p=1: the OWASP minimum),
// otherwise from the sealed store's key (sealed.go).
package vault

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sgnd/komando/internal/cloud"
	"github.com/sgnd/komando/internal/store"
)

// file is the vault's secrets, as read from the sealed store.
type file struct {
	Entries map[string]*entry
}

// PassphraseN is the scrypt cost for passphrase vaults (OWASP Password
// Storage Cheat Sheet: N=2^17, r=8, p=1). Tests lower it.
var PassphraseN = 1 << 17

type entry struct {
	Nonce     []byte    `json:"nonce"`
	Data      []byte    `json:"data"`
	UpdatedAt time.Time `json:"updated_at"`

	id   string // its record in the sealed store
	kind string // its credential's kind (store.CredPassword ...); empty for the approval seed
	// takeKind: a copy or a move onto a name that is stored: the value is
	// the source's, so its password or token kind replaces the old one
	takeKind bool
}

type Info struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
	Kind      string    `json:"-"` // the credential's kind: a key can hold a value too (C625)
}

var (
	passMu sync.Mutex
	pass   string
	// passFromEnv: pass came from this process's own environment, where
	// the program that started komando and every program it starts can
	// read it too (not from stdin: ReadPassStdin)
	passFromEnv bool
)

// Passphrase returns $KOMANDO_VAULT_PASS and removes it from this process's
// environment, so programs komando starts (kubectl, credential plugins,
// VPN clients, docker) never inherit it.
func Passphrase() string {
	passMu.Lock()
	defer passMu.Unlock()
	if p, ok := os.LookupEnv("KOMANDO_VAULT_PASS"); ok {
		pass, passFromEnv = p, true
		_ = os.Unsetenv("KOMANDO_VAULT_PASS")
	}
	return pass
}

// PassphraseFromEnv reports a passphrase taken from this process's
// environment (KOMANDO_VAULT_PASS), not one handed over on stdin.
func PassphraseFromEnv() bool {
	p := Passphrase()
	passMu.Lock()
	defer passMu.Unlock()
	return p != "" && passFromEnv
}

// UnlockVars are the variables, besides KOMANDO_VAULT_PASS, that unlock
// the secret stores komando reads (KeePass, Bitwarden, 1Password Connect,
// HashiCorp Vault / OpenBao).
var UnlockVars = []string{"KOMANDO_KDBX_PASSWORD", "KOMANDO_KDBX_KEYFILE", "KOMANDO_BW_PASSWORD",
	"KOMANDO_BW_CLIENT_SECRET", "OP_CONNECT_TOKEN", "VAULT_TOKEN", "BAO_TOKEN"}

// unlock holds the UnlockVars TakeUnlockEnv took (under passMu).
var unlock = map[string]string{}

func init() { cloud.UnlockEnv = unlockEnv }

// TakeUnlockEnv takes KOMANDO_VAULT_PASS and the UnlockVars out of this
// process's environment when komando starts, so no program it starts
// (ssh, kubectl, a VPN client, a dump tool, a background tunnel) inherits
// them: a long-running one would keep them readable by other programs of
// the user for hours. komando reads them from memory (cloud.UnlockEnv);
// its own background processes get them on stdin (PassOnStdin).
func TakeUnlockEnv() {
	Passphrase()
	passMu.Lock()
	defer passMu.Unlock()
	for _, n := range UnlockVars {
		if v, ok := os.LookupEnv(n); ok {
			unlock[n] = v
			_ = os.Unsetenv(n)
		}
	}
}

// StripUnlock is env (KEY=value lines) without KOMANDO_VAULT_PASS and the
// UnlockVars: the environment of a program a call starts. TakeUnlockEnv
// cleans only the process's own environment; an app hands each call an
// environment of its own, which may still hold them. It is never nil,
// also for no env: an exec.Cmd whose Env is nil inherits the process's
// whole environment, unlock values and all.
func StripUnlock(env []string) []string {
	kept := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name == "KOMANDO_VAULT_PASS" || slices.Contains(UnlockVars, name) {
			continue
		}
		kept = append(kept, kv)
	}
	return kept
}

// unlockEnv is cloud.UnlockEnv: the environment first (a variable set
// after the start), then what TakeUnlockEnv took.
func unlockEnv(name string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	passMu.Lock()
	defer passMu.Unlock()
	return unlock[name]
}

// SelfEnv is the environment for komando processes started by komando
// that need the vault: a command the menu runs. A background process that
// runs for long gets the passphrase on stdin instead (PassOnStdin): its
// environment stays readable by every program of the user for as long as
// it runs.
func SelfEnv() []string {
	env := os.Environ()
	if p := Passphrase(); p != "" {
		env = append(env, "KOMANDO_VAULT_PASS="+p)
	}
	passMu.Lock()
	defer passMu.Unlock()
	for _, n := range UnlockVars {
		if v, ok := unlock[n]; ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

// handoffMark starts what Handoff gives when there is more than the
// passphrase to hand over.
const handoffMark = "komando-unlock 1\n"

// Handoff is what a background komando process needs to open the secret
// stores: the passphrase alone, or with the UnlockVars TakeUnlockEnv took,
// handoffMark and one "NAME base64" line each. ReadPassStdin reads either.
func Handoff() string {
	p := Passphrase()
	passMu.Lock()
	defer passMu.Unlock()
	if len(unlock) == 0 {
		return p
	}
	var b strings.Builder
	b.WriteString(handoffMark + "KOMANDO_VAULT_PASS " + base64.StdEncoding.EncodeToString([]byte(p)) + "\n")
	for _, n := range UnlockVars {
		if v, ok := unlock[n]; ok {
			b.WriteString(n + " " + base64.StdEncoding.EncodeToString([]byte(v)) + "\n")
		}
	}
	return b.String()
}

// takeHandoff uses what Handoff gave (passMu is held).
func takeHandoff(s string) error {
	rest, ok := strings.CutPrefix(s, handoffMark)
	if !ok {
		pass, passFromEnv = s, false
		return nil
	}
	for _, line := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
		name, enc, _ := strings.Cut(line, " ")
		v, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return fmt.Errorf("reading the vault passphrase from stdin: %w", err)
		}
		switch {
		case name == "KOMANDO_VAULT_PASS":
			pass, passFromEnv = string(v), false
		case slices.Contains(UnlockVars, name):
			unlock[name] = string(v)
		}
	}
	return nil
}

// PassStdinFlag tells a komando process started with PassOnStdin to read
// the vault passphrase from stdin.
const PassStdinFlag = "--vault-pass-stdin"

// PassOnStdin readies c, a background komando process that needs the
// vault (`tunnel serve`, `vpn serve`): its environment is komando's own,
// without KOMANDO_VAULT_PASS, and the passphrase, when there is one, goes
// to it on stdin, with PassStdinFlag added to its arguments. It comes last:
// after what c.Stdin already holds (vpn serve's own lines), up to the end.
func PassOnStdin(c *exec.Cmd) {
	c.Env = os.Environ() // TakeUnlockEnv took KOMANDO_VAULT_PASS and the UnlockVars out of it
	if p := Handoff(); p != "" {
		var in io.Reader = strings.NewReader(p)
		if c.Stdin != nil {
			in = io.MultiReader(c.Stdin, in)
		}
		c.Stdin = in
		c.Args = append(c.Args, PassStdinFlag)
	}
}

// ReadPassStdin reads the passphrase PassOnStdin sends, up to the end of
// r, and uses it for the vault from now on.
func ReadPassStdin(r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return fmt.Errorf("reading the vault passphrase from stdin: %w", err)
	}
	passMu.Lock()
	defer passMu.Unlock()
	return takeHandoff(string(b))
}

func load() (*file, error) {
	if err := store.EnsureHome(); err != nil {
		return nil, err
	}
	return loadSealed()
}

// aead is the cipher of the vault's entries: a key made from the store's
// master key (sealed.go).
func (f *file) aead() (cipher.AEAD, error) { return sealedAEAD() }

// keyLen is the size of a random vault key.
const keyLen = 32

// change loads the vault, applies fn and writes what changed, in one write
// step of the store, so komando processes running at the same time
// (parallel agents) never drop each other's secrets. A preview (a dry
// run) cannot be made of a vault change: it stops with store.ErrDryRun.
func change(w store.Write, fn func(f *file) error) error {
	if err := w.Check(); err != nil {
		return err
	}
	if w == store.Preview() {
		return store.ErrDryRun
	}
	return changeSealed(fn)
}

// Strength describes the vault's protection for `komando doctor`: the mode,
// the scrypt cost and, for a passphrase, whether it is long enough (NIST SP
// 800-63B asks for 15 characters when it is the only factor).
type Strength struct {
	Mode       string `json:"mode"`
	ScryptN    int    `json:"scrypt_n"`
	ShortPass  bool   `json:"short_passphrase,omitempty"`
	OldKDF     bool   `json:"old_kdf,omitempty"`
	NoVaultYet bool   `json:"no_vault_yet,omitempty"`
}

// MinPassphrase is the shortest passphrase doctor accepts without a warning.
const MinPassphrase = 15

func Check() (Strength, error) { return sealedStrength() }

// Set stores value under name, replacing what is there. A name that is new
// becomes a token credential: use SetKind when the caller knows the kind.
func Set(w store.Write, name, value string) error { return put(w, name, value, "", false) }

// Create stores value under name only when name is free, else ErrExists.
// The check and the write are one write step of the store, so of several
// komando processes creating one name at once exactly one wins.
func Create(w store.Write, name, value string) error { return put(w, name, value, "", true) }

// SetKind is Set for a name that is new: its credential gets kind (store.CredPassword
// or store.CredToken). A name that is stored already keeps the kind it has.
func SetKind(w store.Write, name, value, kind string) error { return put(w, name, value, kind, false) }

// CreateKind is Create with the kind of SetKind.
func CreateKind(w store.Write, name, value, kind string) error {
	return put(w, name, value, kind, true)
}

func put(w store.Write, name, value, kind string, mustBeNew bool) error {
	return change(w, func(f *file) error {
		if _, ok := f.Entries[name]; ok && mustBeNew {
			return ErrExists
		}
		a, err := f.aead()
		if err != nil {
			return err
		}
		if err := f.checkKey(a); err != nil {
			return err
		}
		nonce := make([]byte, a.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		f.Entries[name] = &entry{Nonce: nonce, Data: a.Seal(nil, nonce, []byte(value), []byte(name)), UpdatedAt: time.Now().UTC(), kind: kind}
		return nil
	})
}

// checkKey: a opens the secrets already in the vault, so a mistyped
// KOMANDO_VAULT_PASS never seals a new one under a second key.
func (f *file) checkKey(a cipher.AEAD) error {
	for name, e := range f.Entries {
		if _, err := a.Open(nil, e.Nonce, e.Data, []byte(name)); err != nil {
			return fmt.Errorf("%w %q (wrong KOMANDO_VAULT_PASS or store.key?): nothing was saved", ErrDecrypt, name)
		}
		return nil // one is enough: every entry has the same key
	}
	return nil
}

var ErrNotFound = errors.New("secret not found")

// The vault cannot be opened: no passphrase given for a passphrase vault
// (ErrLocked), its key file is missing or broken (ErrKey), or a secret
// does not decrypt with the key or passphrase given (ErrDecrypt).
var (
	ErrLocked  = errors.New("the vault is locked with a passphrase; set KOMANDO_VAULT_PASS")
	ErrKey     = errors.New("the vault's key cannot be used")
	ErrDecrypt = errors.New("cannot decrypt secret")
)

func Get(name string) (string, error) {
	f, err := load()
	if err != nil {
		return "", err
	}
	e, ok := f.Entries[name]
	if !ok {
		return "", ErrNotFound
	}
	a, err := f.aead()
	if err != nil {
		return "", err
	}
	pt, err := a.Open(nil, e.Nonce, e.Data, []byte(name))
	if err != nil {
		return "", fmt.Errorf("%w %q (wrong KOMANDO_VAULT_PASS or store.key?)", ErrDecrypt, name)
	}
	return string(pt), nil
}

// Values is every value in the vault by name, from one read of the vault
// and one key: what a command's output hides (cli's vaultValues). A value
// that does not open is left out, as Get's error left it out of that list
// before; a vault that cannot be read is an error.
func Values() (map[string]string, error) {
	f, err := load()
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(f.Entries))
	if len(f.Entries) == 0 {
		return m, nil // no store yet: no key to make
	}
	a, err := f.aead()
	if err != nil {
		return nil, err
	}
	for name, e := range f.Entries {
		if pt, err := a.Open(nil, e.Nonce, e.Data, []byte(name)); err == nil {
			m[name] = string(pt)
		}
	}
	return m, nil
}

func Delete(w store.Write, name string) error {
	return change(w, func(f *file) error {
		if _, ok := f.Entries[name]; !ok {
			return ErrNotFound
		}
		delete(f.Entries, name)
		return nil
	})
}

// DeleteMany removes several secrets in one change of the vault: all of
// them, or none when one is missing (an error that matches ErrNotFound and
// ends with ": NAME").
func DeleteMany(w store.Write, names []string) error {
	return change(w, func(f *file) error {
		for _, n := range names {
			if _, ok := f.Entries[n]; !ok {
				return fmt.Errorf("%w: %s", ErrNotFound, n)
			}
		}
		for _, n := range names {
			delete(f.Entries, n)
		}
		return nil
	})
}

// ErrExists is returned by Create when the name is taken, and by Copy and
// Rename when the new name is taken and overwrite is false.
var ErrExists = errors.New("secret already exists")

// Copy stores the value of from under the name to as well. The value is
// decrypted and sealed again inside the vault (each value is bound to its
// name) and never leaves this package.
func Copy(w store.Write, from, to string, overwrite bool) error {
	return copyEntry(w, from, to, overwrite, false)
}

// Rename moves the value of from to the name to, in one change of the vault.
func Rename(w store.Write, from, to string, overwrite bool) error {
	return copyEntry(w, from, to, overwrite, true)
}

// copyKind is the kind a copy of a value takes: a password stays a password and
// a token a token; the value of an SSH key copies into a plain token.
func copyKind(k string) string {
	if k == store.CredPassword || k == store.CredToken {
		return k
	}
	return ""
}

func copyEntry(w store.Write, from, to string, overwrite, move bool) error {
	if from == to {
		return errors.New("the old and the new name are the same")
	}
	return change(w, func(f *file) error {
		if _, ok := f.Entries[from]; !ok {
			return ErrNotFound
		}
		if _, ok := f.Entries[to]; ok && !overwrite {
			return ErrExists
		}
		a, err := f.aead()
		if err != nil {
			return err
		}
		e := f.Entries[from]
		pt, err := a.Open(nil, e.Nonce, e.Data, []byte(from))
		if err != nil {
			return fmt.Errorf("%w %q (wrong KOMANDO_VAULT_PASS or store.key?)", ErrDecrypt, from)
		}
		defer clear(pt)
		nonce := make([]byte, a.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		// the value did not change, so neither does its UpdatedAt
		f.Entries[to] = &entry{Nonce: nonce, Data: a.Seal(nil, nonce, pt, []byte(to)), UpdatedAt: e.UpdatedAt, kind: copyKind(e.kind), takeKind: true}
		if move {
			delete(f.Entries, from)
		}
		return nil
	})
}

func List() ([]Info, error) {
	f, err := load()
	if err != nil {
		return nil, err
	}
	out := []Info{}
	for n, e := range f.Entries {
		out = append(out, Info{Name: n, UpdatedAt: e.UpdatedAt, Kind: e.kind})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Refs are the kinds of secret reference komando understands, with an
// example each, for help texts and errors.
var Refs = []string{
	"credential:NAME (komando's vault)",
	"env:VAR",
	"file:PATH",
	"op://VAULT/ITEM/FIELD (1Password Connect)",
	"bw://ITEM/FIELD (Bitwarden, Vaultwarden)",
	"kdbx:FILE#GROUP/ENTRY[#FIELD] (KeePass, KeePassXC)",
	"vault:PATH#FIELD (HashiCorp Vault or OpenBao, KV)",
	"aws-sm:NAME[#JSON_KEY] (AWS Secrets Manager)",
	"gcp-sm:NAME[@PROJECT] (Google Secret Manager)",
	"azure-kv:VAULT/NAME[#JSON_KEY] (Azure Key Vault)",
}

// ValidRef reports whether ref has a known form.
func ValidRef(ref string) bool {
	for _, p := range []string{"credential:", "env:", "file:", "op://", "bw://", "kdbx:", "vault:", "aws-sm:", "gcp-sm:", "azure-kv:"} {
		if strings.HasPrefix(ref, p) && len(ref) > len(p) {
			return true
		}
	}
	return false
}

// RefGuard, when set, is asked before Resolve reads a vault secret (kind
// "secret"), a file on this computer (kind "file") or an environment
// variable (kind "env") for a reference. komando's CLI sets it, so a
// reference, which komando sends to a server as a password, never reads a
// secret komando keeps for itself, and an AI agent cannot point one at
// secrets it must not have.
var RefGuard func(kind, name string) error

// OnResolve, when set, gets every value Resolve read. komando's CLI sets
// it to hide the value in its output: a value from env:, file:, op://, a
// cloud secret manager... is in no list komando keeps.
var OnResolve func(value string)

// RefHelp is the hint for an invalid reference.
func RefHelp() string { return "use one of: " + strings.Join(Refs, ", ") }

// Resolve turns a reference into a value:
//
//	credential:<name>        -> komando's vault
//	env:<VAR>            -> environment variable
//	file:<path>          -> file contents (trailing newline trimmed)
//	op://v/item/field    -> 1Password Connect (OP_CONNECT_HOST, OP_CONNECT_TOKEN)
//	bw://item/field      -> Bitwarden or Vaultwarden, decrypted here (KOMANDO_BW_*)
//	kdbx:file#group/entry[#field] -> a KeePass file (KOMANDO_KDBX_PASSWORD / KOMANDO_KDBX_KEYFILE)
//	vault:path#field     -> HashiCorp Vault / OpenBao KV (VAULT_ADDR and a token, as the CLI uses them)
//	aws-sm:name[#key]    -> AWS Secrets Manager (the usual AWS credentials; a JSON key when given)
//	gcp-sm:name[@project]-> Google Secret Manager, latest version (application-default credentials)
//	azure-kv:vault/name[/version][#key] -> Azure Key Vault (a service principal, the Azure CLI's token or a managed identity)
//
// komando talks to those services itself (internal/cloud); the login stays
// with the person and komando never stores the values.
func Resolve(ref string) (string, error) {
	v, err := resolve(ref)
	if err == nil && v != "" && OnResolve != nil {
		OnResolve(v)
	}
	return v, err
}

// Here says whether credential name has a value on this computer, where
// resolveCredential would find it: a value of its own in the vault, or
// the item of an outside store it names. It reads neither value from an
// outside store. A check of "is this secret here" uses it, not Get, which
// does not see a linked credential.
func Here(name string) (bool, error) {
	_, err := Get(name)
	if !errors.Is(err, ErrNotFound) {
		return err == nil, err
	}
	o, err := store.OutsideRefOf(name)
	return o != "", err
}

// resolveCredential is the value of credential name: the vault's, else
// the item of an outside store it names, read there through the guard of
// that kind of reference.
func resolveCredential(name string) (string, error) {
	if RefGuard != nil {
		if err := RefGuard("secret", name); err != nil {
			return "", err
		}
	}
	v, err := Get(name)
	if !errors.Is(err, ErrNotFound) {
		return v, err
	}
	o, oerr := store.OutsideRefOf(name)
	if oerr != nil {
		return "", oerr
	}
	if o == "" {
		return "", err
	}
	return resolve(o)
}

func resolve(ref string) (string, error) {
	if _, old := store.OldReference(ref); old {
		return "", store.OldRefError("the reference", ref)
	}
	switch {
	case ref == "":
		return "", nil
	case strings.HasPrefix(ref, "credential:"):
		return resolveCredential(strings.TrimPrefix(ref, "credential:"))
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		if RefGuard != nil {
			if err := RefGuard("env", name); err != nil {
				return "", err
			}
		}
		v, ok := os.LookupEnv(name)
		if !ok && slices.Contains(UnlockVars, name) {
			// TakeUnlockEnv took it out of the environment at the start
			passMu.Lock()
			v, ok = unlock[name]
			passMu.Unlock()
		}
		if !ok {
			return "", fmt.Errorf("environment variable %s not set", name)
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		p := strings.TrimPrefix(ref, "file:")
		if RefGuard != nil {
			if err := RefGuard("file", p); err != nil {
				return "", err
			}
		}
		b, err := os.ReadFile(p)
		return strings.TrimRight(string(b), "\r\n"), err
	case strings.HasPrefix(ref, "op://"):
		// only through 1Password Connect: the op CLI is closed source
		// (docs/design/code-layout.md)
		v, err := cloud.OnePassword(context.Background(), ref)
		if errors.Is(err, cloud.ErrNoConnect) {
			return "", fmt.Errorf("op:// needs 1Password Connect (set OP_CONNECT_HOST and OP_CONNECT_TOKEN); the op program is no longer used. Or use bw://, kdbx: or a credential saved in komando")
		}
		return v, err
	case strings.HasPrefix(ref, "bw://"):
		return cloud.Bitwarden(context.Background(), ref)
	case strings.HasPrefix(ref, "kdbx:"):
		return cloud.KeePass(strings.TrimPrefix(ref, "kdbx:"))
	case strings.HasPrefix(ref, "vault:"):
		path, field, ok := strings.Cut(strings.TrimPrefix(ref, "vault:"), "#")
		if !ok || field == "" {
			return "", fmt.Errorf("vault: references need #FIELD, for example vault:secret/shop#db_password")
		}
		return cloud.VaultKV(context.Background(), path, field)
	case strings.HasPrefix(ref, "aws-sm:"):
		name, key, _ := strings.Cut(strings.TrimPrefix(ref, "aws-sm:"), "#")
		v, err := cloud.AWSSecret(context.Background(), name)
		if errors.Is(err, cloud.ErrAWSLogin) {
			return "", fmt.Errorf("aws: %v (a person runs `komando login aws` once)", err)
		}
		if err != nil || key == "" {
			return v, err
		}
		return jsonKey(v, key)
	case strings.HasPrefix(ref, "gcp-sm:"):
		name, project, _ := strings.Cut(strings.TrimPrefix(ref, "gcp-sm:"), "@")
		v, err := cloud.GCPSecret(context.Background(), name, project)
		if errors.Is(err, cloud.ErrGCPLogin) {
			return "", fmt.Errorf("google cloud: %v (set GOOGLE_APPLICATION_CREDENTIALS to a key file, or run on Google Cloud)", err)
		}
		return v, err
	case strings.HasPrefix(ref, "azure-kv:"):
		path, key, _ := strings.Cut(strings.TrimPrefix(ref, "azure-kv:"), "#")
		v, err := cloud.AzureSecret(context.Background(), path)
		if errors.Is(err, cloud.ErrAzureLogin) {
			return "", fmt.Errorf("azure: %v (%s)", err, cloud.AzureLoginHint(cloud.KeyVaultResource(path)))
		}
		if err != nil || key == "" {
			return v, err
		}
		return jsonKey(v, key)
	}
	return "", fmt.Errorf("%q is not a secret reference (%s)", ref, RefHelp())
}

func firstLine(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return strings.SplitN(s, "\n", 2)[0]
}

func jsonKey(doc, key string) (string, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		return "", fmt.Errorf("the secret is not JSON, so #%s does not apply", key)
	}
	v, ok := m[key]
	if !ok {
		return "", fmt.Errorf("the secret has no key %q", key)
	}
	if s, ok := v.(string); ok {
		return s, nil
	}
	b, _ := json.Marshal(v)
	return string(b), nil
}
