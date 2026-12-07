package cli

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// minRSABits: NIST SP 800-57 and current OpenSSH guidance; 2048-bit keys
// are being retired and 1024-bit ones are refused by modern servers.
const minRSABits = 3072

// keyResult is a key plus what the person should know about it.
type keyResult struct {
	*store.Key
	Action   string   `json:"action,omitempty"` // added | would_add | changed | would_change | unchanged
	Warnings []string `json:"warnings,omitempty"`
}

// checkKeyType validates a key type and size before anything is made.
func checkKeyType(typ string, bits int) error {
	switch typ {
	case "ed25519":
		if bits != 0 {
			return out.Errf(out.ExitUsage, "USAGE", "leave --bits out for ed25519 (its size is fixed)", "--bits does not apply to ed25519")
		}
	case "rsa":
		if bits != 0 && (bits < minRSABits || bits > 16384) {
			return out.Errf(out.ExitUsage, "USAGE", fmt.Sprintf("use --bits %d or more (4096 is the default), or ed25519", minRSABits),
				"RSA keys of %d bits are too weak or too large", bits)
		}
	case "ecdsa":
		if bits != 0 && bits != 256 && bits != 384 && bits != 521 {
			return out.Errf(out.ExitUsage, "USAGE", "ECDSA takes --bits 256, 384 or 521", "an ecdsa key has 256, 384 or 521 bits, not %d", bits)
		}
	default:
		return out.Errf(out.ExitUsage, "USAGE", "use ed25519 (the default), rsa or ecdsa", "komando does not make %q keys", typ)
	}
	return nil
}

// sshKeyType is the SSH type of the key newSigner makes for typ and bits.
func sshKeyType(typ string, bits int) string {
	switch typ {
	case "rsa":
		return ssh.KeyAlgoRSA
	case "ecdsa":
		return map[int]string{0: ssh.KeyAlgoECDSA256, 256: ssh.KeyAlgoECDSA256, 384: ssh.KeyAlgoECDSA384, 521: ssh.KeyAlgoECDSA521}[bits]
	}
	return ssh.KeyAlgoED25519
}

func newSigner(typ string, bits int) (crypto.Signer, error) {
	if err := checkKeyType(typ, bits); err != nil {
		return nil, err
	}
	switch typ {
	case "rsa":
		if bits == 0 {
			bits = 4096
		}
		return rsa.GenerateKey(rand.Reader, bits)
	case "ecdsa":
		curve := map[int]elliptic.Curve{0: elliptic.P256(), 256: elliptic.P256(), 384: elliptic.P384(), 521: elliptic.P521()}[bits]
		return ecdsa.GenerateKey(curve, rand.Reader)
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	return sk, err
}

const keyCreateLong = `Makes a key pair like ssh-keygen and adds it to komando's key list. The private
key is kept in komando's sealed store, never in a file. Put the public
part on servers with ` + "`komando credential key install`" + `. RSA keys need at least 3072
bits.`

func keyGenCmd() *cobra.Command {
	var typ, comment string
	var bits int
	c := &cobra.Command{
		Use:   "gen NAME",
		Short: "Make a new SSH key pair (ed25519 by default)",
		Long:  keyCreateLong,
		Example: `  komando credential key create deploy && komando credential key install deploy @web
  komando credential key create legacy --type rsa -b 4096 -C ops@example.com`,
		Args: cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := inventory.ValidName("key", name); err != nil {
				return err
			}
			typ = strings.ToLower(typ)
			if comment == "" {
				comment = "komando-" + name
			}
			if inventory.HasControl(comment) {
				return out.Errf(out.ExitUsage, "USAGE", "use one line of plain text, for example -C ops@example.com", "the key comment cannot hold line breaks or control characters")
			}
			if cl.dryRun() {
				if err := checkKeyType(typ, bits); err != nil {
					return err
				}
				st, err := loadState()
				if err != nil {
					return err
				}
				if _, ok := st.Keys[name]; ok {
					return keyExists(name)
				}
				if kind, ok := st.CredentialKind(name); ok {
					return store.CredentialNameTaken(kind)
				}
				// where and what the real run makes, without making a key
				k := &store.Key{Name: name, Path: store.SealedKeyPrefix, Type: sshKeyType(typ, bits), Managed: true}
				cl.out.Print("key.gen", keyResult{Key: k, Action: "would_add"}, nil)
				return nil
			}
			sk, err := newSigner(typ, bits)
			if err != nil {
				return err
			}
			block, err := ssh.MarshalPrivateKey(sk, comment)
			if err != nil {
				return err
			}
			pub, err := ssh.NewPublicKey(sk.Public())
			if err != nil {
				return err
			}
			var k *store.Key
			err = storeUpdate(cl, func(s *store.State) error {
				if _, ok := s.Keys[name]; ok {
					return keyExists(name)
				}
				// before the key is kept: a refusal after it would leave its
				// private part in a record nothing points at
				if kind, ok := s.CredentialKind(name); ok {
					return store.CredentialNameTaken(kind)
				}
				pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
				// the key is a store record, and its path says so
				kept, err := store.WriteManagedKey(name, pem.EncodeToMemory(block), []byte(pubLine+"\n"))
				if err != nil {
					return err
				}
				k = &store.Key{Name: name, Path: kept, Type: pub.Type(), PublicKey: pubLine, Fingerprint: ssh.FingerprintSHA256(pub), Managed: true, CreatedAt: time.Now().UTC()}
				s.Keys[name] = k
				return nil
			})
			if err != nil {
				return err
			}
			audit(cl, nil, "key.gen", nil, "", true, map[string]any{"key": name, "type": k.Type, "fingerprint": k.Fingerprint})
			cl.out.Print("key.gen", keyResult{Key: k, Action: "added"}, nil)
			return nil
		}),
	}
	c.Flags().StringVar(&typ, "type", "ed25519", "ed25519 | rsa | ecdsa")
	c.Flags().IntVarP(&bits, "bits", "b", 0, "key size: RSA 3072-16384 (default 4096), ECDSA 256|384|521")
	c.Flags().StringVarP(&comment, "comment", "C", "", "public key comment (default komando-NAME)")
	return c
}

func keyExists(name string) error {
	return out.Errf(out.ExitConflict, "KEY_EXISTS", "choose another name, or `komando credential key remove "+name+"` first", "key %q already exists", name)
}

// isPublicKey reports whether b is a public key (a .pub file).
func isPublicKey(b []byte) bool {
	_, _, _, _, err := ssh.ParseAuthorizedKey(b)
	return err == nil
}

func keyAddCmd() *cobra.Command {
	var passRef, cert string
	c := &cobra.Command{
		Use:   "add NAME [FILE]",
		Short: "Add a private key you already have: its file, or its text",
		Long:  keyAddLong,
		Example: `  komando credential key add personal ~/.ssh/id_ed25519
  komando credential key add corp ~/.ssh/id_corp --cert ~/.ssh/corp-ca/id_corp-cert.pub
  komando credential password add id-pass && komando credential key add work ~/.ssh/id_work --passphrase-credential id-pass
  komando credential key add deploy      # paste the key at the hidden question
  komando credential key add deploy < deploy.key`,
		Args: cobra.RangeArgs(1, 2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if err := inventory.ValidName("key", args[0]); err != nil {
				return err
			}
			if err := checkPassphraseRef(passRef); err != nil {
				return err
			}
			if len(args) == 1 { // the key itself, kept in the sealed store
				return keyAddText(cl, args[0], passRef, cert)
			}
			p, _ := filepath.Abs(inventory.ExpandHome(args[1]))
			b, err := os.ReadFile(p)
			if err != nil {
				return out.Errf(out.ExitNotFound, "FILE_NOT_FOUND", "give the path of a private key file, for example ~/.ssh/id_ed25519", "%s: %v", p, errText(err))
			}
			if isPublicKey(b) {
				return out.Errf(out.ExitUsage, "KEY_INVALID", "this is a public key; pass the private key file: "+strings.TrimSuffix(args[1], ".pub"),
					"%s is a public key", p)
			}
			res := keyResult{Key: &store.Key{Name: args[0], Path: p, PassphraseRef: passRef, CreatedAt: time.Now().UTC()}, Action: addVerb(cl, false)}
			k := res.Key
			signer, err := ssh.ParsePrivateKey(b)
			var pme *ssh.PassphraseMissingError
			if errors.As(err, &pme) && passRef != "" {
				pass, perr := vault.Resolve(passRef)
				if perr != nil {
					return passphraseUnresolved(passRef, perr)
				}
				if signer, err = ssh.ParsePrivateKeyWithPassphrase(b, []byte(pass)); err != nil {
					return out.Errf(out.ExitUsage, "KEY_INVALID", "check that "+passRef+" holds this key's passphrase", "cannot open %s: %v", p, err)
				}
			}
			switch {
			case err == nil:
				pub := signer.PublicKey()
				k.Type, k.Fingerprint = pub.Type(), ssh.FingerprintSHA256(pub)
				k.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
			case errors.As(err, &pme):
				res.Warnings = append(res.Warnings, "the key has a passphrase and no --passphrase-credential, so komando cannot log in with it until you run `komando credential key edit "+k.Name+" --passphrase-credential NAME`")
				if pb, e := os.ReadFile(p + ".pub"); e == nil {
					if pub, comment, _, _, e := ssh.ParseAuthorizedKey(pb); e == nil {
						k.Type, k.Fingerprint = pub.Type(), ssh.FingerprintSHA256(pub)
						k.PublicKey = cleanPubLine(pub, comment)
					}
				} else {
					res.Warnings = append(res.Warnings, "no "+filepath.Base(p)+".pub next to it, so the public key is unknown (needed by credential key install)")
				}
			case skPublic(p) != nil:
				// a FIDO2 key: komando signs with it through ssh-agent
				pub := skPublic(p)
				k.Type, k.Fingerprint = pub.Type(), ssh.FingerprintSHA256(pub)
				k.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
				res.Warnings = append(res.Warnings, "a security key (FIDO2): komando logs in with it through ssh-agent; load it with `ssh-add "+p+"` (touch the key when it blinks)")
			default:
				return out.Errf(out.ExitUsage, "KEY_INVALID", "give an OpenSSH or PEM private key file", "cannot parse %s: %v", p, err)
			}
			if err := keyCert(k, cert, p, &res.Warnings); err != nil {
				return err
			}
			if k.Type == ssh.KeyAlgoRSA && rsaBits(k.PublicKey) > 0 && rsaBits(k.PublicKey) < 2048 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("this RSA key has only %d bits; servers may refuse it: make a new one with `komando credential key create`", rsaBits(k.PublicKey)))
			}
			err = storeUpdate(cl, func(s *store.State) error {
				if _, ok := s.Keys[k.Name]; ok {
					return keyExists(k.Name)
				}
				res.Warnings = append(res.Warnings, sameKeyWarnings(s, k)...)
				s.Keys[k.Name] = k
				return nil
			})
			if err != nil {
				return err
			}
			audit(cl, nil, "key.add", nil, "", true, map[string]any{"key": k.Name, "path": k.Path, "fingerprint": k.Fingerprint})
			cl.out.Print("key.add", res, nil)
			return nil
		}),
	}
	c.Flags().StringVar(&passRef, "passphrase-ref", "", "passphrase reference for encrypted keys: credential:NAME")
	c.Flags().StringVar(&cert, "cert", "", "an OpenSSH user certificate for the key (default: FILE-cert.pub next to it, if there)")
	return c
}

// passphraseUnresolved: the passphrase credential of a key cannot be read.
func passphraseUnresolved(ref string, err error) error {
	return out.Errf(out.ExitNotFound, "SECRET_UNRESOLVED", "store it with `komando credential password add NAME` or fix --passphrase-credential", "passphrase reference %s: %v", ref, err)
}

// keyCert checks the user certificate key add or key edit names (cert) and
// keeps its path in k; without one it notes a FILE-cert.pub next to the
// key file (keyFile), which logins use as ssh does.
func keyCert(k *store.Key, cert, keyFile string, warnings *[]string) error {
	var pub ssh.PublicKey
	if k.PublicKey != "" {
		pub, _, _, _, _ = ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	}
	path := cert
	if path == "" {
		if keyFile == "" {
			return nil
		}
		path = keyFile + "-cert.pub"
		if _, err := os.Stat(path); err != nil {
			return nil
		}
	} else if e := keyTextAsPath(path); e != nil {
		return e
	}
	path, _ = filepath.Abs(inventory.ExpandHome(path))
	b, err := os.ReadFile(path)
	if err != nil {
		return out.Errf(out.ExitNotFound, "FILE_NOT_FOUND", "give the path of the key's certificate, for example ~/.ssh/id_ed25519-cert.pub", "%s: %v", path, errText(err))
	}
	c, err := sshx.ParseUserCert(b, pub)
	if err != nil {
		return out.Errf(out.ExitUsage, "KEY_INVALID", "give the OpenSSH user certificate (KEY-cert.pub) that was signed for this key", "%s: %v", path, err)
	}
	if cert != "" {
		k.CertPath = path
	}
	if !sshx.CertCurrent(c, time.Now()) {
		*warnings = append(*warnings, "the certificate "+filepath.Base(path)+" is not valid now (valid "+certWindow(c)+"): logins use the key alone until it is renewed")
	}
	return nil
}

// certWindow is a certificate's valid time in words.
func certWindow(c *ssh.Certificate) string {
	from := time.Unix(int64(c.ValidAfter), 0).UTC().Format(time.RFC3339)
	if c.ValidBefore == ssh.CertTimeInfinity {
		return "from " + from + ", no end"
	}
	return from + " to " + time.Unix(int64(c.ValidBefore), 0).UTC().Format(time.RFC3339)
}

// skPublic is the public key of the security key (FIDO2) whose key file
// is p, from p.pub next to it; nil when p is no security key.
func skPublic(p string) ssh.PublicKey {
	b, err := os.ReadFile(p + ".pub")
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil || !sshx.IsSecurityKey(pub) {
		return nil
	}
	return pub
}

// rsaBits is the size of an RSA public key line, or 0.
func rsaBits(line string) int {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return 0
	}
	if cp, ok := pub.(ssh.CryptoPublicKey); ok {
		if r, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok {
			return r.N.BitLen()
		}
	}
	return 0
}

// cleanPubLine is an authorized_keys line rebuilt from its parts, the
// comment without control characters, so it is always exactly one line.
func cleanPubLine(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	comment = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, comment)), " ")
	if comment != "" {
		line += " " + comment
	}
	return line
}

const keyEditLong = `Sets where komando finds the passphrase of an encrypted key. Store the
passphrase with ` + "`komando credential password add NAME`" + ` first and pass
--passphrase-credential NAME; --unset passphrase-credential clears it.

--cert FILE gives the key an OpenSSH user certificate (for a key komando
made, or one kept away from the key file); --unset cert goes back to
FILE-cert.pub next to the key.`

func keyEditCmd() *cobra.Command {
	var passRef, cert string
	var unset []string
	c := &cobra.Command{
		Use:   "edit NAME",
		Short: "Change a key's passphrase reference or certificate",
		Long:  keyEditLong,
		Example: `  komando credential password add work-key-pass
  komando credential key edit work --passphrase-credential work-key-pass
  komando credential key edit work --unset passphrase-credential
  komando credential key edit deploy --cert ~/Downloads/deploy-cert.pub`,
		Args: cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			fl := cmd.Flags()
			for _, u := range unset {
				if u != "passphrase-ref" && u != "cert" {
					return out.Usage("--unset takes passphrase-credential or cert, not %q", u)
				}
			}
			unsetPass, unsetCert := slices.Contains(unset, "passphrase-ref"), slices.Contains(unset, "cert")
			switch {
			case unsetPass && fl.Changed("passphrase-ref"):
				return out.Usage("use --passphrase-credential or --unset passphrase-credential, not both")
			case unsetCert && fl.Changed("cert"):
				return out.Usage("use --cert or --unset cert, not both")
			case !fl.Changed("unset") && !fl.Changed("passphrase-ref") && !fl.Changed("cert"):
				return out.Errf(out.ExitUsage, "USAGE", "for example komando credential key edit "+args[0]+" --passphrase-credential NAME", "nothing to change")
			}
			if err := checkPassphraseRef(passRef); err != nil {
				return err
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			cur, err := findKey(cl, st, args[0])
			if err != nil {
				return err
			}
			want := *cur
			if fl.Changed("passphrase-ref") || unsetPass {
				want.PassphraseRef = passRef
			}
			var warnings []string
			switch {
			case unsetCert:
				want.CertPath = ""
			case fl.Changed("cert"):
				if err := keyCert(&want, cert, "", &warnings); err != nil {
					return err
				}
			}
			warnings = append(warnings, missingSecretWarnings(want.PassphraseRef)...)
			res := keyResult{Key: &want, Action: "changed", Warnings: warnings}
			switch {
			case want.PassphraseRef == cur.PassphraseRef && want.CertPath == cur.CertPath:
				res.Action = "unchanged"
			case cl.dryRun():
				res.Action = "would_change"
			}
			if res.Action == "changed" {
				err := storeUpdate(cl, func(s *store.State) error {
					k, err := findKey(cl, s, args[0])
					if err != nil {
						return err
					}
					k.PassphraseRef, k.CertPath = want.PassphraseRef, want.CertPath
					res.Key = k
					return nil
				})
				if err != nil {
					return err
				}
				audit(cl, nil, "key.edit", nil, "", true, map[string]any{"key": cur.Name, "old_passphrase_ref": cur.PassphraseRef, "new_passphrase_ref": want.PassphraseRef,
					"old_cert": cur.CertPath, "new_cert": want.CertPath})
			}
			cl.out.Print("key.edit", res, nil)
			return nil
		}),
	}
	c.Flags().StringVar(&passRef, "passphrase-ref", "", "where the passphrase is: credential:NAME")
	c.Flags().StringVar(&cert, "cert", "", "an OpenSSH user certificate for the key")
	c.Flags().StringSliceVar(&unset, "unset", nil, "clear this setting: passphrase-ref, cert")
	return c
}

type sshKeyRow struct {
	*store.Key
	UsedBy []string `json:"used_by"`
}

type sshKeyList struct {
	Count int         `json:"count"`
	Keys  []sshKeyRow `json:"keys"`
}

func (l sshKeyList) Text() string {
	if len(l.Keys) == 0 {
		return term.NoneYet("SSH keys", "credential key create NAME", "or `komando credential key add NAME FILE`")
	}
	var rows [][]string
	for _, k := range l.Keys {
		rows = append(rows, []string{k.Name, strings.TrimPrefix(k.Type, "ssh-"), k.Fingerprint, strings.Join(k.UsedBy, ",")})
	}
	return textTable([]string{"NAME", "TYPE", "FINGERPRINT", "USED BY"}, rows)
}

func keyListCmd() *cobra.Command {
	var limit int
	c := &cobra.Command{
		Use:   "list",
		Short: "List keys and the servers that use them",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			st, err := loadState()
			if err != nil {
				return err
			}
			l := sshKeyList{Keys: []sshKeyRow{}}
			for _, k := range st.Keys {
				r := sshKeyRow{Key: k, UsedBy: []string{}}
				for _, h := range st.SortedHosts() {
					if h.Key == k.Name {
						r.UsedBy = append(r.UsedBy, h.Name)
					}
				}
				l.Keys = append(l.Keys, r)
			}
			sort.Slice(l.Keys, func(i, j int) bool { return l.Keys[i].Name < l.Keys[j].Name })
			l.Keys = cutRows(cl, l.Keys, limit)
			l.Count = len(l.Keys)
			cl.out.Print("key.list", l, nil)
			return nil
		}),
	}
	limitFlag(c, &limit, 0, "keys")
	return c
}

// keyShown is `credential key show`: the key, and with --reveal the private key of
// one komando keeps in its sealed store.
type keyShown struct {
	*store.Key
	PrivateKey string `json:"private_key,omitempty"`
}

const keyShowLong = `Shows a key's type, fingerprint and public part. A person at a terminal can
add --reveal to print the private key of a key komando made (it is kept in
komando's sealed store, with no file), for example to keep a copy in a
password manager; from a program without a terminal (the Komando Mac app),
komando first asks the person in its own window. A key added with ` + "`credential key add`" + `
is a file you have already: --reveal names its path. komando never gives an
AI agent a private key.`

func keyShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show NAME",
		Short: "Show a key's public part, or a person its private key",
		Long:  keyShowLong,
		Example: `  komando credential key show deploy
  komando credential key show deploy --reveal > deploy.key   # a person, at a terminal`,
		Args: cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			st, err := loadState()
			if err != nil {
				return err
			}
			k, err := findKey(cl, st, args[0])
			if err != nil {
				return err
			}
			res := keyShown{Key: k}
			if cl.reveal() {
				if !store.SealedKey(k) && !cl.isAgent() {
					cl.out.Warn("komando keeps only the path of " + k.Name + ": its private key is the file " + k.Path)
				} else if via, err := revealGate(cl, "key.show", "key", k.Name, "the private key of "+k.Name); err != nil {
					return err
				} else if via != "" {
					priv, err := store.ReadPrivateKey(k)
					if err != nil {
						return err
					}
					cl.out.NoRedact = true // the person asked for this key
					res.PrivateKey = string(priv)
					revealAudit(cl, "key.reveal", "key", k.Name, via)
				}
			}
			cl.out.Print("key.show", res, nil)
			return nil
		}),
	}
}

const keyRemoveLong = `Removes the key from komando's key list. --delete-file also deletes the private
key komando keeps for a key it made (credential key create), for good; a key file you
added stays on disk.`

func keyRmCmd() *cobra.Command {
	var deleteFile bool
	c := &cobra.Command{
		Use:   "rm NAME",
		Short: "Remove a key (from komando only)",
		Long:  keyRemoveLong,
		Args:  cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			res := map[string]any{"removed": args[0], "file_deleted": false}
			if deleteFile { // key files komando made have no copy: T3 (OD-7); asked before the state is locked
				if st, err := loadState(); err == nil {
					if k, err := findKey(cl, st, args[0]); err == nil && k.Managed && !keyInUse(st, k.Name) {
						if err := guardLocalDelete(cl, []string{k.Name}, "keys", "deletes the private key of "+k.Name+" for good"); err != nil {
							return err
						}
					}
				}
			}
			err := storeUpdate(cl, func(s *store.State) error {
				k, err := findKey(cl, s, args[0])
				if err != nil {
					return err
				}
				res["removed"] = k.Name
				var users []string // every server, so one edit frees the key
				for _, h := range s.SortedHosts() {
					if h.Key == k.Name {
						users = append(users, h.Name)
					}
				}
				if len(users) > 0 {
					hint := "give the server another key first: `komando host ssh edit " + strings.Join(users, " ") + " --key OTHER`"
					if len(users) == 1 {
						return out.Errf(out.ExitConflict, "KEY_IN_USE", hint, "server %s still uses this key", users[0])
					}
					return out.Errf(out.ExitConflict, "KEY_IN_USE", hint, "servers %s still use this key", term.JoinAnd(users))
				}
				switch {
				case deleteFile && !k.Managed:
					res["note"] = "komando did not create " + k.Path + ", so the file was left in place"
				case deleteFile && cl.dryRun():
					res["would_delete_file"] = k.Path
				case deleteFile:
					if err := store.RemoveManagedKey(k); err != nil {
						return out.Errf(out.ExitError, "DELETE_FAILED", "check the file's permissions", "cannot delete %s: %v", k.Path, err)
					}
					res["file_deleted"] = true
				}
				delete(s.Keys, k.Name)
				return nil
			})
			if err != nil {
				return err
			}
			name := res["removed"].(string)
			if cl.dryRun() { // a preview does not read as done
				res["would_remove"] = name
				delete(res, "removed")
			}
			audit(cl, nil, "key.rm", nil, "", true, map[string]any{"key": name, "file_deleted": res["file_deleted"]})
			say := changeSay(cl, "remove", "key "+name, "")
			if res["file_deleted"] == true {
				say += "\nits private key was deleted"
			} else if f, ok := res["would_delete_file"].(string); ok {
				say += "\nwould delete " + f
			}
			if n, ok := res["note"].(string); ok {
				say += "\nnote: " + n
			}
			cl.out.Print("key.rm", textAs{res, textBlob(say)}, nil)
			return nil
		}),
	}
	c.Flags().BoolVar(&deleteFile, "delete-file", false, "also delete the private key komando keeps (only keys komando made)")
	return c
}

// deployKey is what `credential key install` installs: a keychain key, or a .pub file.
func deployKey(cl *call, st *store.State, arg string) (name, line string, err error) {
	if k, ok := st.Keys[arg]; ok {
		if k.PublicKey == "" {
			return "", "", out.Errf(out.ExitUsage, "NO_PUBLIC_KEY", "place "+k.Path+".pub next to the key, then `komando credential key remove "+k.Name+"` and add it again", "komando does not have the public key of %s", k.Name)
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			return "", "", out.Errf(out.ExitUsage, "KEY_INVALID", "remove it with `komando credential key remove "+k.Name+"` and add it again", "the stored public key of %s is not valid: %v", k.Name, err)
		}
		return k.Name, cleanPubLine(pub, comment), nil
	}
	if b, rerr := os.ReadFile(inventory.ExpandHome(arg)); rerr == nil {
		pub, comment, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			return "", "", out.Errf(out.ExitUsage, "KEY_INVALID", "give a .pub file (the public key), not the private key", "%s is not a public key", arg)
		}
		return arg, cleanPubLine(pub, comment), nil
	}
	return "", "", notFoundSuggest(cl, "key", arg, slices.Sorted(maps.Keys(st.Keys))).WithHint("give a key name from `komando credential key list` or a .pub file")
}

const keyInstallLong = `Installs a public key on servers, like ssh-copy-id. NAME is a key in
komando's key list or a .pub file. komando logs in the way each server is set
up now (a password, for example) and appends the key to ~/.ssh/authorized_keys
unless it is already there. With --set-default the servers then log in with
this key.

With --public-key-file and --user (no NAME), a person installs a phone's key
for that user on one server, always behind the server's own komando gate
(restrict, ssh-gate --here; from= with --from-address).`

func keyDeployCmd() *cobra.Command {
	var setDefault bool
	var dev deviceKeyOpts
	c := &cobra.Command{
		Use:   "deploy NAME TARGET",
		Short: "Install a public key in ~/.ssh/authorized_keys (like ssh-copy-id)",
		Long:  keyInstallLong,
		Example: `  komando credential key create deploy && komando credential key install deploy @web --set-default
  komando credential key install ~/.ssh/id_ed25519.pub web1
  komando credential key install web1 --user anna --public-key-file anna-phone.pub --from-address 10.0.0.0/8`,
		Args: dev.args,
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if dev.file != "" {
				return deviceKeyInstall(cl, cmd, dev, args[0])
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			name, pubLine, err := deployKey(cl, st, args[0])
			if err != nil {
				return err
			}
			if setDefault && st.Keys[name] == nil {
				return out.Errf(out.ExitUsage, "USAGE", "add the private key first with `komando credential key add NAME FILE`, then deploy NAME", "--set-default needs a key in komando's key list, not a .pub file")
			}
			hosts, err := resolveTargets(cl, st, args[1])
			if err != nil {
				return err
			}
			if err := Guard(cl, st, hosts, "", true); err != nil {
				return err
			}
			fields := strings.Fields(pubLine)
			match := fields[0] + " " + fields[1]
			script := `umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && ` +
				`if grep -qF ` + sshx.Q(match) + ` ~/.ssh/authorized_keys; then echo present; else printf '%s\n' ` + sshx.Q(pubLine) + ` >> ~/.ssh/authorized_keys && echo added; fi`
			if cl.dryRun() {
				cl.out.Print("key.deploy", map[string]any{"hosts": hostNames(hosts), "would_run": script}, nil)
				return nil
			}
			res := fanout(cl, cmd.Context(), st, hosts, func(ctx context.Context, c *sshx.Client) (any, error) {
				o, code, err := sshx.Output(ctx, c, script, 30*time.Second)
				if err != nil {
					return nil, err
				}
				if code != 0 {
					return nil, out.Errf(out.ExitRemote, "DEPLOY_FAILED", "check that ~/.ssh is writable there: `komando host ssh exec TARGET --read-only -- 'stat ~/.ssh'`", "%s", o)
				}
				return o, nil
			})
			data := struct {
				Results []map[string]any `json:"results"`
				Summary fleetSummary     `json:"summary"`
			}{}
			worst := 0
			var okHosts []string
			for _, o := range res {
				r := map[string]any{"host": o.Host.Name}
				if o.Err != nil {
					e := toErr(o.Err)
					r["ok"], r["error"] = false, e
					worst = worse(worst, e.Exit)
					data.Summary.Failed++
					data.Summary.FailedHosts = append(data.Summary.FailedHosts, o.Host.Name)
				} else {
					r["ok"], r["status"] = true, o.Value
					data.Summary.OK++
					okHosts = append(okHosts, o.Host.Name)
				}
				data.Results = append(data.Results, r)
			}
			data.Summary.Total = len(res)
			if setDefault && len(okHosts) > 0 {
				_ = storeUpdate(cl, func(s *store.State) error {
					for _, n := range okHosts {
						if h, ok := s.Hosts[n]; ok {
							h.Key = name
						}
					}
					return nil
				})
			}
			audit(cl, st, "key.deploy", hostNames(hosts), "", data.Summary.Failed == 0, map[string]any{"key": name})
			return finish(cl, "key.deploy", data, data.Summary, worst, soleError(res))
		}),
	}
	c.Flags().BoolVar(&setDefault, "set-default", false, "servers that got the key log in with it from now on")
	dev.flags(c)
	return c
}

// keyInUse: a server logs in with key name (key rm refuses it then).
func keyInUse(st *store.State, name string) bool {
	for _, h := range st.Hosts {
		if h.Key == name {
			return true
		}
	}
	return false
}
