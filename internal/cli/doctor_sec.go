package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// securityCheck is one line of `komando doctor` about security. A warning
// does not fail doctor; a failure does.
type securityCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Warning bool   `json:"warning,omitempty"`
	Detail  string `json:"detail"`
	// Fix is the one komando command that puts this right, as the words
	// to run (["komando", "database", "postgres", "edit", "db2", "--protected"]), when
	// there is exactly one, it asks nothing and needs nothing filled in,
	// and it is right whatever else is true. The detail says the same in
	// prose; a program reads Fix and never takes a command out of text.
	Fix []string `json:"fix,omitempty"`
}

// komandoFix is a check's Fix: komando and its words. The names in it come
// from the store or an imported file; a word that could be read as a flag
// (it starts with "-") or holds a character that is not printable makes
// it nil, so no fix is offered at all. The flags komando adds itself are
// passed as flag.
func komandoFix(words ...string) []string {
	for _, w := range words {
		if w == "" || strings.HasPrefix(w, "-") || strings.ContainsFunc(w, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) {
			return nil
		}
	}
	return append([]string{"komando"}, words...)
}

// withFlag is fix with flag added (nil stays nil).
func withFlag(fix []string, flag string) []string {
	if fix == nil {
		return nil
	}
	return append(fix, flag)
}

// fixText is a Fix as a person types it, for the detail: each word quoted
// where a shell needs it.
func fixText(fix []string) string {
	q := make([]string, len(fix))
	for i, w := range fix {
		q[i] = argQ(w)
	}
	return "`" + strings.Join(q, " ") + "`"
}

func securityChecks(cl *call, st *store.State) []securityCheck {
	var cs []securityCheck
	add := func(name string, ok, warn bool, detail string, fix ...string) {
		cs = append(cs, securityCheck{Name: "security:" + name, OK: ok || warn, Warning: warn && !ok, Detail: detail, Fix: fix})
	}

	// komando's folder and files: this user only (ASVS 14.1, CWE-276)
	platformChecks(cl, add)
	if loose := looseFiles(); len(loose) == 0 {
		add("permissions", true, false, store.Home()+" is private to you")
	} else {
		add("permissions", false, false, "others can read "+strings.Join(loose, ", ")+": run "+privateFix())
	}

	if s, err := vault.Check(); err != nil {
		add("vault", false, false, err.Error())
	} else if !s.NoVaultYet {
		if err := storeOpens(s); err != nil {
			// the readable settings row says nothing until the key opens
			// the store: it may have been changed
			add("vault", false, false, err.Error())
		} else {
			sealedStoreCheck(add, s)
			metaSealCheck(add)
			commonSecretsCheck(add)
		}
		oldCopyCheck(add)
		backupsCheck(cl, add)
	}
	vaultKeyChecks(add)
	vaultPassAgentCheck(cl, add)
	codeSignatureCheck(add)
	hostCAChecks(cl, st, add)

	if st.Settings.Audit {
		r, err := verifyAudit()
		switch {
		case err != nil:
			add("audit_chain", false, false, err.Error())
		case !r.OK:
			add("audit_chain", false, false, "the audit log was changed outside komando at line "+strconv.Itoa(r.FirstBroken)+" (komando audit check)")
		default:
			add("audit_chain", true, false, strconv.Itoa(r.Entries)+" entries, chain intact")
		}
	} else {
		add("audit", false, true, "the audit log is off: "+fixText(komandoFix("config", "set", "audit", "on")), komandoFix("config", "set", "audit", "on")...)
	}
	if st.Settings.HostKeyPolicy == "off" {
		add("host_keys", false, true, "server identity checks are off: "+fixText(komandoFix("config", "set", "host_key_policy", "accept-new")), komandoFix("config", "set", "host_key_policy", "accept-new")...)
	}
	bad := policy.Invalid(st.Settings.ExtraDenyPattern)
	for _, i := range slices.Sorted(maps.Keys(bad)) {
		add("deny_rule:"+policy.CustomID(st.Settings.ExtraDenyPattern[i]), false, false, bad[i])
	}
	for _, sw := range rulesOff(st) {
		add("rule_off:"+sw.Rule, false, true, "the rule "+sw.Rule+" is off on "+sw.where()+": komando no longer stops a command that "+sw.Stops+
			" ("+fixText(komandoFix("policy", "edit", sw.Rule, "--off=false"))+")", komandoFix("policy", "edit", sw.Rule, "--off=false")...)
	}
	for _, c := range st.SortedConns() {
		if why := plainConn(c); why != "" {
			add("conn:"+c.Name, false, true, why+" (OWASP ASVS 9.2.2)")
		}
	}
	for _, v := range st.SortedVpns() {
		if why := weakVpn(v); why != "" {
			add("vpn:"+v.Name, false, true, why)
		}
	}
	return cs
}

// weakVpn says why a VPN's login is weaker than it looks, or "".
func weakVpn(v *store.Vpn) string {
	var why []string
	if v.Kind == "ipsec" && v.LocalID != "" {
		// komando's built-in client and the OS's both use aggressive mode here
		why = append(why, "Cisco-style IPsec with a group name logs in with IKEv1 aggressive mode: anyone who sees the login can guess the group's pre-shared key offline, and with it pretend to be the server and collect your password; use IKEv2 (kind ikev2) if the server offers it")
	}
	if v.LegacyCrypto {
		why = append(why, "legacy crypto is allowed (3DES, DH groups 2 and 5, which a well-funded attacker can break); once the server offers AES and DH group 14: komando vpn "+v.Kind+" edit "+v.Name+" --legacy-crypto=false")
	}
	if v.AllowPAP {
		why = append(why, "weak PPP logins are allowed (PAP hands the server your password itself; CHAP-MD5 or no login do not prove it is the server); once it offers MS-CHAPv2: komando vpn "+v.Kind+" edit "+v.Name+" --allow-pap=false")
	}
	return strings.Join(why, "; ")
}

// sealedStoreCheck says how a sealed home's store is locked.
func sealedStoreCheck(add func(name string, ok, warn bool, detail string, fix ...string), s vault.Strength) {
	switch {
	case s.Mode == "keyfile":
		add("vault", false, true, "everything is sealed in "+store.StoreFile+", but its key is a file next to it (store.key): anyone with a copy of "+store.Home()+" (a backup) can open it. Move it into the OS keychain with `komando config vault keychain`, or use a passphrase of 15+ characters with `komando config vault passphrase`. Either way, a program that runs as your user, an AI agent too, can read the key or the passphrase")
	case s.Mode == "keychain":
		add("vault", true, false, "everything sealed in "+store.StoreFile+" (AES-256-GCM), the key in the OS keychain: a copy of this folder does not open it, but a program that runs as your user, an AI agent too, can read the key")
	case s.Mode == "passphrase" && vault.Passphrase() == "":
		add("vault", false, true, "the store has a passphrase, but KOMANDO_VAULT_PASS is not set here, so komando cannot open it")
	case s.ShortPass:
		add("vault", false, true, "KOMANDO_VAULT_PASS is shorter than 15 characters (NIST SP 800-63B); change it with `komando config vault passphrase`")
	default:
		add("vault", true, false, "everything sealed in "+store.StoreFile+" (AES-256-GCM), passphrase with scrypt N=2^17: a program that runs as your user, an AI agent too, can read the passphrase from the environment that holds KOMANDO_VAULT_PASS")
	}
}

// oldCopyCheck says whether an old copy of the store would be noticed.
func oldCopyCheck(add func(name string, ok, warn bool, detail string, fix ...string)) {
	have, kept, guarded, old, err := store.CopyState()
	switch {
	case err != nil && old:
		add("old_copy", false, false, "the keychain's change count for "+store.StoreFile+" cannot be read ("+err.Error()+"): someone may have changed it. If you restored the folder on purpose, run `komando doctor --accept-old-copy`")
	case err != nil:
		add("old_copy", false, true, err.Error())
	case !guarded:
		add("old_copy", false, true, "an old copy of "+store.StoreFile+" put back (from a backup, or by someone) would not be noticed: that needs the store's key in the OS keychain (`komando config vault keychain`)")
	case old && have == 0 && !storeFileThere():
		add("old_copy", false, false, store.StoreFile+" is missing, though the keychain remembers its change "+strconv.FormatUint(kept, 10)+": put it back from a backup, or run `komando doctor --accept-old-copy` to start an empty store on purpose")
	case old && kept == 0:
		add("old_copy", false, false, "the keychain has no change count for "+store.StoreFile+" though its key is there: it was removed. If you restored the folder on purpose, run `komando doctor --accept-old-copy`")
	case old:
		add("old_copy", false, false, fmt.Sprintf("%s is an older copy (change %d) than the keychain remembers (change %d). If you restored it on purpose, run `komando doctor --accept-old-copy`", store.StoreFile, have, kept))
	default:
		add("old_copy", true, false, "an old copy put back would be noticed (the keychain remembers change "+strconv.FormatUint(kept, 10)+")")
	}
}

// vaultPassAgentCheck: KOMANDO_VAULT_PASS taken from an AI agent's own
// environment is a passphrase the agent and every program it starts can
// read. A warning, as a key file beside the store is: a setting a person
// chose that weakens the vault while komando works. A passphrase a
// background komando got on stdin is not one.
func vaultPassAgentCheck(cl *call, add func(name string, ok, warn bool, detail string, fix ...string)) {
	if cl.isAgent() && vault.PassphraseFromEnv() {
		add("vault_pass_agent", false, true, "KOMANDO_VAULT_PASS is set in this AI agent's environment, where the agent and every program it starts can read it: set it only in a terminal no AI agent uses; the agent then asks the user to run the commands that need the vault")
	}
}

// vaultKeyChecks: KOMANDO_VAULT_PASS opens a passphrase vault (a changed
// one locks every secret away).
func vaultKeyChecks(add func(name string, ok, warn bool, detail string, fix ...string)) {
	if s, err := vault.Check(); err == nil && s.Mode == "passphrase" && vault.Passphrase() != "" {
		if err := vault.Opens(""); errors.Is(err, vault.ErrWrongKey) {
			add("vault_key", false, false, "KOMANDO_VAULT_PASS does not open the vault. If you changed it, run `komando config vault passphrase` in your terminal: it asks for the old passphrase and re-encrypts every secret under the new one")
		}
	}
}

// codesignTool is macOS's own codesign, never one found through PATH.
const codesignTool = "/usr/bin/codesign"

// selfCodesign runs codesign on this komando program and returns what it
// printed (on stderr) and how it ended; tests replace it.
var selfCodesign = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, codesignTool, "-dv", "--verbose=2", exe)
	c.WaitDelay = time.Second
	out, err := c.CombinedOutput()
	return string(out), err
}

// codeSignatureCheck says, on macOS, whether this komando program is signed
// with a Developer ID. Only such a program has an identity that lasts
// across updates, by which macOS and its keychain tell it apart from other
// programs of the same user. A passed line whatever codesign answers: the
// person who runs komando cannot change it. A warning when codesign gave no
// answer, since nothing was checked.
func codeSignatureCheck(add func(name string, ok, warn bool, detail string, fix ...string)) {
	if runtime.GOOS != "darwin" {
		return
	}
	detail, read := codeSignatureDetail(selfCodesign())
	add("code_signature", read, !read, detail)
}

// codeSignatureDetail is the doctor line for what codesign printed about
// this program (out) and how it ended (err), and whether codesign gave an
// answer.
func codeSignatureDetail(out string, err error) (string, bool) {
	devID, hardened, team := false, false, ""
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "Authority=Developer ID Application:"):
			devID = true
		case strings.HasPrefix(l, "TeamIdentifier="):
			if v := strings.TrimPrefix(l, "TeamIdentifier="); v != "not set" {
				team = v
			}
		case strings.HasPrefix(l, "CodeDirectory "):
			_, flags, _ := strings.Cut(l, " flags=")
			flags, _, _ = strings.Cut(flags, " ")
			hardened = strings.Contains(flags, "runtime")
		}
	}
	switch {
	case devID && team != "" && hardened:
		return "this komando program is signed with a Developer ID (team " + team + ") and runs with the hardened runtime", true
	case devID && team != "":
		return "this komando program is signed with a Developer ID (team " + team + "), without the hardened runtime", true
	case err == nil || strings.Contains(out, "not signed at all"):
		return "this komando program is not signed with a Developer ID, so macOS has no lasting way to tell it apart from other programs that run as your user", true
	}
	why := firstLine(strings.TrimSpace(out))
	if why == "" {
		why = err.Error()
	}
	return "macOS's codesign could not read this komando program's signature: " + why, false
}

// plainConn says why a conn's traffic may be readable or forged on the
// network, or "". Local addresses and conns reached through an SSH tunnel
// (--via) are left out.
func plainConn(c *store.Conn) string {
	t, err := driver.Parse(c.URL)
	if err != nil || t.Kind.File {
		return ""
	}
	if t.Kind.Name == "registry" && t.TLS == "skip-verify" {
		// flagged with --via too: the tunnel ends at the server on the
		// path, and the registry is often further away (a public address)
		return "encrypted, but the registry's certificate is not checked: store its CA with `komando credential token add NAME < ca.crt` and use ?ca=credential:NAME instead of ?tls=skip-verify"
	}
	if !overNetwork(c, t) {
		return ""
	}
	q := url.Values{}
	if u, err := url.Parse(c.URL); err == nil {
		q = u.Query()
	}
	// what to run to fix it: the same URL with verified TLS
	fix := func(why string) string {
		if u := verifiedTLSURL(c.URL, t.Kind.Name); u != "" {
			why += "; to fix it, if the server has TLS: " + entryCmd(entryWords(c), "edit", c.Name) + " --url '" + u + "', or reach it --via an SSH server"
		}
		return why
	}
	const notChecked = "encrypted, but the server's certificate is not checked: anyone on the network path can pretend to be the server and get the password"
	switch t.Kind.Name {
	case "postgres":
		switch q.Get("sslmode") {
		case "verify-full", "verify-ca":
			return ""
		case "require":
			return fix(notChecked)
		case "disable":
			return fix("travels unencrypted (sslmode=disable): anyone on the network path can read the password and the data")
		}
		// libpq's "prefer": TLS without a certificate check, and none at all when the other end says no
		return fix("may travel unencrypted (no sslmode): komando uses TLS when the server offers it, but does not check its certificate and goes on without TLS when told to, so anyone on the network path can read the data and get the password")
	case "mysql":
		switch strings.ToLower(t.TLS) {
		case "true":
			return ""
		case "skip-verify":
			return fix(notChecked)
		case "preferred":
			return fix("may travel unencrypted (tls=preferred): the certificate is not checked, and without TLS on the server the traffic is plain")
		}
		// MySQL 8 (caching_sha2_password) then encrypts the password with a
		// key it sends over the same plain connection
		return fix("travels unencrypted (no tls=true): anyone on the network path can read the data, and can swap the key the MySQL 8 login encrypts the password with, and so read the password")
	case "sqlserver":
		return sqlserverTLSRisk(q, t, fix, notChecked)
	case "oracle":
		// Oracle's native network encryption, when the server asks for
		// it, encrypts but does not prove who the server is
		return tlsFlagRisk(t, fix, notChecked, "travels without TLS (no tls=true): anyone on the network path can read the data, unless the server turns on Oracle's native encryption, and even then can pretend to be the server")
	case "clickhouse":
		return tlsFlagRisk(t, fix, notChecked, "travels as plain HTTP (no tls=true): anyone on the network path can read the password and the data")
	case "bigquery":
		if !t.Secure {
			return fix("travels as plain HTTP (an http:// endpoint): anyone on the network path can read the Google token and the data")
		}
	case "redis":
		if !t.Secure {
			return fix("travels unencrypted: anyone on the network path can read the password and the data")
		}
	case "memcached":
		if !t.Secure {
			return fix("travels unencrypted: anyone on the network path can read the password and the data")
		}
	case "kafka", "rabbitmq", "nats":
		if t.TLS == "skip-verify" {
			return fix(notChecked)
		}
		if !t.Secure {
			return fix("travels unencrypted: anyone on the network path can read the login and the messages")
		}
	case "ftp":
		return "travels unencrypted (passwords too): use ftps:// or sftp://"
	case "ftps":
		if q.Get("tls") == "skip-verify" {
			return "encrypted, but the server's certificate is not checked"
		}
	case "s3", "gcs", "azblob", "sqs", "pubsub":
		if !t.Secure {
			return "travels unencrypted: use an https endpoint"
		}
	case "smb":
		// signed always; encrypted only when the server is set up for it
		return "signed, but encrypted only if the server asks for it (SMB 3 encryption on the share or server): turn that on, or reach the share --via an SSH server or a VPN"
	case "registry":
		if q.Get("tls") == "false" {
			return "travels unencrypted: drop ?tls=false"
		}
	}
	return ""
}

// overNetwork reports whether c's traffic crosses a network komando does
// not protect: not through an SSH tunnel or VPN (--via), and not only to
// this computer. Every server the URL names counts (kafka:// and nats://
// list several), not just the first.
func overNetwork(c *store.Conn, t driver.Target) bool {
	if c.Via != "" {
		return false
	}
	for _, addr := range append([]string{t.Address}, t.Brokers...) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "localhost" && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback()) {
			return true
		}
	}
	return false
}

// verifiedTLSURL is raw with TLS whose certificate is checked: Postgres
// sslmode=verify-full, MySQL, Oracle and ClickHouse tls=true (ClickHouse
// on 8443), SQL Server encrypt=true, rediss://, memcacheds://, amqps://
// (on port 5671 when it was 5672), kafka tls=true, nats tls://. It
// is "" for other kinds, or a URL that does not parse. An option the URL
// did not have is added at the end; the rest stays as written.
func verifiedTLSURL(raw, kind string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	key, val := "", ""
	switch kind {
	case "postgres":
		key, val = "sslmode", "verify-full"
	case "mysql", "oracle":
		key, val = "tls", "true"
	case "sqlserver":
		return sqlserverVerifiedURL(u)
	case "clickhouse":
		return driver.ClickHouseVerified(raw)
	case "redis":
		u.Scheme = "rediss"
	case "memcached":
		u.Scheme = "memcacheds"
	case "kafka":
		key, val = "tls", "true"
	case "rabbitmq":
		u.Scheme = "amqps"
		if u.Port() == "5672" {
			u.Host = net.JoinHostPort(u.Hostname(), "5671")
		}
		q := u.Query()
		if q.Has("tls") || q.Has("insecure") {
			q.Del("tls")
			q.Del("insecure")
			u.RawQuery = q.Encode()
		}
	case "nats":
		u.Scheme = "tls"
		if q := u.Query(); q.Has("tls") || q.Has("insecure") {
			q.Del("tls")
			q.Del("insecure")
			u.RawQuery = q.Encode()
		}
	default:
		return ""
	}
	switch q := u.Query(); {
	case key == "":
	case !q.Has(key) && u.RawQuery == "":
		u.RawQuery = key + "=" + val
	case !q.Has(key):
		u.RawQuery += "&" + key + "=" + val
	default:
		q.Set(key, val)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// tlsFlagRisk is the risk of a conn whose TLS is the tls= option (Oracle,
// ClickHouse): none with tls=true, an unchecked certificate with
// tls=skip-verify, and plain otherwise.
func tlsFlagRisk(t driver.Target, fix func(string) string, notChecked, plain string) string {
	switch t.TLS {
	case "true":
		return ""
	case "skip-verify":
		return fix(notChecked)
	}
	return fix(plain)
}

// storeFileThere reports store.db in komando's folder.
func storeFileThere() bool {
	_, err := os.Stat(store.Path(store.StoreFile))
	return err == nil
}

// commonSecretsCheck names the vault secrets whose value is a common word
// (commonWord), never the values.
func commonSecretsCheck(add func(name string, ok, warn bool, detail string, fix ...string)) {
	// one read of the vault for every value, as the hide list does: a
	// read per credential made doctor take seconds with many (C1220)
	vals, err := vault.Values()
	if err != nil {
		return
	}
	var names []string
	for name, v := range vals {
		if commonWord(v) {
			names = append(names, name)
		}
	}
	slices.Sort(names) // in vault.List's order
	if len(names) > 0 {
		add("common_secrets", false, true, "secrets "+strings.Join(names, ", ")+": these values are common words: komando hides those words everywhere in its output, and they are easy to guess; use longer values or add digits or symbols (`komando credential password add NAME`)")
	}
}

// backupsCheck names each backup the store migration left, with its age
// (migration note M9), and removes the .partial file of a backup a
// stopped migration never finished: it was never a backup. A dry run
// removes nothing and says what doctor would remove.
func backupsCheck(cl *call, add func(name string, ok, warn bool, detail string, fix ...string)) {
	if cl.dryRun() {
		if parts, err := store.BackupParts(); err != nil {
			add("backups", false, true, "the backups could not be listed: "+err.Error())
		} else if len(parts) > 0 {
			add("backups", true, false, "would remove "+strconv.Itoa(len(parts))+" half-written backup file(s) a stopped store migration left; nothing was removed")
		}
	} else if gone, err := store.RemoveBackupParts(); err != nil {
		add("backups", false, true, "a half-written backup could not be removed: "+err.Error())
	} else if len(gone) > 0 {
		add("backups", true, false, "removed "+strconv.Itoa(len(gone))+" half-written backup file(s) a stopped store migration left")
	}
	bs, err := store.Backups()
	if err != nil {
		add("backups", false, true, "the backups could not be listed: "+err.Error())
		return
	}
	for _, b := range bs {
		days := int(time.Since(b.Modified).Hours() / 24)
		add("backups", false, true, b.Name+" ("+strconv.Itoa(days)+" days old) holds every secret as it was before komando moved its store to format 3, and opens only with komando "+store.LastFormat2Release+": remove it once this komando works for you")
	}
}
