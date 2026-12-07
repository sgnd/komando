package cli

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// doctor names the risk of a conn without verified TLS and the exact
// command that fixes it.
func TestPlainConnSaysHowToFix(t *testing.T) {
	for u, want := range map[string]string{
		"postgres://app@db.internal/app":                     "database postgres edit c --url 'postgres://app@db.internal/app?sslmode=verify-full'",
		"postgres://app@db.internal/app?sslmode=disable":     "sslmode=verify-full'",
		"postgres://app@db.internal/app?sslmode=require&x=1": "get the password",
		"mysql://app@db.internal/app":                        "database mysql edit c --url 'mysql://app@db.internal/app?tls=true'",
		"mysql://app@db.internal/app?tls=preferred":          "tls=preferred",
		"mysql://app@db.internal/app?tls=skip-verify":        "?tls=true'",
		"redis://default@cache.internal:6379/0":              "--url 'rediss://default@cache.internal:6379/0'",
		"memcached://cache.internal:11211":                   "--url 'memcacheds://cache.internal:11211'",
		"smb://alice@fs.corp.lan/team":                       "encrypted only if the server asks for it",
	} {
		if got := plainConn(&store.Conn{Name: "c", URL: u}); !strings.Contains(got, want) {
			t.Errorf("%s:\n got %q\nwant %q in it", u, got, want)
		}
	}
	for _, u := range []string{"mysql://app@db.internal/app?tls=preferred", "postgres://app@db.internal/app?sslmode=prefer"} {
		if !strings.Contains(plainConn(&store.Conn{Name: "c", URL: u}), "may travel unencrypted") {
			t.Errorf("%s may fall back to no TLS", u)
		}
	}
}

func TestVerifiedTLSURL(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://app@db:5432/app?sslmode=require&application_name=x": "postgres://app@db:5432/app?application_name=x&sslmode=verify-full",
		"mysql://app@db/app?tls=false":                                  "mysql://app@db/app?tls=true",
		"rediss://cache:6379/0":                                         "rediss://cache:6379/0",
		// an option the URL did not have goes at the end, the rest as written
		"postgres://app@db/app?ca=credential:pg-ca":          "postgres://app@db/app?ca=credential:pg-ca&sslmode=verify-full",
		"mysql://app@db/app?charset=utf8mb4&ca=credential:x": "mysql://app@db/app?charset=utf8mb4&ca=credential:x&tls=true",
	} {
		kind := map[string]string{"postgres": "postgres", "mysql": "mysql", "rediss": "redis"}[strings.SplitN(in, ":", 2)[0]]
		if got := verifiedTLSURL(in, kind); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if verifiedTLSURL("ftp://x@h/p?insecure=1", "ftp") != "" {
		t.Error("ftp has no verified-TLS form of the same URL")
	}
}

// Cisco-style IPsec with a group name uses aggressive mode: doctor says so.
func TestWeakVpn(t *testing.T) {
	if weakVpn(&store.Vpn{Kind: "ipsec", LocalID: "staff"}) == "" {
		t.Error("aggressive mode is not reported")
	}
	if w := weakVpn(&store.Vpn{Name: "old", Kind: "l2tp", LegacyCrypto: true, AllowPAP: true}); !strings.Contains(w, "--legacy-crypto=false") || !strings.Contains(w, "--allow-pap=false") {
		t.Errorf("the opt-ins are not reported: %q", w)
	}
	for _, v := range []*store.Vpn{{Kind: "ipsec"}, {Kind: "ikev2", LocalID: "me"}, {Kind: "l2tp"}} {
		if weakVpn(v) != "" {
			t.Errorf("%+v reported", v)
		}
	}
	setHome(t, t.TempDir())
	st := &store.State{Conns: map[string]*store.Conn{}, Hosts: map[string]*store.Host{}, Vpns: map[string]*store.Vpn{"office": {Name: "office", Kind: "ipsec", LocalID: "staff"}}}
	found := false
	for _, c := range securityChecks(tcl, st) {
		found = found || c.Name == "security:vpn:office" && c.Warning
	}
	if !found {
		t.Error("doctor does not list the VPN")
	}
}

// collect is an add function for one doctor check that keeps its lines.
func collect(cs *[]securityCheck) func(name string, ok, warn bool, detail string, fix ...string) {
	return func(name string, ok, warn bool, detail string, fix ...string) {
		*cs = append(*cs, securityCheck{Name: name, OK: ok, Warning: warn, Detail: detail, Fix: fix})
	}
}

// The vault line says what the seal does not keep out: a program that runs
// as the same user. The words the Mac app matches stay as they were.
func TestDoctorVaultLineNamesTheLimit(t *testing.T) {
	vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough"))
	for _, s := range []vault.Strength{{Mode: "keychain"}, {Mode: "keyfile"}, {Mode: "passphrase"}} {
		var cs []securityCheck
		sealedStoreCheck(tcl, collect(&cs), s)
		if len(cs) != 1 || !strings.Contains(cs[0].Detail, "a program that runs as your user, an AI agent too, can read") {
			t.Errorf("%s: %+v", s.Mode, cs)
		}
		if s.Mode == "keyfile" && (!strings.Contains(cs[0].Detail, "its key is a file next to it") || !strings.Contains(cs[0].Detail, "can read the key or the passphrase")) {
			t.Errorf("keyfile: %q", cs[0].Detail)
		}
	}
}

// KOMANDO_VAULT_PASS in an AI agent's environment is a passphrase the agent
// and every program it starts can read: doctor warns of it for an agent's
// call, never for a script's, nor for a passphrase komando got on stdin.
func TestDoctorVaultPassAgent(t *testing.T) {
	setHome(t, t.TempDir())
	t.Cleanup(func() { vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough")) })
	t.Setenv("KOMANDO_VAULT_PASS", "test-passphrase-long-enough")
	vault.Passphrase()
	var cs []securityCheck
	if vaultPassAgentCheck(tcl, collect(&cs)); len(cs) != 0 {
		t.Errorf("a script's own environment: %+v", cs)
	}
	asAgent(t, true, true)
	vaultPassAgentCheck(tcl, collect(&cs))
	if len(cs) != 1 || cs[0].Name != "vault_pass_agent" || cs[0].OK || !cs[0].Warning || cs[0].Fix != nil ||
		!strings.Contains(cs[0].Detail, "a terminal no AI agent uses") || strings.Contains(cs[0].Detail, "export") {
		t.Errorf("an agent's environment: %+v", cs)
	}
	found := false
	for _, c := range securityChecks(tcl, &store.State{}) {
		found = found || c.Name == "security:vault_pass_agent" && c.Warning
	}
	if !found {
		t.Error("doctor does not list it")
	}
	vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough"))
	cs = nil
	if vaultPassAgentCheck(tcl, collect(&cs)); len(cs) != 0 {
		t.Errorf("handed over on stdin: %+v", cs)
	}
}

// What macOS's codesign says about a komando program, in plain words.
func TestCodeSignatureDetail(t *testing.T) {
	const devID = "Identifier=com.example.tool\nFormat=Mach-O thin (arm64)\n" +
		"CodeDirectory v=20500 size=716414 flags=0x10000(runtime) hashes=22385+7 location=embedded\nSignature size=8974\n" +
		"Authority=Developer ID Application: Example Company (ABCDE12345)\nAuthority=Developer ID Certification Authority\n" +
		"Authority=Apple Root CA\nTeamIdentifier=ABCDE12345\nRuntime Version=27.0.0\n"
	for _, c := range []struct {
		out  string
		err  error
		want string
		read bool // codesign gave an answer (false: the line is a warning)
	}{
		{devID, nil, "is signed with a Developer ID (team ABCDE12345) and runs with the hardened runtime", true},
		{strings.Replace(devID, "flags=0x10000(runtime)", "flags=0x0(none)", 1), nil, "is signed with a Developer ID (team ABCDE12345), without the hardened runtime", true},
		// the release binaries of v0.21.0 and before
		{"Identifier=a.out\nFormat=Mach-O thin (arm64)\nCodeDirectory v=20400 size=716414 flags=0x20002(adhoc,linker-signed) hashes=22385+0 location=embedded\n" +
			"Signature=adhoc\nInfo.plist=not bound\nTeamIdentifier=not set\n", nil, "is not signed with a Developer ID, so macOS has no lasting way to tell it apart from other programs that run as your user", true},
		{"/usr/local/bin/komando: code object is not signed at all\n", errors.New("exit status 1"), "is not signed with a Developer ID", true},
		{"", errors.New("fork/exec /usr/bin/codesign: no such file or directory"), "could not read this komando program's signature", false},
	} {
		if got, read := codeSignatureDetail(c.out, c.err); !strings.Contains(got, c.want) || read != c.read {
			t.Errorf("%q:\n got %q, read %v\nwant %q in it, read %v", c.out, got, read, c.want, c.read)
		}
	}
}

// On macOS doctor says whether this program is signed with a Developer ID;
// elsewhere it has no such line.
func TestDoctorCodeSignatureLine(t *testing.T) {
	setHome(t, t.TempDir())
	var line *securityCheck
	for _, c := range securityChecks(tcl, &store.State{}) {
		if c.Name == "security:code_signature" {
			line = &c
		}
	}
	switch {
	case runtime.GOOS != "darwin" && line != nil:
		t.Errorf("not macOS: %+v", *line)
	case runtime.GOOS == "darwin" && (line == nil || !line.OK || line.Warning || !strings.Contains(line.Detail, "Developer ID")):
		t.Errorf("macOS: %+v", line)
	}
	if runtime.GOOS != "darwin" {
		return
	}
	// a check that could not run is worth a look, never a pass
	saved := selfCodesign
	t.Cleanup(func() { selfCodesign = saved })
	selfCodesign = func() (string, error) { return "", errors.New("signal: killed") }
	var cs []securityCheck
	codeSignatureCheck(collect(&cs))
	if len(cs) != 1 || cs[0].OK || !cs[0].Warning || !strings.Contains(cs[0].Detail, "could not read") {
		t.Errorf("codesign could not read it: %+v", cs)
	}
}
