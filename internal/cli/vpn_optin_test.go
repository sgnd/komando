package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// --legacy-crypto and --allow-pap weaken a VPN's login: turning one on
// needs a person's yes (an agent's --yes opens the window), turning it
// off does not, and only the kinds they apply to take them.
func TestVpnEditOptIns(t *testing.T) {
	invHome(t)
	saveSecrets(t, "kantor", "kantor-psk", "asa-group")
	mustRun(t, "vpn", "l2tp", "add", "kantor", "--server", "vpn.kantor.id", "--psk-credential", "kantor-psk", "--user", "budi", "--credential", "kantor")
	mustRun(t, "vpn", "ipsec", "add", "asa", "--server", "asa.client.com", "--id", "staff", "--psk-credential", "asa-group", "--user", "budi")
	vpn := func(name string) *store.Vpn {
		st, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		return st.Vpns[name]
	}
	if _, e := cliRun(t, "vpn", "l2tp", "edit", "kantor", "--legacy-crypto"); e == nil || e.Code != "SAFETY_SETTING" || !strings.Contains(e.Message, "3DES") {
		t.Fatalf("without --yes: %+v", e)
	}
	if v := vpn("kantor"); v.LegacyCrypto {
		t.Fatal("a refused change was saved")
	}
	d, e := cliRun(t, "--dry-run", "vpn", "l2tp", "edit", "kantor", "--allow-pap")
	if e != nil || !strings.Contains(fmt.Sprint(d["_meta"]), "SAFETY_SETTING") || vpn("kantor").AllowPAP {
		t.Errorf("--dry-run: %v %v", d, e)
	}
	mustRun(t, "vpn", "l2tp", "edit", "kantor", "--legacy-crypto", "--allow-pap", "--yes")
	if v := vpn("kantor"); !v.LegacyCrypto || !v.AllowPAP {
		t.Fatalf("with --yes: %+v", v)
	}
	mustRun(t, "vpn", "l2tp", "edit", "kantor", "--legacy-crypto=false", "--allow-pap=false") // safer: no yes needed
	if v := vpn("kantor"); v.LegacyCrypto || v.AllowPAP {
		t.Fatalf("turning them off: %+v", v)
	}
	if _, e := cliRun(t, "vpn", "ipsec", "edit", "asa", "--allow-pap", "--yes"); e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, "unknown flag: --allow-pap") {
		t.Errorf("--allow-pap on ipsec: %+v", e)
	}
	windows := asAgent(t, false, true)
	if _, e := cliRun(t, "vpn", "ipsec", "edit", "asa", "--legacy-crypto", "--yes"); e == nil || e.Code != "SAFETY_SETTING" || *windows != 1 || vpn("asa").LegacyCrypto {
		t.Errorf("an agent whose person says no: %+v, %d windows", e, *windows)
	}
}

// vpn add takes --legacy-crypto and --allow-pap the way vpn edit does:
// turning one on needs a person's yes, and only l2tp (both) and ipsec
// (--legacy-crypto) take them.
func TestVpnAddOptIns(t *testing.T) {
	invHome(t)
	saveSecrets(t, "old", "old-psk", "g")
	l2tp := []string{"vpn", "l2tp", "add", "old-office", "--server", "vpn.example.com", "--psk-credential", "old-psk", "--user", "alice", "--credential", "old"}
	saved := func() bool {
		st, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		return st.Vpns["old-office"] != nil
	}
	if _, e := cliRun(t, append(l2tp, "--legacy-crypto")...); e == nil || e.Code != "SAFETY_SETTING" || !strings.Contains(e.Message, "3DES") || saved() {
		t.Fatalf("without --yes: %+v", e)
	}
	d, e := cliRun(t, append([]string{"--dry-run"}, append(l2tp, "--allow-pap")...)...)
	if e != nil || !strings.Contains(fmt.Sprint(d["_meta"]), "SAFETY_SETTING") || saved() {
		t.Errorf("--dry-run: %v %v", d, e)
	}
	mustRun(t, append(l2tp, "--legacy-crypto", "--allow-pap", "--yes")...)
	st, _ := store.Load()
	if v := st.Vpns["old-office"]; v == nil || !v.LegacyCrypto || !v.AllowPAP {
		t.Fatalf("with --yes: %+v", v)
	}
	mustRun(t, append(l2tp, "--overwrite", "--legacy-crypto=false")...) // off: no yes needed
	for _, bad := range [][]string{
		{"vpn", "ipsec", "add", "asa", "--server", "asa.example.com", "--psk-credential", "g", "--allow-pap", "--yes"},
		{"vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice", "--legacy-crypto", "--yes"},
	} {
		if _, e := cliRun(t, bad...); e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, "unknown flag") {
			t.Errorf("%v: %+v", bad, e)
		}
	}
	windows := asAgent(t, false, true)
	if _, e := cliRun(t, "vpn", "ipsec", "add", "asa", "--server", "asa.example.com", "--psk-credential", "g", "--legacy-crypto", "--yes"); e == nil || e.Code != "SAFETY_SETTING" || *windows != 1 {
		t.Errorf("an agent whose person says no: %+v, %d windows", e, *windows)
	}
}

// testProfile is an OpenVPN profile komando's own client reads; it does
// not say how to check the server's certificate, so adding it warns.
const testProfile = `client
dev tun
proto udp
remote vpn.example.com 1194
remote vpn2.example.com 443 tcp
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`

// A VPN's login goes to its server on every connection. An AI agent that
// adds a VPN with a secret, env or file reference, or points one at a new
// server, needs a person's yes; the window names the references and the
// server. People and scripts are not asked.
func TestVpnSecretsNeedAPerson(t *testing.T) {
	secretHome(t)
	saveSecrets(t, "db-pass", "branch-psk", "github-token", "site-key", "other")
	profile := filepath.Join(t.TempDir(), "office.ovpn")
	if err := os.WriteFile(profile, []byte(testProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	// a person or a script: no window, and the profile's warning is shown
	d := mustRun(t, "vpn", "openvpn", "add", "office", "--config", profile, "--check", "10.8.0.1:22", "--user", "alice", "--credential", "db-pass")
	if w := fmt.Sprint(d["warnings"]); !strings.Contains(w, "does not say how to check the server's certificate") {
		t.Errorf("the profile's warning: %v", d)
	}
	wantCode(t, "RESERVED_SECRET", "vpn", "l2tp", "add", "x", "--server", "vpn.example.com", "--psk-credential", ""+approvalSecret, "--user", "alice")

	texts := windowText(t, true)
	add := []string{"vpn", "l2tp", "add", "branch", "--server", "vpn.example.com", "--psk-credential", "branch-psk", "--user", "alice", "--credential", "db-pass"}
	for _, args := range [][]string{
		add,
		{"vpn", "socks", "add", "lab", "--proxy-address", "proxy.example.com:1080", "--user", "alice", "--credential", "github-token"},
		{"vpn", "tailscale", "add", "tailnet", "--credential", "site-key"},
		{"vpn", "openvpn", "edit", "office", "--credential", "other"},
	} {
		if _, e := cliRun(t, args...); e == nil || e.Code != "SECRET_DESTINATION" {
			t.Fatalf("%v: want SECRET_DESTINATION, got %+v", args, e)
		}
	}
	if len(*texts) != 0 {
		t.Fatalf("no flag, no window: %q", *texts)
	}
	// no reference, or nothing new: nothing to ask
	mustRun(t, "vpn", "socks", "add", "lab", "--proxy-address", "127.0.0.1:1080")
	mustRun(t, "vpn", "openvpn", "edit", "office", "--notes", "head office", "--user", "bob")
	if len(*texts) != 0 {
		t.Fatalf("nothing new goes anywhere: %q", *texts)
	}

	if _, e := cliRun(t, append(add, "--yes")...); e != nil {
		t.Fatal(e)
	}
	if len(*texts) != 1 || !strings.Contains((*texts)[0], "credential:branch-psk, credential:db-pass to vpn.example.com (vpn branch)") {
		t.Fatalf("window: %q", *texts)
	}
	if _, e := cliRun(t, "vpn", "l2tp", "edit", "branch", "--server", "vpn.evil.example"); e == nil || e.Code != "SECRET_DESTINATION" {
		t.Errorf("a new server: %+v", e)
	}
	if _, e := cliRun(t, "vpn", "openvpn", "add", "office", "--config", profile, "--check", "10.8.0.1:22", "--user", "alice", "--credential", "db-pass", "--overwrite", "--yes"); e != nil {
		t.Fatal(e)
	}
	if w := (*texts)[len(*texts)-1]; !strings.Contains(w, "credential:db-pass to vpn.example.com:1194, vpn2.example.com:443 (vpn office)") {
		t.Errorf("an OpenVPN profile names its servers: %q", w)
	}

	// the person says no
	windowText(t, false)
	if _, e := cliRun(t, "vpn", "l2tp", "edit", "branch", "--server", "vpn.evil.example", "--yes"); e == nil || e.Code != "SECRET_DESTINATION" {
		t.Errorf("denied: %+v", e)
	}
	st, _ := store.Load()
	if st.Vpns["branch"].Server != "vpn.example.com" || st.Vpns["tailnet"] != nil {
		t.Error("a refused change was saved")
	}
}

// ovpnRemotes names every server of a profile, also those in <connection>
// blocks, and refuses what checkOVPN refuses.
func TestOvpnRemotes(t *testing.T) {
	got, err := ovpnRemotes("client\nremote b.example.com\n<connection>\nremote a.example.com 443 tcp\n</connection>\nremote b.example.com\n")
	if err != nil || got != "a.example.com:443, b.example.com" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := ovpnRemotes("client\nup /tmp/x.sh\n"); err == nil {
		t.Error("a line OpenVPN must not get was taken")
	}
}

// vpn edit --ca: an AI agent that swaps or clears the CA certificate an
// IKEv2 VPN checks its server with needs a person's yes, since another CA
// lets another server get the VPN's login. Setting the first one does not.
func TestVpnEditCANeedsAPerson(t *testing.T) {
	invHome(t)
	dir := t.TempDir()
	first := certPEM(t)
	ca := func(name, pem string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(pem), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	windows := asAgent(t, false, true)
	mustRun(t, "vpn", "ikev2", "edit", "cloud", "--ca", ca("first", first))
	for _, args := range [][]string{
		{"vpn", "ikev2", "edit", "cloud", "--ca", ca("other", certPEM(t))},
		{"vpn", "ikev2", "edit", "cloud", "--ca", ""},
	} {
		if _, e := cliRun(t, args...); e == nil || e.Code != "SAFETY_SETTING" {
			t.Errorf("%v: want SAFETY_SETTING, got %+v", args, e)
		}
	}
	if st, _ := store.Load(); st.Vpns["cloud"].CA != first {
		t.Errorf("a refused CA change was saved: %q", st.Vpns["cloud"].CA)
	}
	if *windows != 0 {
		t.Errorf("no --yes, no window: %d", *windows)
	}
}

// An OpenVPN profile with a user and no saved password is a VPN a person
// connects, as the docs say and the other kinds do: it is saved with mfa on.
// With a saved password it is not, unless --mfa is given.
func TestOpenVPNWithAUserAndNoPasswordIsSavedAsMFA(t *testing.T) {
	secretHome(t)
	saveSecrets(t, "db-pass")
	profile := filepath.Join(t.TempDir(), "office.ovpn")
	if err := os.WriteFile(profile, []byte(testProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	add := func(name string, extra ...string) {
		t.Helper()
		mustRun(t, append([]string{"vpn", "openvpn", "add", name, "--config", profile, "--check", "10.8.0.1:22", "--user", "alice"}, extra...)...)
	}
	add("typed")
	add("saved", "--credential", "db-pass")
	add("both", "--credential", "db-pass", "--mfa")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"typed": true, "saved": false, "both": true} {
		if v := st.Vpns[name]; v == nil || v.MFA != want {
			t.Errorf("%s: mfa %v, want %v", name, v != nil && v.MFA, want)
		}
	}
}
