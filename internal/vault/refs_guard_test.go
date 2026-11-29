package vault

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// RefGuard is asked for each kind of reference on its own: a guard that
// refuses one kind stops that kind, and only that kind.
func TestResolveGuardPerKind(t *testing.T) {
	sealedVault(t)
	if err := Set(store.Save(), "db", "from-vault"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMANDO_GUARD_TEST", "from-env")
	f := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(f, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refs := []struct{ kind, ref, value string }{
		{"secret", "credential:db", "from-vault"},
		{"env", "env:KOMANDO_GUARD_TEST", "from-env"},
		{"file", "file:" + f, "from-file"},
	}
	saved := RefGuard
	t.Cleanup(func() { RefGuard = saved })
	refused := errors.New("refused by the guard")
	for _, no := range []string{"secret", "env", "file"} {
		RefGuard = func(kind, name string) error {
			if kind == no {
				return refused
			}
			return nil
		}
		for _, r := range refs {
			v, err := Resolve(r.ref)
			switch {
			case r.kind == no && (!errors.Is(err, refused) || v != ""):
				t.Errorf("a guard refusing %s, %s: %q %v", no, r.ref, v, err)
			case r.kind != no && (err != nil || v != r.value):
				t.Errorf("a guard refusing %s, %s: %q %v", no, r.ref, v, err)
			}
		}
	}
}

// OnResolve gets every value Resolve read, and nothing for an empty value
// or an error.
func TestResolveCallsOnResolve(t *testing.T) {
	sealedVault(t)
	t.Setenv("KOMANDO_RESOLVE_SET", "a value")
	t.Setenv("KOMANDO_RESOLVE_EMPTY", "")
	saved := OnResolve
	t.Cleanup(func() { OnResolve = saved })
	var got []string
	OnResolve = func(v string) { got = append(got, v) }
	for _, ref := range []string{"env:KOMANDO_RESOLVE_SET", "env:KOMANDO_RESOLVE_EMPTY", "env:KOMANDO_RESOLVE_UNSET"} {
		_, _ = Resolve(ref)
	}
	if len(got) != 1 || got[0] != "a value" {
		t.Fatalf("OnResolve got %q", got)
	}
}

// Resolve sends each reference to its own store, which answers with its
// own error when it is not set up; nothing here leaves this computer.
func TestResolveRefDispatch(t *testing.T) {
	sealedVault(t)
	dir := t.TempDir()
	for k, v := range map[string]string{
		"OP_CONNECT_HOST": "", "OP_CONNECT_TOKEN": "",
		"VAULT_TOKEN": "", "BAO_TOKEN": "",
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_REGION": "us-east-1", "AWS_PROFILE": "",
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "",
		"AWS_CONFIG_FILE": filepath.Join(dir, "aws-config"), "AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "aws-credentials"),
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "", "AWS_CONTAINER_CREDENTIALS_FULL_URI": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "",
		"GOOGLE_APPLICATION_CREDENTIALS": filepath.Join(dir, "gcp.json"),
	} {
		t.Setenv(k, v)
	}
	// a Google login that sends its token elsewhere: refused before any call
	if err := os.WriteFile(filepath.Join(dir, "gcp.json"), []byte(`{"type":"external_account","token_url":"https://token.example/v1/token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// a stand-in for AWS Secrets Manager on this computer
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		io.WriteString(w, `{"Name":"shop-db","SecretString":"{\"password\":\"pw-from-aws\"}"}`)
	}))
	t.Cleanup(aws.Close)
	awsUp := func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL", aws.URL)
		t.Setenv("AWS_ACCESS_KEY_ID", "AKIDFAKEFAKEFAKE")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "a-fake-secret-key")
	}
	for _, tc := range []struct {
		ref, prefix, has, value string
		setup                   func(t *testing.T)
	}{
		{ref: "", prefix: ""},
		{ref: "aws-sm:shop-db", value: `{"password":"pw-from-aws"}`, setup: awsUp},
		{ref: "aws-sm:shop-db#password", value: "pw-from-aws", setup: awsUp},
		{ref: "nope:x", prefix: `"nope:x" is not a secret reference (use one of: credential:NAME`},
		{ref: "op://Shop/db/password", prefix: "op:// needs 1Password Connect", has: "the op program is no longer used"},
		{ref: "op://Shop/db", prefix: "op:// references are op://VAULT/ITEM/FIELD", setup: func(t *testing.T) {
			t.Setenv("OP_CONNECT_HOST", "http://127.0.0.1:9")
			t.Setenv("OP_CONNECT_TOKEN", "a-fake-token")
		}},
		{ref: "bw://shop-db", prefix: "bw:// references are bw://ITEM/FIELD"},
		{ref: "kdbx:shop.kdbx", prefix: "kdbx: references are kdbx:FILE#GROUP/ENTRY"},
		{ref: "vault:secret/shop", prefix: "vault: references need #FIELD"},
		{ref: "vault:secret/shop#password", prefix: "vault: no token"},
		{ref: "aws-sm:shop-db", prefix: "aws: ", has: "komando login aws"},
		{ref: "gcp-sm:shop-db@shop", has: "not one of Google's token addresses"},
		{ref: "azure-kv:shop", prefix: "write azure-kv:VAULT/NAME"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			if tc.setup != nil {
				tc.setup(t)
			}
			v, err := Resolve(tc.ref)
			if tc.ref == "" || tc.value != "" {
				if v != tc.value || err != nil {
					t.Fatalf("got %q %v, want %q", v, err, tc.value)
				}
				return
			}
			if err == nil || v != "" || !strings.HasPrefix(err.Error(), tc.prefix) || !strings.Contains(err.Error(), tc.has) {
				t.Fatalf("got %q %v, want an error starting %q with %q", v, err, tc.prefix, tc.has)
			}
		})
	}
}
