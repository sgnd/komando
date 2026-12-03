package cloud

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/transport"
)

// An AI agent's HTTPS_PROXY and AWS_CA_BUNDLE must not reach the AWS SDK
// client: with both it read secret values, SSO tokens and temporary keys.
func TestAWSIgnoresAnAgentsProxyAndCA(t *testing.T) {
	t.Cleanup(transport.DistrustEnv())
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent-mitm-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	f := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	t.Setenv("AWS_CA_BUNDLE", f)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAXXXX")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "x")
	t.Setenv("AWS_REGION", "us-east-1")
	cfg, err := AWSConfig(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	tr := awsTransport(t, cfg.HTTPClient)
	req, _ := http.NewRequest("GET", "https://secretsmanager.us-east-1.amazonaws.com/", nil)
	p, _ := tr.Proxy(req)
	agentCA := false
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil {
		c, _ := x509.ParseCertificate(der)
		_, verr := c.Verify(x509.VerifyOptions{Roots: tr.TLSClientConfig.RootCAs})
		agentCA = verr == nil
	}
	t.Logf("proxy=%v agentCAtrusted=%v", p, agentCA)
	if p != nil || agentCA {
		t.Errorf("the AWS SDK client takes the agent's proxy/CA")
	}
}

// awsTransport is the *http.Transport under komando's AWS client.
func awsTransport(t *testing.T, c any) *http.Transport {
	t.Helper()
	hc, ok := c.(*http.Client)
	if !ok {
		t.Fatalf("the AWS client is %T, not komando's", c)
	}
	tr, ok := transport.HTTPTransport(hc.Transport)
	if !ok {
		t.Fatalf("the AWS client's transport is %T", hc.Transport)
	}
	return tr
}

// testCA writes a CA certificate for the test and returns it and its file.
func testCA(t *testing.T, name string) (*x509.Certificate, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	f := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, f
}

// A person's CA bundle still reaches the AWS client, which the SDK adds
// only to a client of its own type: komando's client is then made over
// that client's transport, with the redirect rule.
func TestAWSKeepsAPersonsCABundle(t *testing.T) {
	ca, f := testCA(t, "company-ca")
	t.Setenv("AWS_CA_BUNDLE", f)
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAXXXX")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "x")
	t.Setenv("AWS_REGION", "us-east-1")
	cfg, err := AWSConfig(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	tr := awsTransport(t, cfg.HTTPClient)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("the CA bundle was lost")
	}
	if _, err := ca.Verify(x509.VerifyOptions{Roots: tr.TLSClientConfig.RootCAs}); err != nil {
		t.Errorf("the CA bundle's certificate is not trusted: %v", err)
	}
	if hc := cfg.HTTPClient.(*http.Client); hc.CheckRedirect == nil {
		t.Error("no redirect rule")
	}
}
