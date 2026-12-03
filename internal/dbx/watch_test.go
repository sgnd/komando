package dbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/sgnd/komando/internal/postquantum"
)

// mysqlTLS is the driver's own ?tls= table, written out so komando holds
// the config; with ?ca= every mode checks the certificate.
func TestMySQLTLS(t *testing.T) {
	pool := x509.NewCertPool()
	for _, c := range []struct {
		mode    string
		pool    *x509.CertPool
		none    bool
		skip    bool
		name    string
		problem bool
	}{
		{mode: "", none: true},
		{mode: "false", none: true},
		{mode: "true", name: "db.example.com"},
		{mode: "skip-verify", skip: true},
		{mode: "preferred", skip: true},
		{mode: "false", pool: pool, name: "db.example.com"},
		{mode: "skip-verify", pool: pool, name: "db.example.com"},
		{mode: "maybe", problem: true},
	} {
		tc, err := mysqlTLS(c.mode, c.pool, "db.example.com:3306")
		switch {
		case c.problem:
			if err == nil {
				t.Errorf("tls=%s: no error", c.mode)
			}
		case err != nil:
			t.Errorf("tls=%s: %v", c.mode, err)
		case c.none:
			if tc != nil {
				t.Errorf("tls=%s: a config %+v for a conn without TLS", c.mode, tc)
			}
		case tc == nil || tc.InsecureSkipVerify != c.skip || tc.ServerName != c.name || tc.RootCAs != c.pool || tc.MinVersion != tls.VersionTLS12:
			t.Errorf("tls=%s (ca %v): %+v", c.mode, c.pool != nil, tc)
		}
	}
}

// Every TLS attempt of a Postgres conn reports under `komando test`,
// the fallbacks too; an attempt without TLS stays without.
func TestWatchPostgres(t *testing.T) {
	cfg, err := parsePostgres("postgres://u@db.example.com/app?sslmode=prefer")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig == nil || len(cfg.Fallbacks) == 0 {
		t.Fatalf("sslmode=prefer: TLS %v, %d fallbacks", cfg.TLSConfig != nil, len(cfg.Fallbacks))
	}
	ctx, _ := postquantum.WithSeen(context.Background())
	watchPostgres(ctx, cfg)
	if cfg.TLSConfig.VerifyConnection == nil {
		t.Error("the first attempt does not report")
	}
	plain := 0
	for _, fb := range cfg.Fallbacks {
		switch {
		case fb.TLSConfig == nil:
			plain++
		case fb.TLSConfig.VerifyConnection == nil:
			t.Errorf("a TLS fallback to %s does not report", fb.Host)
		}
	}
	if plain == 0 {
		t.Error("sslmode=prefer lost its attempt without TLS")
	}
}
