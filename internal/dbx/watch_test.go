package dbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/sgnd/komando/internal/driver"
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

// SQL Server reports a handshake only when it encrypts the whole
// connection: without encrypt=true it encrypts the login alone.
func TestWatchSQLServer(t *testing.T) {
	ctx, _ := postquantum.WithSeen(context.Background())
	for url, watched := range map[string]bool{
		"sqlserver://sa@10.0.0.5/app":                false,
		"sqlserver://sa@10.0.0.5/app?encrypt=false":  false,
		"sqlserver://sa@10.0.0.5/app?encrypt=true":   true,
		"sqlserver://sa@10.0.0.5/app?encrypt=strict": true,
	} {
		tgt, err := driver.Parse(url)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := sqlserverConfig(url, tgt, "pw", "komando/test")
		if err != nil {
			t.Fatal(err)
		}
		watchSQLServer(ctx, &cfg)
		if got := cfg.TLSConfig != nil && cfg.TLSConfig.VerifyConnection != nil; got != watched {
			t.Errorf("%s: watched %v, want %v", url, got, watched)
		}
	}
}

// Under `komando test` the MySQL driver's connections are counted, also a
// direct one (dialled as the driver does it); a connection that never gets
// to TLS leaves the call unprotected. Outside `komando test` the driver
// dials on its own, as before.
func TestMySQLCountsDials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close() // no greeting: the driver never gets to TLS
		}
	}()
	if countDials(context.Background(), nil) != nil {
		t.Error("a direct dial is replaced outside komando test")
	}
	url := "mysql://app@" + ln.Addr().String() + "/app?tls=preferred"
	tgt, err := driver.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := postquantum.WithSeen(context.Background())
	db, err := openMySQL(ctx, url, tgt, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.PingContext(ctx)
	if !postquantum.Unprotected(ctx) {
		t.Error("the driver's connection was not counted")
	}
}
