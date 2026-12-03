package dbx

import (
	"context"
	"crypto/tls"
	"database/sql"

	"github.com/jackc/pgx/v5/stdlib"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/postquantum"
)

// KeptKeyExchange is the key exchange of the connection conn holds, for
// `komando test`, where the driver can lose a TLS attempt and go on
// without TLS: a TLS handshake seen on the way may not be the connection
// the login and the data use. ok false: this kind does not need it (its
// TLS is all or nothing) and the handshakes seen stand.
//
//   - Postgres (sslmode prefer and allow try with and without TLS): the
//     kept connection's own state, from pgx.
//   - MySQL (tls=preferred goes on without TLS when the server says it
//     has none): komando counts the driver's connections and the TLS
//     handshakes; with more connections than handshakes one had no TLS,
//     and the answer is no TLS. The server's own word (Ssl_version) is not
//     asked: it would come over the very connection in question.
func KeptKeyExchange(ctx context.Context, conn *sql.Conn, rawURL string, t driver.Target) (k *postquantum.KeyExchange, ok bool, err error) {
	switch {
	case t.Kind.Name == "postgres":
		err = conn.Raw(func(dc any) error {
			sc, isPgx := dc.(*stdlib.Conn)
			if !isPgx {
				return nil
			}
			ok = true
			tc, isTLS := sc.Conn().PgConn().Conn().(*tls.Conn)
			if !isTLS {
				k = postquantum.NoTLS(t.Address)
				return nil
			}
			// an earlier attempt without TLS (markPlainAttempts) wins
			k = postquantum.Kept(ctx, postquantum.FromTLS(tc.ConnectionState(), postgresChecked(rawURL, t)))
			return nil
		})
		return k, ok, err
	case t.Kind.Name == "mysql" && postquantum.Unprotected(ctx):
		return postquantum.NoTLS(t.Address), true, nil
	}
	return nil, false, nil
}

// postgresChecked says whether a Postgres conn checks the server's
// certificate: with ?ca= always (pinCA), otherwise as its sslmode says
// (verify-ca, verify-full, or require with sslrootcert; prefer, allow and
// require alone do not).
func postgresChecked(rawURL string, t driver.Target) bool {
	if t.CA != "" {
		return true
	}
	cfg, err := parsePostgres(rawURL)
	if err != nil {
		return false
	}
	if cfg.TLSConfig != nil {
		return postquantum.Checked(cfg.TLSConfig)
	}
	for _, fb := range cfg.Fallbacks {
		if fb.TLSConfig != nil {
			return postquantum.Checked(fb.TLSConfig)
		}
	}
	return false
}
