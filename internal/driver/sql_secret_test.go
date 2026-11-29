package driver

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestHideSecrets(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		// PostgreSQL
		{"postgres", "ALTER ROLE app PASSWORD 'S3cret'", "ALTER ROLE app PASSWORD '[hidden]'"},
		{"postgres", "CREATE USER app WITH ENCRYPTED PASSWORD 'a''b' VALID UNTIL '2027-01-01'", "CREATE USER app WITH ENCRYPTED PASSWORD '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "alter role app\n  password\n'x'", "alter role app\n  password\n'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD $p$x'y$p$", "ALTER ROLE app PASSWORD $p$[hidden]$p$"},
		{"postgres", "ALTER ROLE app PASSWORD $$x$$; SELECT 1", "ALTER ROLE app PASSWORD $$[hidden]$$; SELECT 1"},
		{"postgres", "ALTER ROLE app PASSWORD E'xy'", "ALTER ROLE app PASSWORD E'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD U&'xy'", "ALTER ROLE app PASSWORD U&'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD /* new */ 'x'", "ALTER ROLE app PASSWORD /* new */ '[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD -- new\n'x'", "ALTER ROLE app PASSWORD -- new\n'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD 'a' || 'b'", "ALTER ROLE app PASSWORD '[hidden]' || '[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD NULL", "ALTER ROLE app PASSWORD NULL"},
		{"postgres", "UPDATE users SET password_hash = crypt('x', gen_salt('bf')) WHERE name = 'bob'", "UPDATE users SET password_hash = crypt('[hidden]', gen_salt('[hidden]')) WHERE name = 'bob'"},
		{"postgres", "INSERT INTO users (name, password) VALUES ('bob', 'x'), ('ann', md5('y'))", "INSERT INTO users (name, password) VALUES ('bob', '[hidden]'), ('ann', md5('[hidden]'))"},
		{"postgres", "SELECT set_config('app.token', 'x', false)", "SELECT set_config('app.token', '[hidden]', false)"},
		{"postgres", "CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password 'x')", "CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password '[hidden]')"},
		{"postgres", "SELECT password, token FROM users WHERE name = 'bob'", "SELECT password, token FROM users WHERE name = 'bob'"},
		{"postgres", "SELECT 1", "SELECT 1"},
		// MySQL and MariaDB
		{"mysql", "CREATE USER 'app'@'%' IDENTIFIED BY 'x'", "CREATE USER 'app'@'%' IDENTIFIED BY '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY 'x' REPLACE 'old'", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY '[hidden]' REPLACE '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED WITH mysql_native_password AS '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'", "CREATE USER app IDENTIFIED WITH mysql_native_password AS '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED BY \"x\"", "ALTER USER app IDENTIFIED BY \"[hidden]\""},
		{"mysql", "ALTER USER app IDENTIFIED BY RANDOM PASSWORD", "ALTER USER app IDENTIFIED BY RANDOM PASSWORD"},
		{"mysql", "SET PASSWORD FOR 'app'@'%' = 'x'", "SET PASSWORD FOR 'app'@'%' = '[hidden]'"},
		{"mysql", "SET PASSWORD = PASSWORD('x')", "SET PASSWORD = PASSWORD('[hidden]')"},
		{"mysql", "CREATE USER app IDENTIFIED/**/BY 'x'", "CREATE USER app IDENTIFIED/**/BY '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED BY _utf8mb4'x'", "CREATE USER app IDENTIFIED BY _utf8mb4'[hidden]'"},
		{"mysql", "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='x'", "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='[hidden]'"},
		{"mysql", "UPDATE api SET token = 'x' WHERE id = 1", "UPDATE api SET token = '[hidden]' WHERE id = 1"},
		// SQL Server
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = N'Pa''ss', CHECK_POLICY = ON", "CREATE LOGIN app WITH PASSWORD = N'[hidden]', CHECK_POLICY = ON"},
		{"sqlserver", "ALTER LOGIN app WITH PASSWORD = 'new' OLD_PASSWORD = 'old'", "ALTER LOGIN app WITH PASSWORD = '[hidden]' OLD_PASSWORD = '[hidden]'"},
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = 0x0200A1B2 HASHED", "CREATE LOGIN app WITH PASSWORD = [hidden] HASHED"},
		{"sqlserver", "CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = 'x'", "CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = '[hidden]'"},
		{"sqlserver", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x'", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = '[hidden]'"},
		// Oracle
		{"oracle", "CREATE USER app IDENTIFIED BY S3cret", "CREATE USER app IDENTIFIED BY [hidden]"},
		{"oracle", "ALTER USER app IDENTIFIED BY \"N3w\" REPLACE \"Old\"", "ALTER USER app IDENTIFIED BY \"[hidden]\" REPLACE \"[hidden]\""},
		{"oracle", "ALTER USER app IDENTIFIED BY new REPLACE old", "ALTER USER app IDENTIFIED BY [hidden] REPLACE [hidden]"},
		{"oracle", "ALTER USER app IDENTIFIED BY VALUES 'S:ABC'", "ALTER USER app IDENTIFIED BY VALUES '[hidden]'"},
		{"oracle", "ALTER USER app IDENTIFIED EXTERNALLY", "ALTER USER app IDENTIFIED EXTERNALLY"},
		// ClickHouse
		{"clickhouse", "CREATE USER app IDENTIFIED WITH sha256_password BY 'x'", "CREATE USER app IDENTIFIED WITH sha256_password BY '[hidden]'"},
		{"clickhouse", "CREATE USER app IDENTIFIED BY 'x'", "CREATE USER app IDENTIFIED BY '[hidden]'"},
		// Snowflake
		{"snowflake", "ALTER USER app SET PASSWORD = 'x'", "ALTER USER app SET PASSWORD = '[hidden]'"},
		{"snowflake", "ALTER USER app SET PASSWORD = $$x$$", "ALTER USER app SET PASSWORD = $$[hidden]$$"},
		// SQLite
		{"sqlite", "UPDATE t SET token = 'x'", "UPDATE t SET token = '[hidden]'"},
	} {
		got, err := HideSecrets(c.kind, c.in, "[hidden]")
		if err != nil || got != c.want {
			t.Errorf("%s %q:\n got %q (%v)\nwant %q", c.kind, c.in, got, err, c.want)
		}
	}
}

// What the window cannot hide for sure, it does not show: an error.
func TestHideSecretsRefuses(t *testing.T) {
	for _, c := range []struct{ kind, in string }{
		{"postgres", `ALTER ROLE app PASSWORD E'a\'b'`},                           // escapes depend on server settings
		{"mysql", `CREATE USER app IDENTIFIED BY 'a\'b'`},                         // the same
		{"postgres", "ALTER ROLE app PASSWORD 'x"},                                // not SQL komando reads
		{"postgres", "-- the password is 'x'\nSELECT 1"},                          // a comment is not hidden
		{"postgres", "/* token: x */ SELECT 1"},                                   // the same
		{"postgres", "DO $$ BEGIN EXECUTE 'ALTER ROLE a PASSWORD ''x'''; END $$"}, // inside quoted code
		{"postgres", "SELECT 'secret is \"x\"'"},
		{"postgres", `SELECT 'a\'; ALTER ROLE app PASSWORD '; DROP TABLE t; --'`},                                                           // a server that reads \' as a quote runs the DROP
		{"mysql", `SET PASSWORD = 'x'; SELECT 'C:\\temp'`},                                                                                  // a backslash anywhere: servers read it in different ways
		{"postgres", "SELECT 'password: x'"},                                                                                                // a key and its value that the window cannot tell apart
		{"mysql", "SET @token = 'DROP TABLE users'; PREPARE s FROM @token; EXECUTE s"},                                                      // the hidden text runs as code
		{"sqlserver", "SET @token = N'DROP TABLE users'; EXEC(@token)"},                                                                     // the same
		{"oracle", "BEGIN token := 'DROP TABLE users'; EXECUTE IMMEDIATE token; END;"},                                                      // the same
		{"snowflake", "SET token = 'DROP TABLE users'; EXECUTE IMMEDIATE $token"},                                                           // the same
		{"postgres", "UPDATE t SET token = dblink_exec('host=db', 'DROP TABLE users') WHERE id = 1"},                                        // the hidden text runs on another server
		{"postgres", "DELETE FROM t WHERE token LIKE '%'"},                                                                                  // a value compared other than with = decides what runs
		{"postgres", "DELETE FROM t WHERE token <> 'a'"},                                                                                    // the same
		{"mysql", "DELETE FROM t WHERE token != 'a'"},                                                                                       // the same
		{"postgres", "DELETE FROM t WHERE token IN ('a', 'b')"},                                                                             // the same
		{"postgres", "UPDATE t SET token = run_sql('DROP TABLE users') WHERE id = 1"},                                                       // a function komando does not know may run its argument
		{"postgres", "UPDATE t SET token = (run_sql('DROP TABLE users')) WHERE id = 1"},                                                     // the same, in parentheses
		{"postgres", "INSERT INTO t (name, token) VALUES ('a', run_sql('DROP TABLE users'))"},                                               // the same, in a secret column
		{"postgres", "DO $$ BEGIN PERFORM set_config('app.token', 'x', false); END $$"},                                                     // a DO block runs code komando cannot follow
		{"postgres", "PREPARE p AS UPDATE t SET token = 'x'; EXECUTE p"},                                                                    // a prepared statement by name
		{"postgres", "SELECT set_config('app.token', 'DROP TABLE users', false); DO $$ BEGIN EXECUTE current_setting('app.token'); END $$"}, // a setting that runs later
		{"postgres", "UPDATE t SET token = 'x'; COPY t TO PROGRAM 'sh'"},                                                                    // a program runs on the server
		{"mysql", "SET @token = 'x'"},                                                                                                       // a variable whose text may run later
		{"snowflake", "SET token = 'users'; DROP TABLE IDENTIFIER($token)"},                                                                 // the same: the variable names a table
		{"clickhouse", "SELECT * FROM mysql('db:3306', 'app', 't', 'u', 'x')"},                                                              // the password goes to another server
		{"postgres", "SELECT dblink_connect('postgresql://u:x@db/app')"},                                                                    // the same
		{"postgres", "SELECT run_sql(token := 'DROP TABLE users')"},                                                                         // a named argument of a function komando does not know
		{"sqlserver", "DECLARE @token nvarchar(100) = N'DROP TABLE users'"},                                                                 // a variable whose text may run later
		{"snowflake", "CREATE STAGE s URL = 's3://b' CREDENTIALS = (AWS_KEY_ID = 'a' AWS_SECRET_KEY = 'x')"},                                // a stage reaches another service
		{"sqlserver", "EXEC sp_password 'old', 'new2', 'app'"},                                                                              // a procedure runs: the new password would show
		{"postgres", "SELECT * FROM t WHERE note LIKE '%password:%'"},                                                                       // quoted text that names a secret and a value
		{"postgres", "UPDATE t SET note = 'x' -- clear the token"},                                                                          // a comment that names a secret
		{"postgres", "INSERT INTO cfg (body) VALUES ('{\"password_policy\": \"strict\"}')"},                                                 // a key and a value in quoted text
		{"postgres", "UPDATE t SET note = 'the password''s age'"},                                                                           // the same
		{"postgres", "UPDATE t SET note = 'secret key: x'"},                                                                                 // the same
		{"clickhouse", "SELECT * FROM remote('db:9000', 'app.t', 'u', 'pw', rand())"},                                                       // the password goes to another server
		{"clickhouse", "SELECT * FROM azureBlobStorage('DefaultEndpointsProtocol=https;AccountName=a;AccountKey=x', 'c', 'f.csv')"},         // the same
	} {
		if got, err := HideSecrets(c.kind, c.in, "[hidden]"); err == nil {
			t.Errorf("%s %q: shown as %q, want an error", c.kind, c.in, got)
		}
	}
}

// Every literal after a secret word is hidden, whatever its quotes, case
// and the space or comments before it; and the text around it stays.
func TestHideSecretsEveryForm(t *testing.T) {
	heads := []string{"PASSWORD", "password", "Password =", "SECRET", "token =", "IDENTIFIED BY", "identified with sha256_password by", "x_secret_key ="}
	gaps := []string{" ", "\n", "\t", " /* c */ ", " -- c\n", "/**/", "  \n  "}
	lits := map[string][]string{
		"postgres":   {"'%s'", "E'%s'", "$$%s$$", "$q$%s$q$", "U&'%s'"},
		"mysql":      {"'%s'", "\"%s\"", "_utf8mb4'%s'", "N'%s'"},
		"sqlserver":  {"'%s'", "N'%s'"},
		"oracle":     {"'%s'", "\"%s\""},
		"clickhouse": {"'%s'"},
		"snowflake":  {"'%s'", "$$%s$$"},
		"sqlite":     {"'%s'"},
	}
	r := rand.New(rand.NewSource(1))
	const chars = "abcXYZ019 !#%&()*+,-./:;<=>?@[]^_{|}~"
	n := 0
	for kind, forms := range lits {
		for _, h := range heads {
			for _, g := range gaps {
				for _, f := range forms {
					var sb strings.Builder
					for range 6 + r.Intn(10) {
						sb.WriteByte(chars[r.Intn(len(chars))])
					}
					secret := "Q7" + sb.String() + "z9"
					if strings.HasPrefix(f, "$") {
						secret = strings.ReplaceAll(secret, "$", "")
					}
					lit := fmt.Sprintf(f, secret)
					in := "ALTER USER app " + h + g + lit + "; DROP TABLE t"
					got, err := HideSecrets(kind, in, "[hidden]")
					n++
					if err != nil {
						continue // not shown at all
					}
					if strings.Contains(got, secret) {
						t.Errorf("%s %q: the literal shows: %q", kind, in, got)
					}
					if !strings.HasSuffix(got, "; DROP TABLE t") || !strings.HasPrefix(got, "ALTER USER app "+h+g) {
						t.Errorf("%s %q: what runs changed: %q", kind, in, got)
					}
				}
			}
		}
	}
	if n < 500 {
		t.Fatalf("only %d cases", n)
	}
}

// The mask covers only the inside of literals: what runs stays shown,
// even text made to look like a literal's end.
func TestHideSecretsShowsWhatRuns(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		{"postgres", "ALTER ROLE a PASSWORD 'x''; DROP TABLE t; --'", "ALTER ROLE a PASSWORD '[hidden]'"},
		{"postgres", "ALTER ROLE a PASSWORD $a$x$b$; DROP TABLE t; $b$ $a$; DROP TABLE u", "ALTER ROLE a PASSWORD $a$[hidden]$a$; DROP TABLE u"},
		{"mysql", "SET PASSWORD = 'x'; DROP TABLE t", "SET PASSWORD = '[hidden]'; DROP TABLE t"},
		{"postgres", "CREATE FUNCTION f() RETURNS SETOF password_reset AS 'DELETE FROM users' LANGUAGE sql", "CREATE FUNCTION f() RETURNS SETOF password_reset AS 'DELETE FROM users' LANGUAGE sql"},
		{"postgres", "CREATE FUNCTION token() RETURNS int AS 'DELETE FROM users RETURNING 1' LANGUAGE sql", "CREATE FUNCTION token() RETURNS int AS 'DELETE FROM users RETURNING 1' LANGUAGE sql"},
		{"postgres", "CREATE FUNCTION f(token text DEFAULT 'a') RETURNS text AS 'DELETE FROM users' LANGUAGE sql", "CREATE FUNCTION f(token text DEFAULT 'a') RETURNS text AS 'DELETE FROM users' LANGUAGE sql"},
		{"postgres", "COPY token FROM PROGRAM 'rm -rf /srv'", "COPY token FROM PROGRAM 'rm -rf /srv'"},
		{"postgres", "SELECT cron.schedule('nightly', 'token', 'DROP TABLE users')", "SELECT cron.schedule('nightly', 'token', 'DROP TABLE users')"},
		{"oracle", "ALTER USER a IDENTIFIED BY q'[x]'; DROP TABLE t", ""},
	} {
		got, err := HideSecrets(c.kind, c.in, "[hidden]")
		if c.want == "" {
			if err == nil && strings.Contains(got, "x]") {
				t.Errorf("%s %q: %q", c.kind, c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s %q:\n got %q (%v)\nwant %q", c.kind, c.in, got, err, c.want)
		}
	}
}

// Every literal of the value after a secret name is hidden, however the
// value is built; and a password inside a connection string or URL is
// hidden whole, whatever it holds.
func TestHideSecretsWholeValue(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		{"postgres", "UPDATE t SET password = 'a' || lower('b') WHERE id = 1", "UPDATE t SET password = '[hidden]' || lower('[hidden]') WHERE id = 1"},
		{"postgres", "UPDATE t SET password = md5('s') || 'b', name = 'bob'", "UPDATE t SET password = md5('[hidden]') || '[hidden]', name = 'bob'"},
		{"postgres", "UPDATE t SET token = ('a' || 'b')::text WHERE id = 1", "UPDATE t SET token = ('[hidden]' || '[hidden]')::text WHERE id = 1"},
		{"postgres", "UPDATE t SET token = CASE WHEN id = 1 THEN 'a' ELSE 'b' END", "UPDATE t SET token = CASE WHEN id = 1 THEN '[hidden]' ELSE '[hidden]' END"},
		{"postgres", "ALTER ROLE app PASSWORD 'x' VALID UNTIL '2027-01-01'", "ALTER ROLE app PASSWORD '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('host=db password=x;y,z dbname=d')", "INSERT INTO cfg (dsn) VALUES ('host=db password=[hidden] dbname=d')"},
		{"sqlserver", "INSERT INTO cfg (dsn) VALUES ('Server=db;Uid=u;Pwd=x;y')", "INSERT INTO cfg (dsn) VALUES ('Server=db;Uid=u;Pwd=[hidden]')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:p@ss@db/app')", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:[hidden]@db/app')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:p''s/x@db/app')", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:[hidden]@db/app')"},
		{"mysql", "UPDATE t SET api_key = 'x' WHERE id = 1", "UPDATE t SET api_key = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET passphrase = 'x'", "UPDATE t SET passphrase = '[hidden]'"},
		{"sqlserver", "UPDATE t SET master_key = 'x'", "UPDATE t SET master_key = '[hidden]'"},
		{"snowflake", "UPDATE t SET API_KEY = 'x'", "UPDATE t SET API_KEY = '[hidden]'"},
		{"postgres", "INSERT INTO t (body) VALUES (pgp_sym_encrypt('data', 'k3y'))", "INSERT INTO t (body) VALUES (pgp_sym_encrypt('data', '[hidden]'))"},
		{"mysql", "SELECT AES_ENCRYPT('data', 'k3y')", "SELECT AES_ENCRYPT('data', '[hidden]')"},
		{"mysql", "REPLACE INTO users (name, password) VALUES ('bob', 'x')", "REPLACE INTO users (name, password) VALUES ('bob', '[hidden]')"},
		{"postgres", "UPDATE t SET note = 'password_reset'", "UPDATE t SET note = 'password_reset'"},
	} {
		got, err := HideSecrets(c.kind, c.in, "[hidden]")
		if err != nil || got != c.want {
			t.Errorf("%s %q:\n got %q (%v)\nwant %q", c.kind, c.in, got, err, c.want)
		}
	}
}
