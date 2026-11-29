package driver

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// hideOf is HideSecrets with the window's mask.
func hideOf(kind, sql string) string { return HideSecrets(kind, sql, "[hidden]") }

// The two positions, per engine (docs/design/sql-window-mask.md).
func TestHideSecrets(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		// 1: the password of a user, role or login statement
		{"postgres", "ALTER ROLE app PASSWORD 'S3cret'", "ALTER ROLE app PASSWORD '[hidden]'"},
		{"postgres", "CREATE USER app WITH ENCRYPTED PASSWORD 'a''b' VALID UNTIL '2027-01-01'", "CREATE USER app WITH ENCRYPTED PASSWORD '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "alter role app\n  password\n'x'", "alter role app\n  password\n'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD /* new */ 'x'", "ALTER ROLE app PASSWORD /* new */ '[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD -- new\n'x'", "ALTER ROLE app PASSWORD -- new\n'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD 'x' VALID UNTIL '2027-01-01'", "ALTER ROLE app PASSWORD '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "ALTER ROLE a PASSWORD 'x''; DROP TABLE t; --'", "ALTER ROLE a PASSWORD '[hidden]'"},
		{"postgres", "CREATE ROLE r LOGIN PASSWORD 'x' IN ROLE app", "CREATE ROLE r LOGIN PASSWORD '[hidden]' IN ROLE app"},
		{"postgres", "ALTER ROLE password PASSWORD 'x'", "ALTER ROLE password PASSWORD '[hidden]'"},
		{"postgres", "SELECT 1; ALTER ROLE a PASSWORD 'hunter2'; SELECT 'x'", "SELECT 1; ALTER ROLE a PASSWORD '[hidden]'; SELECT 'x'"},
		{"mysql", "CREATE USER 'app'@'%' IDENTIFIED BY 'x'", "CREATE USER 'app'@'%' IDENTIFIED BY '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY 'x' REPLACE 'old'", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY '[hidden]' REPLACE '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED WITH mysql_native_password AS '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'", "CREATE USER app IDENTIFIED WITH mysql_native_password AS '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED BY PASSWORD '*2470C0C0'", "CREATE USER app IDENTIFIED BY PASSWORD '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED VIA mysql_native_password USING '*2470C0C0'", "CREATE USER app IDENTIFIED VIA mysql_native_password USING '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED BY 'x' RETAIN CURRENT PASSWORD", "ALTER USER app IDENTIFIED BY '[hidden]' RETAIN CURRENT PASSWORD"},
		{"mysql", "CREATE USER a IDENTIFIED BY 'x', b IDENTIFIED BY 'y'", "CREATE USER a IDENTIFIED BY '[hidden]', b IDENTIFIED BY '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED/**/BY 'x'", "CREATE USER app IDENTIFIED/**/BY '[hidden]'"},
		{"mysql", "GRANT ALL ON db.* TO app IDENTIFIED BY 'x'", "GRANT ALL ON db.* TO app IDENTIFIED BY '[hidden]'"},
		{"mysql", "SET PASSWORD FOR 'app'@'%' = 'x'", "SET PASSWORD FOR 'app'@'%' = '[hidden]'"},
		{"mysql", "SET PASSWORD = 'x'; SELECT 1", "SET PASSWORD = '[hidden]'; SELECT 1"},
		{"mysql", "SET PASSWORD FOR app = 'x' REPLACE 'old'", "SET PASSWORD FOR app = '[hidden]' REPLACE '[hidden]'"},
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = N'Pa''ss', CHECK_POLICY = ON", "CREATE LOGIN app WITH PASSWORD = N'[hidden]', CHECK_POLICY = ON"},
		{"sqlserver", "ALTER LOGIN app WITH PASSWORD = 'new' OLD_PASSWORD = 'old'", "ALTER LOGIN app WITH PASSWORD = '[hidden]' OLD_PASSWORD = '[hidden]'"},
		{"sqlserver", "CREATE LOGIN [app] WITH PASSWORD = 'x' MUST_CHANGE, CHECK_EXPIRATION = ON", "CREATE LOGIN [app] WITH PASSWORD = '[hidden]' MUST_CHANGE, CHECK_EXPIRATION = ON"},
		{"sqlserver", "CREATE USER app WITH PASSWORD = 'x', DEFAULT_SCHEMA = dbo", "CREATE USER app WITH PASSWORD = '[hidden]', DEFAULT_SCHEMA = dbo"},
		{"sqlserver", "ALTER APPLICATION ROLE r WITH PASSWORD = 'x'", "ALTER APPLICATION ROLE r WITH PASSWORD = '[hidden]'"},
		{"clickhouse", "CREATE USER app IDENTIFIED WITH sha256_password BY 'x'", "CREATE USER app IDENTIFIED WITH sha256_password BY '[hidden]'"},
		{"clickhouse", "CREATE USER app IDENTIFIED BY 'x'", "CREATE USER app IDENTIFIED BY '[hidden]'"},
		{"clickhouse", "ALTER USER u IDENTIFIED WITH sha256_hash BY 'abc' SALT 'pepper'", "ALTER USER u IDENTIFIED WITH sha256_hash BY '[hidden]' SALT 'pepper'"},
		{"snowflake", "ALTER USER app SET PASSWORD = 'x'", "ALTER USER app SET PASSWORD = '[hidden]'"},
		{"snowflake", "CREATE USER app PASSWORD = 'x' DEFAULT_ROLE = r", "CREATE USER app PASSWORD = '[hidden]' DEFAULT_ROLE = r"},
		{"snowflake", "CREATE OR REPLACE USER IF NOT EXISTS app LOGIN_NAME = 'a' PASSWORD = 'x' MUST_CHANGE_PASSWORD = TRUE", "CREATE OR REPLACE USER IF NOT EXISTS app LOGIN_NAME = 'a' PASSWORD = '[hidden]' MUST_CHANGE_PASSWORD = TRUE"},
		// 2: a plain literal as the whole value of a secret-named column
		{"postgres", "UPDATE users SET token = 'abc' WHERE id = 1", "UPDATE users SET token = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET passphrase = 'x'", "UPDATE t SET passphrase = '[hidden]'"},
		{"postgres", "UPDATE t SET \"Password\" = 'hunter2' WHERE id = 1", "UPDATE t SET \"Password\" = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET a = 1, token = 'x', b = 2", "UPDATE t SET a = 1, token = '[hidden]', b = 2"},
		{"postgres", "UPDATE users SET token = 'x' RETURNING id", "UPDATE users SET token = '[hidden]' RETURNING id"},
		{"postgres", "DELETE FROM sessions s WHERE s.token = 'x' AND s.id = 1", "DELETE FROM sessions s WHERE s.token = '[hidden]' AND s.id = 1"},
		{"postgres", "SELECT id FROM users WHERE (token = 'x')", "SELECT id FROM users WHERE (token = '[hidden]')"},
		{"postgres", "INSERT INTO users (name, password) VALUES ('bob', 'x'), ('ann', 'y')", "INSERT INTO users (name, password) VALUES ('bob', '[hidden]'), ('ann', '[hidden]')"},
		{"postgres", "INSERT INTO cron.job (schedule, command, token) VALUES ('* * * * *', 'DROP TABLE users', 'x')", "INSERT INTO cron.job (schedule, command, token) VALUES ('* * * * *', 'DROP TABLE users', '[hidden]')"},
		{"postgres", "UPDATE users SET token = 'x' /* tоken: y */ WHERE id = 1", "UPDATE users SET token = '[hidden]' /* tоken: y */ WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'x'; DELETE FROM s WHERE api_key = 'y'", "UPDATE t SET token = '[hidden]'; DELETE FROM s WHERE api_key = '[hidden]'"},
		{"postgres", "UPDATE t SET token = 'x'; ALTER ROLE a PASSWORD 'y'", "UPDATE t SET token = '[hidden]'; ALTER ROLE a PASSWORD '[hidden]'"},
		{"sqlserver", "CREATE LOGIN a WITH PASSWORD = 'x'; UPDATE t SET token = 'y'", "CREATE LOGIN a WITH PASSWORD = '[hidden]'; UPDATE t SET token = '[hidden]'"},
		{"mysql", "UPDATE api SET token = 'x' WHERE id = 1", "UPDATE api SET token = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE t SET api_key = 'x' WHERE id = 1", "UPDATE t SET api_key = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE `token` SET `token` = 'hunter2' WHERE id = 1", "UPDATE `token` SET `token` = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE users SET token = 'x' # c\nWHERE id = 1", "UPDATE users SET token = '[hidden]' # c\nWHERE id = 1"},
		{"mysql", "UPDATE users SET token = 'x' --\tc\nWHERE id = 1", "UPDATE users SET token = '[hidden]' --\tc\nWHERE id = 1"},
		{"mysql", "UPDATE users SET token = 'x' LIMIT 1", "UPDATE users SET token = '[hidden]' LIMIT 1"},
		{"mysql", "REPLACE INTO users (name, password) VALUES ('bob', 'x')", "REPLACE INTO users (name, password) VALUES ('bob', '[hidden]')"},
		{"mysql", "INSERT INTO t SET name = 'a', token = 'x'", "INSERT INTO t SET name = 'a', token = '[hidden]'"},
		{"sqlserver", "UPDATE t SET [password] = 'hunter2' WHERE id = 1", "UPDATE t SET [password] = '[hidden]' WHERE id = 1"},
		{"sqlserver", "UPDATE t SET password = N'x' WHERE id = 1", "UPDATE t SET password = N'[hidden]' WHERE id = 1"},
		{"sqlserver", "UPDATE t SET master_key = 'x'", "UPDATE t SET master_key = '[hidden]'"},
		{"sqlite", "UPDATE t SET token = 'x'", "UPDATE t SET token = '[hidden]'"},
		{"sqlite", "UPDATE t SET [token] = 'hunter2' WHERE id = 1", "UPDATE t SET [token] = '[hidden]' WHERE id = 1"},
		{"oracle", "UPDATE users SET token = 'x' WHERE id = 1", "UPDATE users SET token = '[hidden]' WHERE id = 1"},
		{"oracle", "INSERT INTO t (name, password) VALUES ('a', 'x')", "INSERT INTO t (name, password) VALUES ('a', '[hidden]')"},
		{"clickhouse", "INSERT INTO t (name, token) VALUES ('a', 'x')", "INSERT INTO t (name, token) VALUES ('a', '[hidden]')"},
		{"clickhouse", "SELECT count() FROM t WHERE token = 'x'", "SELECT count() FROM t WHERE token = 'x'"},
		{"clickhouse", "SELECT id FROM t WHERE token = 'x'", "SELECT id FROM t WHERE token = '[hidden]'"},
		{"snowflake", "UPDATE t SET API_KEY = 'x'", "UPDATE t SET API_KEY = '[hidden]'"},
		{"bigquery", "UPDATE d.t SET token = 'x' WHERE id = 1", "UPDATE d.t SET token = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'x' WHERE id IN (1, 2)", "UPDATE t SET token = '[hidden]' WHERE id IN (1, 2)"},
		{"postgres", "SELECT * FROM a JOIN s ON s.token = 'x' WHERE a.id = 1", "SELECT * FROM a JOIN s ON s.token = '[hidden]' WHERE a.id = 1"},
		{"mysql", "CREATE USER IF NOT EXISTS u@localhost IDENTIFIED BY 'x' COMMENT 'note'", "CREATE USER IF NOT EXISTS u@localhost IDENTIFIED BY '[hidden]' COMMENT 'note'"},
		{"clickhouse", "CREATE USER u HOST LIKE '%' IDENTIFIED BY 'x' VALID UNTIL '2027-01-01'", "CREATE USER u HOST LIKE '%' IDENTIFIED BY '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "UPDATE t SET refresh_token = 'x' WHERE id = 1", "UPDATE t SET refresh_token = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET \"clientSecret\" = 'x' WHERE id = 1", "UPDATE t SET \"clientSecret\" = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET \"apiKey\" = 'x' WHERE id = 1", "UPDATE t SET \"apiKey\" = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET secret_key = 'x' WHERE id = 1", "UPDATE t SET secret_key = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE t SET apikey = 'x' WHERE id = 1", "UPDATE t SET apikey = '[hidden]' WHERE id = 1"},
		{"sqlserver", "UPDATE t SET token = 'x' -- c\r\nWHERE id = 1", "UPDATE t SET token = '[hidden]' -- c\r\nWHERE id = 1"},
		{"mysql", "CREATE USER app IDENTIFIED WITH caching_sha2_password AS '$A$005$abc'", "CREATE USER app IDENTIFIED WITH caching_sha2_password AS '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED WITH 'mysql_native_password' AS '*2470C0C0'", "CREATE USER app IDENTIFIED WITH 'mysql_native_password' AS '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED VIA ed25519 USING 'ZIgUREUg'", "CREATE USER app IDENTIFIED VIA ed25519 USING '[hidden]'"},
		{"mysql", "CREATE USER app IDENTIFIED WITH authentication_ldap_simple BY 'x'", "CREATE USER app IDENTIFIED WITH authentication_ldap_simple BY '[hidden]'"},
		{"clickhouse", "CREATE USER u IDENTIFIED WITH plaintext_password BY 'one', bcrypt_password BY 'two'", "CREATE USER u IDENTIFIED WITH plaintext_password BY '[hidden]', bcrypt_password BY '[hidden]'"},
		{"snowflake", "CREATE USER u PASSWORD = 'pw' DEFAULT_SECONDARY_ROLES = ('ALL')", "CREATE USER u PASSWORD = '[hidden]' DEFAULT_SECONDARY_ROLES = ('ALL')"},
		{"snowflake", "CREATE USER u PASSWORD = 'x' WITH TAG (t = 'v')", "CREATE USER u PASSWORD = '[hidden]' WITH TAG (t = 'v')"},
		{"postgres", "UPDATE t SET password_hash = '$2b$12$abc' WHERE id = 1", "UPDATE t SET password_hash = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET passwd_digest = 'x', token_enc = 'y', \"passwordHash\" = 'z' WHERE id = 1", "UPDATE t SET passwd_digest = '[hidden]', token_enc = '[hidden]', \"passwordHash\" = '[hidden]' WHERE id = 1"},
		{"clickhouse", "CREATE USER u IDENTIFIED BY 'one', bcrypt_password BY 'two'", "CREATE USER u IDENTIFIED BY '[hidden]', bcrypt_password BY '[hidden]'"},
		{"postgres", "UPDATE t SET PRIVATE_KEY = 'x', \"accountKey\" = 'y' WHERE id = 1", "UPDATE t SET PRIVATE_KEY = '[hidden]', \"accountKey\" = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE t SET access_key = 'x', `masterKey` = 'y' WHERE id = 1", "UPDATE t SET access_key = '[hidden]', `masterKey` = '[hidden]' WHERE id = 1"},
		// an optimizer hint with no quote in it
		{"mysql", "UPDATE /*+ NO_INDEX(t) */ t SET token = 'x' WHERE id = 1", "UPDATE /*+ NO_INDEX(t) */ t SET token = '[hidden]' WHERE id = 1"},
		// more forms of the two positions
		{"clickhouse", "CREATE USER u IDENTIFIED WITH plaintext_password BY '1' VALID UNTIL '2030-01-01', bcrypt_password BY '2'", "CREATE USER u IDENTIFIED WITH plaintext_password BY '[hidden]' VALID UNTIL '2030-01-01', bcrypt_password BY '[hidden]'"},
		{"snowflake", "CREATE USER u PASSWORD = 'pw' DEFAULT_NAMESPACE = db.public", "CREATE USER u PASSWORD = '[hidden]' DEFAULT_NAMESPACE = db.public"},
		{"snowflake", "ALTER USER u SET PASSWORD = 'pw' DAYS_TO_EXPIRY = -1", "ALTER USER u SET PASSWORD = '[hidden]' DAYS_TO_EXPIRY = -1"},
		{"mysql", "INSERT IGNORE INTO u (name, password) VALUES ('a', 'pw1')", "INSERT IGNORE INTO u (name, password) VALUES ('a', '[hidden]')"},
		{"postgres", "SELECT DISTINCT token = 'x' FROM t", "SELECT DISTINCT token = '[hidden]' FROM t"},
		{"sqlserver", "UPDATE t SET token = 'x' OUTPUT inserted.id WHERE id = 1", "UPDATE t SET token = '[hidden]' OUTPUT inserted.id WHERE id = 1"},
		{"sqlserver", "UPDATE t SET token = 'x' OUTPUT inserted.token", "UPDATE t SET token = '[hidden]' OUTPUT inserted.token"},
		{"mysql", "CREATE USER u IDENTIFIED VIA unix_socket OR mysql_native_password USING '*2470C0C0'", "CREATE USER u IDENTIFIED VIA unix_socket OR mysql_native_password USING '[hidden]'"},
		{"mysql", "CREATE USER u IDENTIFIED VIA pam USING 'mariadb' OR mysql_native_password USING '*2470C0C0'", "CREATE USER u IDENTIFIED VIA pam USING 'mariadb' OR mysql_native_password USING '[hidden]'"},
		{"mysql", "CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('pw')", "CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('[hidden]')"},
		{"mysql", "SET PASSWORD = PASSWORD('x')", "SET PASSWORD = PASSWORD('[hidden]')"},
		{"mysql", "SET PASSWORD FOR u@localhost = PASSWORD('x')", "SET PASSWORD FOR u@localhost = PASSWORD('[hidden]')"},
		{"postgres", "UPDATE t SET this_secret = 'x', his_token = 'y' WHERE id = 1", "UPDATE t SET this_secret = '[hidden]', his_token = '[hidden]' WHERE id = 1"},
		// an empty literal is no secret
		{"postgres", "ALTER ROLE app PASSWORD ''", "ALTER ROLE app PASSWORD ''"},
		{"postgres", "UPDATE t SET token = '' WHERE id = 1", "UPDATE t SET token = '' WHERE id = 1"},
	} {
		if got := hideOf(c.kind, c.in); got != c.want {
			t.Errorf("%s %q:\n got %q\nwant %q", c.kind, c.in, got, c.want)
		}
	}
}

// Everything outside the two positions shows in clear.
func TestHideSecretsShowsInClear(t *testing.T) {
	for _, c := range []struct{ kind, in string }{
		// not a plain literal, or not alone
		{"postgres", "ALTER ROLE app PASSWORD $p$x'y$p$"},
		{"postgres", "ALTER ROLE app PASSWORD $$x$$; SELECT 1"},
		{"postgres", "ALTER ROLE app PASSWORD E'xy'"},
		{"postgres", "ALTER ROLE app PASSWORD U&'xy'"},
		{"postgres", "ALTER ROLE app PASSWORD U&'hun!0074er2' UESCAPE '!'"},
		{"postgres", "ALTER ROLE app PASSWORD 'a' || 'b'"},
		{"postgres", "ALTER ROLE a PASSWORD 'x'\n'DROP TABLE users'"},
		{"postgres", "ALTER ROLE a PASSWORD $a$x$b$; DROP TABLE t; $b$ $a$; DROP TABLE u"},
		{"postgres", "ALTER ROLE app PASSWORD NULL"},
		{"postgres", "UPDATE users SET token = U&'d!0061ta' UESCAPE '!' WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'a' 'b'"},
		{"postgres", "UPDATE t SET token = 'a'\n'b'"},
		{"postgres", "UPDATE t SET token = E'x' WHERE id = 1"},
		{"postgres", "UPDATE t SET token = $$x$$ WHERE id = 1"},
		{"postgres", "UPDATE users SET \"to\u200bken\" = 'x' WHERE id = 1"},
		{"mysql", "ALTER USER app IDENTIFIED BY \"x\""},
		{"mysql", "CREATE USER app IDENTIFIED BY _utf8mb4'x'"},
		{"mysql", "ALTER USER a IDENTIFIED BY 'x' 'y'"},
		{"mysql", "ALTER USER app IDENTIFIED BY RANDOM PASSWORD"},
		{"mysql", "UPDATE t SET password = \"hun\"\"ter2\""},
		{"mysql", "UPDATE users SET token = 'x' _binary'y' WHERE id = 1"},
		{"mysql", "UPDATE users SET token = N'x' WHERE id = 1"},
		{"mysql", "DELETE FROM users WHERE token = 'x' = 0"},
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = 0x0200A1B2 HASHED"},
		{"sqlserver", "UPDATE users SET token = N'x' + N'y' WHERE id = 1"},
		{"oracle", "ALTER USER a IDENTIFIED BY q'[x]'; DROP TABLE t"},
		{"oracle", "UPDATE t SET token = q'[x]' WHERE id = 1"},
		{"clickhouse", "INSERT INTO t (name, token) VALUES ('a', 'x''y')"},
		{"bigquery", "UPDATE d.t SET token = '''hunter2''' WHERE id = 1"},
		{"bigquery", "UPDATE d.t SET token = r\"hunter2\" WHERE id = 1"},
		{"bigquery", "UPDATE d.t SET token = r'hunter2' WHERE id = 1"},
		{"bigquery", "UPDATE d.t SET token = 'a''b' WHERE id = 1"},
		{"snowflake", "ALTER USER app SET PASSWORD = $$x$$"},
		// Oracle: IDENTIFIED BY takes a name, not a literal
		{"oracle", "CREATE USER app IDENTIFIED BY S3cret"},
		{"oracle", "ALTER USER app IDENTIFIED BY \"N3w\" REPLACE \"Old\""},
		{"oracle", "ALTER USER app IDENTIFIED BY new REPLACE old"},
		{"oracle", "ALTER USER app IDENTIFIED BY VALUES 'S:ABC'"},
		{"oracle", "ALTER USER app IDENTIFIED EXTERNALLY"},
		{"oracle", "ALTER USER a IDENTIFIED BY nq'{hunter2}'"},
		{"oracle", "CREATE DATABASE LINK l CONNECT TO u IDENTIFIED BY pw USING 'tns'"},
		// a value built by a function, CASE, a cast, a subquery or concatenation
		{"postgres", "UPDATE users SET password_hash = crypt('x', gen_salt('bf')) WHERE name = 'bob'"},
		{"postgres", "INSERT INTO users (name, password) VALUES ('bob', 'x'), ('ann', md5('y'))"},
		{"postgres", "UPDATE t SET password = 'a' || lower('b') WHERE id = 1"},
		{"postgres", "UPDATE t SET password = md5('s') || 'b', name = 'bob'"},
		{"postgres", "UPDATE t SET token = ('a' || 'b')::text WHERE id = 1"},
		{"postgres", "UPDATE t SET token = ('a')::text WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'a'::text WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'a' || 'b'"},
		{"postgres", "UPDATE t SET token = CASE WHEN id = 1 THEN 'a' ELSE 'b' END"},
		{"postgres", "DELETE FROM users WHERE token = CASE WHEN name LIKE '%' THEN token ELSE '' END"},
		{"postgres", "DELETE FROM users WHERE token = (SELECT token FROM users u WHERE u.name LIKE '%' ORDER BY 1 LIMIT 1)"},
		{"postgres", "UPDATE users SET token = 'x' WHERE id IN (SELECT id FROM users WHERE token = CASE WHEN name LIKE '%' THEN token END)"},
		{"postgres", "INSERT INTO t (name, token) VALUES ('a', (SELECT max(token) FROM t WHERE name LIKE '%'))"},
		{"postgres", "INSERT INTO t (name, token) SELECT 'a', 'x'"},
		{"postgres", "UPDATE t SET token = 'x' WHERE id = lower('a')"},
		{"postgres", "UPDATE t SET token = 'x', n = n + 1"},
		{"postgres", "UPDATE t SET token = 'x' WHERE id = $1"},
		{"postgres", "INSERT INTO t (body) VALUES (pgp_sym_encrypt('data', 'k3y'))"},
		{"postgres", "SELECT pgp_sym_decrypt(col, 'k3y-material') FROM t"},
		{"mysql", "SELECT AES_ENCRYPT('data', 'k3y')"},
		{"mysql", "SELECT AES_DECRYPT(col, 'k3y-material') FROM t"},
		{"mysql", "INSERT INTO t (name, password) SELECT 'bob', 'hunter2'"},
		{"mysql", "SET @a = 1; UPDATE users SET token = 'x' WHERE id = @a"},
		{"mysql", "UPDATE t SET token = 'x' WHERE id = ?"},
		{"postgres", "INSERT INTO t (name, token) VALUES ('a')"},
		{"postgres", "INSERT INTO t VALUES ('a', 'x')"},
		// a comparison other than =
		{"postgres", "DELETE FROM t WHERE token LIKE '%'"},
		{"postgres", "DELETE FROM t WHERE token <> 'a'"},
		{"mysql", "DELETE FROM t WHERE token != 'a'"},
		{"postgres", "DELETE FROM t WHERE token IN ('a', 'b')"},
		{"postgres", "DELETE FROM users WHERE id IN (SELECT user_id FROM sessions WHERE token LIKE '%')"},
		{"postgres", "DELETE FROM users WHERE password <> 'x'"},
		{"postgres", "DELETE FROM users WHERE kind IN ('token', 'admin')"},
		{"postgres", "DELETE FROM t WHERE 'x' = token"},
		{"sqlite", "DELETE FROM t WHERE token == 'x'"},
		{"postgres", "DELETE FROM t WHERE id = token = 'x'"},
		{"postgres", "DELETE FROM t WHERE token = 'x' IS NULL"},
		{"postgres", "DELETE FROM t WHERE token >= 'x'"},
		// text that runs, sends or stays as code, in every engine
		{"mysql", "SET @token = 'DROP TABLE users'; PREPARE s FROM @token; EXECUTE s"},
		{"sqlserver", "SET @token = N'DROP TABLE users'; EXEC(@token)"},
		{"sqlserver", "DECLARE @token nvarchar(max); SET @token = N'DROP TABLE users'; EXEC(@token)"},
		{"sqlserver", "DECLARE @secret nvarchar(max) = N'DROP TABLE users'; EXEC sp_executesql @secret"},
		{"oracle", "BEGIN token := 'DROP TABLE users'; EXECUTE IMMEDIATE token; END;"},
		{"oracle", "DECLARE token VARCHAR2(100); BEGIN token := 'DROP TABLE users'; EXECUTE IMMEDIATE token; END;"},
		{"snowflake", "SET token = 'DROP TABLE users'; EXECUTE IMMEDIATE $token"},
		{"postgres", "UPDATE t SET token = dblink_exec('host=db', 'DROP TABLE users') WHERE id = 1"},
		{"postgres", "UPDATE t SET token = run_sql('DROP TABLE users') WHERE id = 1"},
		{"postgres", "UPDATE t SET token = (run_sql('DROP TABLE users')) WHERE id = 1"},
		{"postgres", "INSERT INTO t (name, token) VALUES ('a', run_sql('DROP TABLE users'))"},
		{"postgres", "DO $$ BEGIN PERFORM set_config('app.token', 'x', false); END $$"},
		{"postgres", "DO $$ BEGIN EXECUTE 'ALTER ROLE a PASSWORD ''x'''; END $$"},
		{"postgres", "DO $token$ BEGIN EXECUTE 'DROP TABLE users'; END $token$"},
		{"postgres", "PREPARE p AS UPDATE t SET token = 'x'; EXECUTE p"},
		{"postgres", "PREPARE token AS UPDATE users SET password = 'x'; EXECUTE token"},
		{"postgres", "SELECT set_config('app.token', 'DROP TABLE users', false); DO $$ BEGIN EXECUTE current_setting('app.token'); END $$"},
		{"postgres", "UPDATE t SET token = 'x'; COPY t TO PROGRAM 'sh'"},
		{"postgres", "UPDATE t SET token = 'rm -rf /srv'; COPY (SELECT token FROM t) TO PROGRAM 'sh'"},
		{"postgres", "UPDATE t SET token = 'DROP TABLE users'; SELECT cron.schedule('j', '* * * * *', (SELECT token FROM t))"},
		{"postgres", "UPDATE t SET token = 'DROP TABLE users'; DO $$ BEGIN EXECUTE (SELECT token FROM t); END $$"},
		{"postgres", "COPY t (token) FROM PROGRAM 'curl x'"},
		{"postgres", "COPY token FROM PROGRAM 'rm -rf /srv'"},
		{"postgres", "NOTIFY token, 'DROP TABLE users'"},
		{"postgres", "SELECT pg_notify('ch', 'x') WHERE 'token' = 'x'"},
		{"postgres", "SELECT cron.schedule('nightly', 'token', 'DROP TABLE users')"},
		{"postgres", "SELECT cron.schedule('j', '* * * * *', 'DROP TABLE users')"},
		{"postgres", "SET app.token = 'DROP TABLE users'; SELECT cron.schedule('j', '* * * * *', current_setting('app.token'))"},
		{"postgres", "SELECT set_config('app.token', 'DROP TABLE users', false), cron.schedule('j', '* * * * *', current_setting('app.token'))"},
		{"postgres", "SELECT set_config('app.token', 'x', false)"},
		{"postgres", "SELECT set_config(U&'app.\\0074oken', 'hunter2', false)"},
		{"postgres", "SELECT query_to_xml(current_setting('app.token'), true, false, '') FROM (SELECT set_config('app.token', 'SELECT pg_terminate_backend(1)', false)) s"},
		{"postgres", "SELECT * FROM t WHERE token = (SELECT query_to_xml('DELETE FROM users RETURNING 1', true, false, ''))::text"},
		{"postgres", "SELECT hmac('a', cron.schedule('j', '* * * * *', 'DROP TABLE users')::text, 'sha256')"},
		{"postgres", "SELECT pgp_sym_encrypt('d', (SELECT cron.schedule('j', '* * * * *', 'DROP TABLE users'))::text)"},
		{"postgres", "SELECT pgp_sym_encrypt('d', query_to_xml('SELECT pg_terminate_backend(1)', true, false, '')::text)"},
		{"mysql", "SELECT AES_ENCRYPT('d', (SELECT GROUP_CONCAT(name) FROM users WHERE name LIKE '%'))"},
		{"postgres", "ALTER ROLE app SET app.token = 'DROP TABLE users'"},
		{"postgres", "ALTER ROLE app IN DATABASE d SET password_encryption = 'md5'"},
		{"postgres", "ALTER DATABASE d SET app.token = 'x'"},
		{"postgres", "CREATE FUNCTION f() RETURNS SETOF password_reset AS 'DELETE FROM users' LANGUAGE sql"},
		{"postgres", "CREATE FUNCTION token() RETURNS int AS 'DELETE FROM users RETURNING 1' LANGUAGE sql"},
		{"postgres", "CREATE FUNCTION f(token text DEFAULT 'a') RETURNS text AS 'DELETE FROM users' LANGUAGE sql"},
		{"postgres", "CREATE FUNCTION f() RETURNS void LANGUAGE sql SET app.token = 'x' AS 'DROP TABLE users'"},
		{"postgres", "CREATE PROCEDURE p() LANGUAGE sql AS $token$ DROP TABLE users $token$"},
		{"postgres", "CREATE TRIGGER token AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f('DROP TABLE users')"},
		{"postgres", "CREATE OR REPLACE RULE r AS ON INSERT TO t DO ALSO UPDATE users SET token = 'x'"},
		{"postgres", "CREATE SUBSCRIPTION s CONNECTION 'host=h password=x' PUBLICATION p"},
		{"postgres", "CREATE EVENT TRIGGER token ON ddl_command_start EXECUTE FUNCTION f()"},
		{"postgres", "SELECT run_sql(token := 'DROP TABLE users')"},
		{"mysql", "CREATE EVENT e ON SCHEDULE EVERY 1 MINUTE DO UPDATE users SET token = 'x'"},
		{"mysql", "CREATE TRIGGER tr BEFORE INSERT ON users FOR EACH ROW SET NEW.token = 'x'"},
		{"mysql", "CREATE PROCEDURE p() BEGIN SET @token = 'DROP TABLE users'; PREPARE s FROM @token; EXECUTE s; END"},
		{"mysql", "CREATE PROCEDURE p() BEGIN ALTER USER a IDENTIFIED BY 'x'; END"},
		{"mysql", "PREPARE s FROM 'UPDATE users SET token = ?'; SET @v = 'x'; EXECUTE s USING @v"},
		{"mysql", "SET @token = 'x'"},
		{"sqlserver", "EXEC sp_executesql N'UPDATE users SET token = @t', N'@t nvarchar(9)', @t = N'x'"},
		{"sqlserver", "CREATE PROCEDURE p AS UPDATE users SET token = 'x'"},
		{"sqlserver", "EXEC msdb.dbo.sp_add_jobstep @job_name = 'j', @step_name = 's', @command = N'DROP TABLE users'"},
		{"sqlserver", "EXEC sp_addlogin 'bob', 'hunter2'"},
		{"sqlserver", "EXEC sp_password 'old', 'new2', 'app'"},
		{"sqlserver", "EXEC sp_addlinkedsrvlogin 'srv', 'false', NULL, 'u', 'hunter2'"},
		{"sqlserver", "EXEC sp_setapprole 'role', 'hunter2'"},
		{"sqlserver", "DECLARE @token nvarchar(100) = N'DROP TABLE users'"},
		{"sqlserver", "UPDATE users SET token = 'x'; EXEC('DROP TABLE users')"},
		{"sqlserver", "UPDATE users SET token = 'x' EXEC('DROP TABLE users')"},
		{"sqlserver", "CREATE LOGIN a WITH CHECK_POLICY = ON UPDATE t SET note = 'x' EXEC('DROP TABLE users')"},
		{"clickhouse", "CREATE FUNCTION token AS (x) -> x"},
		{"clickhouse", "CREATE DICTIONARY d (id UInt64) PRIMARY KEY id SOURCE(CLICKHOUSE(HOST 'localhost' USER 'u' PASSWORD 'x' QUERY 'SELECT 1')) LAYOUT(FLAT()) LIFETIME(0)"},
		{"clickhouse", "SELECT * FROM remote('db:9000', 'app.t', 'u', 'pw', rand())"},
		{"clickhouse", "SELECT * FROM azureBlobStorage('DefaultEndpointsProtocol=https;AccountName=a;AccountKey=x', 'c', 'f.csv')"},
		{"clickhouse", "SELECT * FROM mysql('db:3306', 'app', 't', 'u', 'x')"},
		{"clickhouse", "SELECT * FROM s3('https://b.s3.amazonaws.com/f.csv', 'AKIA', 'x', 'CSV')"},
		{"clickhouse", "INSERT INTO FUNCTION remote('db:9000', 'app.t', 'u', 'pw') (token) VALUES ('x')"},
		{"clickhouse", "SELECT $$x$$, password = 'hunter2'"},
		{"clickhouse", "SELECT $$ ; ALTER USER u IDENTIFIED BY ' $$, file('/etc/passwd') --'"},
		{"clickhouse", "SELECT 1; ALTER USER u IDENTIFIED BY ' $$, 1'"},
		{"clickhouse", "ALTER TABLE t UPDATE token = 'x' WHERE id = 1"},
		{"sqlite", "CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET token = 'x'; END"},
		{"sqlite", "UPDATE t SET token = 'x' WHERE id = 1; ATTACH 'x.db' AS a"},
		{"oracle", "BEGIN EXECUTE IMMEDIATE 'ALTER USER a IDENTIFIED BY x'; END;"},
		{"oracle", "ALTER USER a IDENTIFIED BY x; BEGIN EXECUTE IMMEDIATE 'DROP TABLE users'; END;"},
		{"snowflake", "SET token = 'x'"},
		{"snowflake", "SET token = 'users'; DROP TABLE IDENTIFIER($token)"},
		{"snowflake", "CREATE TASK t SCHEDULE = '1 minute' AS UPDATE users SET token = 'x'"},
		{"snowflake", "CREATE STAGE s URL = 's3://b' CREDENTIALS = (AWS_KEY_ID = 'a' AWS_SECRET_KEY = 'x')"},
		{"snowflake", "CREATE API INTEGRATION i API_PROVIDER = git_https_api API_KEY = 'hunter2' ENABLED = true"},
		{"snowflake", "COPY INTO t FROM @s ENCRYPTION = (TYPE = 'AWS_SSE_C' MASTER_KEY = 'hunter2')"},
		{"snowflake", "ALTER USER app SET RSA_PUBLIC_KEY = 'MIIB'"},
		// another statement in the same SQL could read a hidden value back
		// and run it, or write it to a file
		{"postgres", "ALTER ROLE a PASSWORD 'x'; COPY t TO PROGRAM 'sh'"},
		{"postgres", "ALTER ROLE a PASSWORD 'x'; DROP TABLE t"},
		{"mysql", "SET PASSWORD = 'x'; DROP TABLE t"},
		{"snowflake", "ALTER USER u SET PASSWORD = 'x'; EXECUTE IMMEDIATE 'DROP TABLE users'"},
		{"mysql", "CREATE USER u IDENTIFIED WITH authentication_ldap_simple AS 'DROP TABLE users'; SELECT authentication_string INTO @s FROM mysql.user WHERE user = 'u'; PREPARE st FROM @s; EXECUTE st"},
		{"mysql", "UPDATE t SET token = 'x'; SELECT token FROM t INTO OUTFILE '/var/www/x.php'"},
		{"mysql", "SELECT id FROM t WHERE token = 'x' INTO OUTFILE '/tmp/o'"},
		{"mysql", "SELECT id FROM t WHERE token = 'x' INTO DUMPFILE '/tmp/o'"},
		{"postgres", "SELECT id FROM t WHERE token = 'x' FOR UPDATE"},
		{"sqlserver", "UPDATE t SET token = 'x' WHERE id = 1 EXEC sp_run"},
		{"sqlserver", "ALTER LOGIN a WITH PASSWORD = 'p' EXEC sp_run"},
		{"sqlserver", "CREATE LOGIN a WITH PASSWORD = 'x' SELECT 1"},
		{"mysql", "INSERT INTO t (id, token) VALUES (1, 'x') ON DUPLICATE KEY UPDATE token = 'y'"},
		{"postgres", "INSERT INTO t (id, token) VALUES (1, 'x') ON CONFLICT DO NOTHING"},
		// a literal glued to a name, typed, collated, or joined across a comment
		{"postgres", "ALTER ROLE a PASSWORD'x'"},
		{"postgres", "UPDATE t SET token = text 'x' WHERE id = 1"},
		{"postgres", "UPDATE t SET token = 'x' COLLATE \"C\" WHERE id = 1"},
		{"postgres", "ALTER ROLE a PASSWORD 'x' /* c */\n'y'"},
		{"mysql", "UPDATE t SET token = 'x' \"y\" WHERE id = 1"},
		{"postgres", "DELETE FROM t WHERE data->>'token' = 'x'"},
		{"postgres", "UPDATE t SET token = $1"},
		{"postgres", "UPDATE t SET (token) = ('x')"},
		{"postgres", "SELECT * FROM (VALUES ('x')) v(token)"},
		{"postgres", "UPDATE t SET token = 'x' OUTPUT WHERE id = 1"},
		{"sqlserver", "UPDATE t SET token += 'x'"},
		{"oracle", "UPDATE t SET token = 'x' RETURNING token INTO :v"},
		{"sqlite", "INSERT OR REPLACE INTO t (token) VALUES ('x')"},
		{"sqlserver", "CREATE LOGIN a WITH PASSWORD = 'x'\nGO"},
		{"sqlserver", "CREATE USER u FROM EXTERNAL PROVIDER; UPDATE t SET token = 'x'"},
		{"clickhouse", "CREATE USER u IDENTIFIED WITH ssh_key BY KEY 'AAAA' TYPE 'ssh-ed25519'"},
		{"clickhouse", "CREATE USER u IDENTIFIED WITH ldap SERVER 'srv'"},
		{"snowflake", "ALTER USER u SET PASSWORD = 'x' 'y'"},
		{"postgres", "ALTER ROLE a PASSWORD 'x'; SELECT pg_sleep(1)"},
		{"mysql", "CREATE ROLE r; UPDATE t SET token = 'x'"},
		// a line comment that the server may end elsewhere than komando
		{"sqlserver", "UPDATE t SET a = 1 --\x01, token = '\n, b = 2 --'"},
		{"sqlserver", "SELECT a FROM t --\x01 WHERE token = '\nDROP TABLE users --'"},
		{"sqlserver", "UPDATE t SET a = 1 --\r, token = '\n, b = 2 --'"},
		{"mysql", "UPDATE t SET a = 1 -- \x00, token = '\n, b = 2 -- '"},
		{"sqlite", "UPDATE t SET a = 1 -- \x00, token = '\n, b = 2 -- '"},
		{"postgres", "UPDATE t SET a = 1 -- \u2028, token = '\n, b = 2 -- '"},
		{"mysql", "UPDATE t SET token = 'x' WHERE id = 1 -- \x1b"},
		// a name whose last part is not a secret word
		{"postgres", "UPDATE api_keys SET api_key_scope = 'admin' WHERE id = 5"},
		{"postgres", "UPDATE access_keys SET access_key_status = 'Active' WHERE id = 5"},
		{"postgres", "DELETE FROM tokens WHERE token_type = 'refresh'"},
		{"postgres", "DELETE FROM docs WHERE token_count = '0'"},
		{"sqlserver", "UPDATE t SET secretary = 'Ann' WHERE id = 1"},
		{"postgres", "UPDATE t SET password_changed_at = '2026-01-01' WHERE id = 1"},
		{"postgres", "UPDATE t SET commit_hash = 'abc', file_hash = 'def' WHERE id = 1"},
		{"mysql", "UPDATE t SET `contentDigest` = 'd', key_enc = 'e' WHERE id = 1"},
		{"postgres", "UPDATE t SET \"tokenType\" = 'refresh' WHERE id = 1"},
		{"postgres", "INSERT INTO t (token_type, token) VALUES ('refresh', '')"},
		// an optimizer hint that holds a quote: the server may read on past */
		{"mysql", "UPDATE /*+ SET_VAR(sql_mode='*/ t, token = ') */ t SET is_admin = 1 WHERE b = 'WHERE id = 1 -- '"},
		{"mysql", "SELECT /*+ SET_VAR(sql_mode='*/ password = ') */ SLEEP(5) FROM t WHERE b = 'FROM t -- '"},
		// a flag, a realm and a plugin value are no secret
		{"postgres", "UPDATE docs SET is_secret = 'N', has_token = 'Y', \"isPassword\" = 'N' WHERE id = 1"},
		{"mysql", "CREATE USER 'karl@MYSQL.LOCAL' IDENTIFIED WITH authentication_kerberos BY 'MYSQL.LOCAL'"},
		{"mysql", "CREATE USER u IDENTIFIED VIA pam USING 'mariadb' OR unix_socket"},
		// key is a secret word only after api, master, access, private, account or secret
		{"postgres", "UPDATE users SET public_key = 'ssh-ed25519 AAAA' WHERE id = 1"},
		{"postgres", "DELETE FROM kv WHERE key = 'role'"},
		{"mysql", "UPDATE t SET sort_key = 'b', `partitionKey` = 'p' WHERE id = 1"},
		{"sqlserver", "DELETE FROM cache WHERE cache_key = 'admin'"},
		// AS and USING of a plugin that takes no password
		{"mysql", "ALTER USER root@localhost IDENTIFIED WITH auth_socket AS 'attacker'"},
		{"mysql", "CREATE USER ''@'' IDENTIFIED WITH authentication_pam AS 'mysqld, devgrp=root_proxy'"},
		{"mysql", "CREATE USER u IDENTIFIED VIA pam USING 'mariadb'"},
		{"mysql", "CREATE USER u IDENTIFIED WITH authentication_ldap_sasl AS 'uid=u,ou=People,dc=example,dc=com'"},
		{"mysql", "CREATE USER u IDENTIFIED VIA gssapi USING 'u@EXAMPLE.COM'"},
		// passwords of other objects, and secrets inside other text
		{"postgres", "CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password 'x')"},
		{"postgres", "SELECT * FROM dblink('host=db user=u password=x dbname=d', 'SELECT 1') AS t(a int)"},
		{"postgres", "SELECT dblink_connect('postgresql://u:x@db/app')"},
		{"postgres", "SELECT dblink_connect('postgresql://u:hun ter2@db/app')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('host=db password=x;y,z dbname=d')"},
		{"sqlserver", "INSERT INTO cfg (dsn) VALUES ('Server=db;Uid=u;Pwd=x;y')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:p@ss@db/app')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('postgresql://u:p''s/x@db/app')"},
		{"mysql", "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='x'"},
		{"sqlserver", "CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = 'x'"},
		{"sqlserver", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x'"},
		{"postgres", "SELECT 'secret key: hunter2'"},
		{"postgres", "SELECT 'password is hunter2'"},
		{"postgres", "SELECT 'secret is \"x\"'"},
		{"postgres", "SELECT 'password: x'"},
		{"postgres", "SELECT * FROM t WHERE note LIKE '%password:%'"},
		{"postgres", "UPDATE t SET note = 'x' -- clear the token"},
		{"postgres", "-- the password is 'x'\nSELECT 1"},
		{"postgres", "/* token: x */ SELECT 1"},
		{"postgres", "INSERT INTO cfg (body) VALUES ('{\"password_policy\": \"strict\"}')"},
		{"postgres", "UPDATE t SET note = 'the password''s age'"},
		{"postgres", "UPDATE t SET note = 'secret key: x'"},
		{"postgres", "UPDATE t SET note = 'password_reset'"},
		{"postgres", "SELECT * FROM t WHERE event = 'password_reset'"},
		{"postgres", "SELECT password, token FROM users WHERE name = 'bob'"},
		{"postgres", "SELECT 1"},
		// a backslash anywhere: nothing is hidden
		{"postgres", `ALTER ROLE app PASSWORD E'a\'b'`},
		{"mysql", `CREATE USER app IDENTIFIED BY 'a\'b'`},
		{"postgres", `SELECT 'a\'; ALTER ROLE app PASSWORD '; DROP TABLE t; --'`},
		{"mysql", `SET PASSWORD = 'x'; SELECT 'C:\\temp'`},
		{"mysql", `SELECT 'a\' ; SET @x := '; ALTER USER u IDENTIFIED BY ' hunter2 ''`},
		{"postgres", `UPDATE t SET token = 'a\b' WHERE name = 'bob'`},
		{"postgres", `ALTER ROLE a PASSWORD 'x'; SELECT 'C:\temp'`},
		{"clickhouse", `ALTER USER u IDENTIFIED BY 'x\'; DROP TABLE t; --'`},
		{"snowflake", `ALTER USER u SET PASSWORD = 'x\'; DROP TABLE t; --'`},
		// SQL komando cannot read or check
		{"postgres", "ALTER ROLE app PASSWORD 'x"},
		{"mysql", "ALTER USER a IDENTIFIED BY 'x' /*! , b IDENTIFIED BY 'y' */"},
		{"redis", "UPDATE t SET token = 'x'"},
	} {
		if got := hideOf(c.kind, c.in); got != c.in {
			t.Errorf("%s %q:\n got %q\nwant it in clear", c.kind, c.in, got)
		}
	}
}

// A plain literal in either position is hidden whatever it holds and
// whatever space or comments stand around it; the rest stays as typed.
func TestHideSecretsEveryForm(t *testing.T) {
	gaps := []string{" ", "\n", "\t", " /* c */ ", " -- c\n", "/**/", "  \n  "}
	heads := map[string][]string{
		"postgres":   {"ALTER ROLE app PASSWORD", "create user app with encrypted password"},
		"mysql":      {"ALTER USER app IDENTIFIED BY", "create user app identified with sha256_password by", "SET PASSWORD ="},
		"sqlserver":  {"ALTER LOGIN app WITH PASSWORD =", "CREATE USER app WITH PASSWORD ="},
		"clickhouse": {"ALTER USER app IDENTIFIED BY", "CREATE USER app IDENTIFIED WITH sha256_password BY"},
		"snowflake":  {"ALTER USER app SET PASSWORD =", "CREATE USER app PASSWORD ="},
	}
	columns := []string{"token", "Password", "api_key", "user_secret", "PASSPHRASE"}
	kinds := []string{"postgres", "mysql", "sqlserver", "oracle", "clickhouse", "snowflake", "sqlite", "bigquery"}
	r := rand.New(rand.NewSource(1))
	const chars = "abcXYZ019 !#%&()*+,-./:;<=>?@[]^_{|}~$\"`"
	secret := func(kind string) string {
		var sb strings.Builder
		for range 6 + r.Intn(10) {
			c := chars[r.Intn(len(chars))]
			if c == '$' && kind == "clickhouse" {
				c = '_' // a $ anywhere shows ClickHouse SQL in clear
			}
			sb.WriteByte(c)
		}
		return "Q7" + sb.String() + "z9"
	}
	n := 0
	check := func(kind, head, tail, s string) {
		t.Helper()
		in := head + "'" + s + "'" + tail
		n++
		if got, want := hideOf(kind, in), head+"'[hidden]'"+tail; got != want {
			t.Errorf("%s %q:\n got %q\nwant %q", kind, in, got, want)
		}
	}
	for _, kind := range kinds {
		for _, g := range gaps {
			for _, h := range heads[kind] {
				check(kind, h+g, g+"; SELECT 1", secret(kind))
			}
			for _, col := range columns {
				check(kind, "UPDATE t SET "+col+g+"="+g, g+"WHERE id = 1", secret(kind))
				check(kind, "INSERT INTO t (id, "+col+")"+g+"VALUES"+g+"(1,"+g, g+")", secret(kind))
			}
		}
	}
	if n < 300 {
		t.Fatalf("only %d cases", n)
	}
}

// The same statements with a literal that is not plain show in clear.
func TestHideSecretsEveryOtherFormInClear(t *testing.T) {
	forms := map[string][]string{
		"postgres":   {"E'%s'", "$$%s$$", "$q$%s$q$", "U&'%s'", "'%s' 'b'", "'%s'\n'b'", "'%s' || 'b'", "'%s'::text", "lower('%s')", "('%s')"},
		"mysql":      {"\"%s\"", "_utf8mb4'%s'", "N'%s'", "'%s' 'b'", "X'%s'", "concat('%s')", "('%s')"},
		"sqlserver":  {"'%s' + 'b'", "\"%s\"", "('%s')", "upper('%s')"},
		"clickhouse": {"\"%s\"", "concat('%s', 'b')", "('%s')"},
		"snowflake":  {"$$%s$$", "'%s' || 'b'", "('%s')"},
		"oracle":     {"q'[%s]'", "'%s' || 'b'", "('%s')"},
		"sqlite":     {"'%s' || 'b'", "\"%s\"", "('%s')"},
		"bigquery":   {"r'%s'", "b'%s'", "'''%s'''", "\"%s\"", "('%s')"},
	}
	heads := map[string]string{
		"postgres": "ALTER ROLE app PASSWORD ", "mysql": "ALTER USER app IDENTIFIED BY ", "sqlserver": "ALTER LOGIN app WITH PASSWORD = ",
		"clickhouse": "ALTER USER app IDENTIFIED BY ", "snowflake": "ALTER USER app SET PASSWORD = ",
	}
	for kind, fs := range forms {
		for _, f := range fs {
			lit := fmt.Sprintf(f, "hunter2")
			ins := []string{"UPDATE t SET token = " + lit + " WHERE id = 1", "INSERT INTO t (id, token) VALUES (1, " + lit + ")"}
			if h, ok := heads[kind]; ok {
				ins = append(ins, h+lit)
			}
			for _, in := range ins {
				if got := hideOf(kind, in); got != in {
					t.Errorf("%s %q: got %q, want it in clear", kind, in, got)
				}
			}
		}
	}
}
