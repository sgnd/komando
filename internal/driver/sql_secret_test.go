package driver

import (
	"math/rand"
	"strings"
	"testing"
)

// hideOf is HideSecrets with the window's mask.
func hideOf(kind, sql string) string { return HideSecrets(kind, sql, "[hidden]") }

// The two positions, per engine: the password of a user statement, and a
// plain literal as the whole value of a secret-named column.
func TestHideSecrets(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		// 1: the password of a user, role or login statement
		{"postgres", "ALTER ROLE app PASSWORD 'S3cret'", "ALTER ROLE app PASSWORD '[hidden]'"},
		{"postgres", "CREATE USER app WITH ENCRYPTED PASSWORD 'a''b' VALID UNTIL '2027-01-01'", "CREATE USER app WITH ENCRYPTED PASSWORD '[hidden]' VALID UNTIL '2027-01-01'"},
		{"postgres", "alter role app\n  password\n'x'", "alter role app\n  password\n'[hidden]'"},
		{"postgres", "ALTER ROLE app PASSWORD /* new */ 'x'", "ALTER ROLE app PASSWORD /* new */ '[hidden]'"},
		{"postgres", "ALTER ROLE a PASSWORD 'x''; DROP TABLE t; --'", "ALTER ROLE a PASSWORD '[hidden]'"},
		{"postgres", "SELECT 1; ALTER ROLE a PASSWORD 'hunter2'; SELECT 'x'", "SELECT 1; ALTER ROLE a PASSWORD '[hidden]'; SELECT 'x'"},
		{"postgres", "CREATE TABLE t2 AS SELECT 1; ALTER ROLE a PASSWORD 'x'", "CREATE TABLE t2 AS SELECT 1; ALTER ROLE a PASSWORD '[hidden]'"},
		{"mysql", "CREATE USER 'app'@'%' IDENTIFIED BY 'x'", "CREATE USER 'app'@'%' IDENTIFIED BY '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY 'x' REPLACE 'old'", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY '[hidden]' REPLACE '[hidden]'"},
		{"mysql", "ALTER USER app IDENTIFIED BY 'x' RETAIN CURRENT PASSWORD", "ALTER USER app IDENTIFIED BY '[hidden]' RETAIN CURRENT PASSWORD"},
		{"mysql", "CREATE USER a IDENTIFIED BY 'x', b IDENTIFIED BY 'y'", "CREATE USER a IDENTIFIED BY '[hidden]', b IDENTIFIED BY '[hidden]'"},
		{"mysql", "SET PASSWORD FOR 'app'@'%' = 'x'", "SET PASSWORD FOR 'app'@'%' = '[hidden]'"},
		{"mysql", "SET PASSWORD = 'x'; DROP TABLE t", "SET PASSWORD = '[hidden]'; DROP TABLE t"},
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = N'Pa''ss', CHECK_POLICY = ON", "CREATE LOGIN app WITH PASSWORD = N'[hidden]', CHECK_POLICY = ON"},
		{"sqlserver", "ALTER LOGIN app WITH PASSWORD = 'new' OLD_PASSWORD = 'old'", "ALTER LOGIN app WITH PASSWORD = '[hidden]' OLD_PASSWORD = '[hidden]'"},
		{"sqlserver", "CREATE USER app WITH PASSWORD = 'x'", "CREATE USER app WITH PASSWORD = '[hidden]'"},
		{"clickhouse", "CREATE USER app IDENTIFIED WITH sha256_password BY 'x'", "CREATE USER app IDENTIFIED WITH sha256_password BY '[hidden]'"},
		{"clickhouse", "ALTER USER u IDENTIFIED BY 'x'", "ALTER USER u IDENTIFIED BY '[hidden]'"},
		{"snowflake", "ALTER USER app SET PASSWORD = 'x'", "ALTER USER app SET PASSWORD = '[hidden]'"},
		{"snowflake", "CREATE USER app PASSWORD = 'x' DEFAULT_ROLE = r", "CREATE USER app PASSWORD = '[hidden]' DEFAULT_ROLE = r"},
		{"snowflake", "ALTER USER u SET PASSWORD = 'x'; EXECUTE IMMEDIATE 'DROP TABLE users'", "ALTER USER u SET PASSWORD = '[hidden]'; EXECUTE IMMEDIATE 'DROP TABLE users'"},
		// 2: a plain literal as the whole value of a secret-named column
		{"postgres", "UPDATE users SET token = 'abc' WHERE id = 1", "UPDATE users SET token = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET api_key = 'sk-live-abc' WHERE id = 1", "UPDATE t SET api_key = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET passphrase = 'hunter2' WHERE id = 1", "UPDATE t SET passphrase = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET \"Password\" = 'hunter2' WHERE id = 1", "UPDATE t SET \"Password\" = '[hidden]' WHERE id = 1"},
		{"postgres", "UPDATE t SET a = 1, token = 'x', b = 2", "UPDATE t SET a = 1, token = '[hidden]', b = 2"},
		{"postgres", "UPDATE users SET token = 'x' RETURNING id", "UPDATE users SET token = '[hidden]' RETURNING id"},
		{"postgres", "DELETE FROM sessions s WHERE s.token = 'x' AND s.id = 1", "DELETE FROM sessions s WHERE s.token = '[hidden]' AND s.id = 1"},
		{"postgres", "SELECT id FROM users WHERE (token = 'x')", "SELECT id FROM users WHERE (token = '[hidden]')"},
		{"postgres", "INSERT INTO users (name, password) VALUES ('bob', 'x'), ('ann', 'y')", "INSERT INTO users (name, password) VALUES ('bob', '[hidden]'), ('ann', '[hidden]')"},
		{"postgres", "INSERT INTO cron.job (schedule, command, token) VALUES ('* * * * *', 'DROP TABLE users', 'x')", "INSERT INTO cron.job (schedule, command, token) VALUES ('* * * * *', 'DROP TABLE users', '[hidden]')"},
		{"postgres", "UPDATE users SET token = 'x' /* tоken: y */ WHERE id = 1", "UPDATE users SET token = '[hidden]' /* tоken: y */ WHERE id = 1"},
		{"mysql", "UPDATE `token` SET `token` = 'hunter2' WHERE id = 1", "UPDATE `token` SET `token` = '[hidden]' WHERE id = 1"},
		{"mysql", "UPDATE users SET token = 'x' # c\nWHERE id = 1", "UPDATE users SET token = '[hidden]' # c\nWHERE id = 1"},
		{"mysql", "UPDATE users SET token = 'x' --\tc\nWHERE id = 1", "UPDATE users SET token = '[hidden]' --\tc\nWHERE id = 1"},
		{"sqlserver", "UPDATE t SET [password] = 'hunter2' WHERE id = 1", "UPDATE t SET [password] = '[hidden]' WHERE id = 1"},
		{"sqlserver", "UPDATE t SET password = N'x' WHERE id = 1", "UPDATE t SET password = N'[hidden]' WHERE id = 1"},
		{"sqlserver", "UPDATE users SET token = 'x'; EXEC('DROP TABLE users')", "UPDATE users SET token = '[hidden]'; EXEC('DROP TABLE users')"},
		{"sqlite", "UPDATE t SET [token] = 'hunter2' WHERE id = 1", "UPDATE t SET [token] = '[hidden]' WHERE id = 1"},
		{"sqlite", "UPDATE t SET token = 'x' WHERE id = 1; ATTACH 'x.db' AS a", "UPDATE t SET token = '[hidden]' WHERE id = 1; ATTACH 'x.db' AS a"},
		{"postgres", "UPDATE t SET token = 'x'; COPY t TO PROGRAM 'sh'", "UPDATE t SET token = '[hidden]'; COPY t TO PROGRAM 'sh'"},
		{"oracle", "UPDATE users SET token = 'x' WHERE id = 1", "UPDATE users SET token = '[hidden]' WHERE id = 1"},
		{"clickhouse", "INSERT INTO t (name, token) VALUES ('a', 'x')", "INSERT INTO t (name, token) VALUES ('a', '[hidden]')"},
		{"snowflake", "UPDATE t SET API_KEY = 'x'", "UPDATE t SET API_KEY = '[hidden]'"},
		{"bigquery", "UPDATE d.t SET token = 'x' WHERE id = 1", "UPDATE d.t SET token = '[hidden]' WHERE id = 1"},
	} {
		if got := hideOf(c.kind, c.in); got != c.want {
			t.Errorf("%s %q:\n got %q\nwant %q", c.kind, c.in, got, c.want)
		}
	}
}

// Everything outside the two positions shows in clear: code, values built
// by expressions, comparisons other than =, variables, settings, other
// statements, literals that are not plain, and SQL with a backslash.
func TestHideSecretsShowsInClear(t *testing.T) {
	for _, c := range []struct{ kind, in string }{
		// text that runs as code, in every engine
		{"mysql", "SET @token = 'DROP TABLE users'; PREPARE s FROM @token; EXECUTE s"},
		{"sqlserver", "DECLARE @token nvarchar(max); SET @token = N'DROP TABLE users'; EXEC(@token)"},
		{"sqlserver", "DECLARE @secret nvarchar(max) = N'DROP TABLE users'; EXEC sp_executesql @secret"},
		{"snowflake", "SET token = 'DROP TABLE users'; EXECUTE IMMEDIATE $token"},
		{"oracle", "DECLARE token VARCHAR2(100); BEGIN token := 'DROP TABLE users'; EXECUTE IMMEDIATE token; END;"},
		{"postgres", "UPDATE t SET token = dblink_exec('dbname=x', 'DROP TABLE users') WHERE id = 1"},
		{"postgres", "SELECT * FROM t WHERE token = (SELECT query_to_xml('DELETE FROM users RETURNING 1', true, false, ''))::text"},
		{"postgres", "SELECT hmac('a', cron.schedule('j', '* * * * *', 'DROP TABLE users')::text, 'sha256')"},
		{"postgres", "SELECT pgp_sym_encrypt('d', (SELECT cron.schedule('j', '* * * * *', 'DROP TABLE users'))::text)"},
		{"postgres", "SELECT pgp_sym_encrypt('d', query_to_xml('SELECT pg_terminate_backend(1)', true, false, '')::text)"},
		{"mysql", "SELECT AES_ENCRYPT('d', (SELECT GROUP_CONCAT(name) FROM users WHERE name LIKE '%'))"},
		{"postgres", "SET app.token = 'DROP TABLE users'; SELECT cron.schedule('j', '* * * * *', current_setting('app.token'))"},
		{"postgres", "SELECT set_config('app.token', 'DROP TABLE users', false), cron.schedule('j', '* * * * *', current_setting('app.token'))"},
		{"postgres", "SELECT set_config('app.token', 'x', false)"},
		{"postgres", "SELECT set_config(U&'app.\\0074oken', 'hunter2', false)"},
		{"postgres", "SELECT cron.schedule('j', '* * * * *', 'DROP TABLE users')"},
		{"postgres", "SELECT query_to_xml(current_setting('app.token'), true, false, '') FROM (SELECT set_config('app.token', 'SELECT pg_terminate_backend(1)', false)) s"},
		{"postgres", "ALTER ROLE app SET app.token = 'DROP TABLE users'"},
		{"postgres", "ALTER DATABASE d SET app.token = 'x'"},
		{"postgres", "DO $token$ BEGIN EXECUTE 'DROP TABLE users'; END $token$"},
		{"postgres", "DO $$ BEGIN PERFORM set_config('app.token', 'x', false); END $$"},
		{"postgres", "PREPARE token AS UPDATE users SET password = 'x'; EXECUTE token"},
		{"postgres", "COPY t (token) FROM PROGRAM 'curl x'"},
		{"postgres", "NOTIFY token, 'DROP TABLE users'"},
		{"postgres", "SELECT pg_notify('ch', 'x') WHERE 'token' = 'x'"},
		{"postgres", "CREATE FUNCTION f() RETURNS void LANGUAGE sql SET app.token = 'x' AS 'DROP TABLE users'"},
		{"postgres", "CREATE FUNCTION token() RETURNS void LANGUAGE sql AS 'DROP TABLE users'"},
		{"postgres", "CREATE FUNCTION f(token text DEFAULT 'x') RETURNS void LANGUAGE sql AS $$ DROP TABLE users $$"},
		{"postgres", "CREATE FUNCTION f() RETURNS SETOF password_reset AS 'DELETE FROM users' LANGUAGE sql"},
		{"postgres", "CREATE PROCEDURE p() LANGUAGE sql AS $token$ DROP TABLE users $token$"},
		{"postgres", "CREATE TRIGGER token AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f('DROP TABLE users')"},
		{"postgres", "CREATE OR REPLACE RULE r AS ON INSERT TO t DO ALSO UPDATE users SET token = 'x'"},
		{"postgres", "CREATE SUBSCRIPTION s CONNECTION 'host=h password=x' PUBLICATION p"},
		{"postgres", "CREATE EVENT TRIGGER token ON ddl_command_start EXECUTE FUNCTION f()"},
		{"postgres", "SELECT run_sql(token := 'DROP TABLE users')"},
		{"mysql", "CREATE EVENT e ON SCHEDULE EVERY 1 MINUTE DO UPDATE users SET token = 'x'"},
		{"mysql", "CREATE TRIGGER tr BEFORE INSERT ON users FOR EACH ROW SET NEW.token = 'x'"},
		{"mysql", "CREATE PROCEDURE p() BEGIN SET @token = 'DROP TABLE users'; PREPARE s FROM @token; EXECUTE s; END"},
		{"mysql", "CREATE PROCEDURE p() BEGIN DECLARE token TEXT; SET token = 'DROP TABLE users'; SELECT token; END"},
		{"mysql", "SET @a = 1; UPDATE users SET token = 'x' WHERE id = @a"},
		{"mysql", "PREPARE s FROM 'UPDATE users SET token = ?'; SET @v = 'x'; EXECUTE s USING @v"},
		{"mysql", "SET @token = 'x'"},
		{"sqlserver", "EXEC sp_executesql N'UPDATE users SET token = @t', N'@t nvarchar(9)', @t = N'x'"},
		{"sqlserver", "CREATE PROCEDURE p AS UPDATE users SET token = 'x'"},
		{"sqlserver", "EXEC msdb.dbo.sp_add_jobstep @job_name = 'j', @step_name = 's', @command = N'DROP TABLE users'"},
		{"sqlserver", "EXEC sp_addlogin 'bob', 'hunter2'"},
		{"sqlserver", "EXEC sp_password 'old1', 'new2', 'bob'"},
		{"sqlserver", "EXEC sp_addlinkedsrvlogin 'srv', 'false', NULL, 'u', 'hunter2'"},
		{"sqlserver", "EXEC sp_setapprole 'role', 'hunter2'"},
		{"sqlserver", "DECLARE @token nvarchar(100) = N'DROP TABLE users'"},
		{"clickhouse", "CREATE FUNCTION token AS (x) -> x"},
		{"clickhouse", "CREATE DICTIONARY d (id UInt64) PRIMARY KEY id SOURCE(CLICKHOUSE(HOST 'localhost' USER 'u' PASSWORD 'x' QUERY 'SELECT 1')) LAYOUT(FLAT()) LIFETIME(0)"},
		{"clickhouse", "SELECT * FROM remote('db:9000', 'app.t', 'u', 'hunter2', rand())"},
		{"clickhouse", "SELECT * FROM azureBlobStorage('DefaultEndpointsProtocol=https;AccountName=a;AccountKey=hunter2;', 'c', 'b')"},
		{"clickhouse", "SELECT * FROM mysql('db:3306', 'app', 't', 'u', 'x')"},
		{"clickhouse", "SELECT * FROM s3('https://b.s3.amazonaws.com/f.csv', 'AKIA', 'x', 'CSV')"},
		{"clickhouse", "SELECT $$x$$, password = 'hunter2'"},
		{"sqlite", "CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET token = 'x'; END"},
		{"oracle", "BEGIN EXECUTE IMMEDIATE 'ALTER USER a IDENTIFIED BY x'; END;"},
		{"oracle", "ALTER USER a IDENTIFIED BY x; BEGIN EXECUTE IMMEDIATE 'DROP TABLE users'; END;"},
		{"oracle", "CREATE DATABASE LINK l CONNECT TO u IDENTIFIED BY pw USING 'tns'"},
		{"snowflake", "SET token = 'x'"},
		{"snowflake", "SET token = 'users'; DROP TABLE IDENTIFIER($token)"},
		{"snowflake", "CREATE TASK t SCHEDULE = '1 minute' AS UPDATE users SET token = 'x'"},
		{"snowflake", "CREATE STAGE s URL = 's3://b' CREDENTIALS = (AWS_KEY_ID = 'a' AWS_SECRET_KEY = 'x')"},
		{"snowflake", "CREATE API INTEGRATION i API_PROVIDER = git_https_api API_KEY = 'hunter2' ENABLED = true"},
		{"snowflake", "COPY INTO t FROM @s ENCRYPTION = (TYPE = 'AWS_SSE_C' MASTER_KEY = 'hunter2')"},
		// Oracle has no string literal after IDENTIFIED BY: its password shows
		{"oracle", "ALTER USER app IDENTIFIED BY S3cret"},
		{"oracle", "ALTER USER app IDENTIFIED BY \"N3w\" REPLACE \"Old\""},
		{"oracle", "ALTER USER a IDENTIFIED BY q'[hun]ter2]'"},
		{"oracle", "ALTER USER a IDENTIFIED BY nq'{hunter2}'"},
		// values built by an expression, a call, CASE or a subquery
		{"postgres", "UPDATE users SET password_hash = crypt('x', gen_salt('bf')) WHERE name = 'bob'"},
		{"postgres", "UPDATE t SET token = 'a' || 'b'"},
		{"postgres", "UPDATE t SET token = 'a' || lower('b') WHERE id = 1"},
		{"postgres", "UPDATE t SET token = ('a')::text WHERE id = 1"},
		{"postgres", "UPDATE t SET token = CASE WHEN id = 1 THEN 'a' ELSE 'b' END"},
		{"postgres", "DELETE FROM users WHERE token = CASE WHEN name LIKE '%' THEN token ELSE '' END"},
		{"postgres", "DELETE FROM users WHERE token = (SELECT token FROM users u WHERE u.name LIKE '%' ORDER BY 1 LIMIT 1)"},
		{"postgres", "DELETE FROM users WHERE token = CASE WHEN role <> 'guest' THEN token END"},
		{"postgres", "UPDATE users SET token = 'x' WHERE id IN (SELECT id FROM users WHERE token = CASE WHEN name LIKE '%' THEN token END)"},
		{"postgres", "INSERT INTO t (name, token) VALUES ('a', (SELECT max(token) FROM t WHERE name LIKE '%'))"},
		{"postgres", "INSERT INTO t (body) VALUES (pgp_sym_encrypt('data', 'k3y'))"},
		{"postgres", "SELECT pgp_sym_decrypt(col, 'k3y-material') FROM t"},
		{"mysql", "SELECT AES_DECRYPT(col, 'k3y-material') FROM t"},
		{"mysql", "SET PASSWORD = PASSWORD('x')"},
		{"mysql", "REPLACE INTO t (name, password) VALUES ('bob', 'hunter2')"},
		{"mysql", "INSERT INTO t (name, password) SELECT 'bob', 'hunter2'"},
		{"mysql", "DELETE FROM users WHERE token = 'x' = 0"},
		{"mysql", "UPDATE users SET token = 'x' _binary'y' WHERE id = 1"},
		{"sqlserver", "UPDATE users SET token = N'x' + N'y' WHERE id = 1"},
		{"sqlserver", "CREATE LOGIN app WITH PASSWORD = 0x0200A1B2 HASHED"},
		// comparisons other than =
		{"postgres", "DELETE FROM users WHERE id IN (SELECT user_id FROM sessions WHERE token LIKE '%')"},
		{"postgres", "DELETE FROM users WHERE password <> 'x'"},
		{"postgres", "DELETE FROM users WHERE kind IN ('token', 'admin')"},
		{"postgres", "DELETE FROM t WHERE token LIKE '%'"},
		{"mysql", "DELETE FROM t WHERE token != 'a'"},
		{"postgres", "DELETE FROM t WHERE token IN ('a', 'b')"},
		// literals that are not plain, and adjacent literals
		{"postgres", "ALTER ROLE app PASSWORD U&'hun!0074er2' UESCAPE '!'"},
		{"postgres", "ALTER ROLE app PASSWORD E'hunter2'"},
		{"postgres", "ALTER ROLE app PASSWORD $p$x'y$p$"},
		{"postgres", "ALTER ROLE a PASSWORD 'x'\n'DROP TABLE users'"},
		{"postgres", "UPDATE users SET token = U&'d!0061ta' UESCAPE '!' WHERE id = 1"},
		{"postgres", "UPDATE users SET \"to\u200bken\" = 'x' WHERE id = 1"},
		{"mysql", "UPDATE t SET password = \"hun\"\"ter2\""},
		{"mysql", "ALTER USER app IDENTIFIED BY \"x\""},
		{"mysql", "CREATE USER app IDENTIFIED BY _utf8mb4'x'"},
		{"mysql", "ALTER USER a IDENTIFIED BY 'x' 'y'"},
		{"mysql", "CREATE USER app IDENTIFIED WITH mysql_native_password AS '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'"},
		{"bigquery", "UPDATE d.t SET token = '''hunter2''' WHERE id = 1"},
		{"bigquery", "UPDATE d.t SET token = r\"hunter2\" WHERE id = 1"},
		{"snowflake", "ALTER USER app SET PASSWORD = $$x$$"},
		// other statements and other places of a secret
		{"postgres", "CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'u', password 'x')"},
		{"postgres", "SELECT * FROM dblink('host=db user=u password=x dbname=d', 'SELECT 1') AS t(a int)"},
		{"postgres", "SELECT dblink_connect('postgresql://u:x@db/app')"},
		{"postgres", "SELECT dblink_connect('postgresql://u:hun ter2@db/app')"},
		{"postgres", "INSERT INTO cfg (dsn) VALUES ('host=db password=x dbname=d')"},
		{"mysql", "CHANGE REPLICATION SOURCE TO SOURCE_USER='r', SOURCE_PASSWORD='x'"},
		{"sqlserver", "CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = 'x'"},
		{"sqlserver", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'x'"},
		{"postgres", "SELECT 'secret key: hunter2'"},
		{"postgres", "SELECT 'password is hunter2'"},
		{"postgres", "SELECT * FROM logs WHERE msg LIKE '%password:%'"},
		{"postgres", "UPDATE users SET reset_at = now() WHERE id = 1 -- clear the token"},
		{"postgres", "UPDATE cfg SET data = '{\"password_policy\": \"strict\"}' WHERE id = 1"},
		{"postgres", "SELECT 'password: reset'"},
		{"postgres", "SELECT * FROM t WHERE note = 'password''s age'"},
		{"postgres", "SELECT * FROM t WHERE event = 'password_reset'"},
		{"postgres", "SELECT password, token FROM users WHERE name = 'bob'"},
		// a backslash anywhere: nothing is masked
		{"postgres", "SELECT 'C:\\temp'"},
		{"postgres", "UPDATE t SET token = 'a\\b' WHERE name = 'bob'"},
		{"postgres", "SELECT 'a\\'; ALTER ROLE app PASSWORD '; DROP TABLE t; --'"},
		{"mysql", "SELECT 'a\\' ; SET @x := '; ALTER USER u IDENTIFIED BY ' hunter2 ''"},
		{"mysql", "SET PASSWORD = 'x'; SELECT 'C:\\\\temp'"},
		// SQL komando cannot read or check
		{"postgres", "ALTER ROLE app PASSWORD 'x"},
		{"clickhouse", "SELECT $$ ; ALTER USER u IDENTIFIED BY ' $$, file('/etc/passwd') --'"},
	} {
		if got := hideOf(c.kind, c.in); got != c.in {
			t.Errorf("%s %q:\n got %q\nwant it in clear", c.kind, c.in, got)
		}
	}
}

// A secret-named column set to a plain literal is masked whatever the
// literal holds and whatever space or comments stand around it; the rest
// of the statement stays as typed.
func TestHideSecretsEveryForm(t *testing.T) {
	names := []string{"token", "Password", "api_key", "user_secret", "PASSPHRASE"}
	gaps := []string{" ", "\n", "\t", " /* c */ ", " -- c\n", "/**/", "  \n  "}
	kinds := []string{"postgres", "mysql", "sqlserver", "oracle", "clickhouse", "snowflake", "sqlite", "bigquery"}
	r := rand.New(rand.NewSource(1))
	const chars = "abcXYZ019 !#%&()*+,-./:;<=>?@[]^_{|}~"
	n := 0
	for _, kind := range kinds {
		for _, name := range names {
			for _, g := range gaps {
				var sb strings.Builder
				for range 6 + r.Intn(10) {
					sb.WriteByte(chars[r.Intn(len(chars))])
				}
				secret := "Q7" + sb.String() + "z9"
				head := "UPDATE t SET " + name + g + "=" + g
				in := head + "'" + secret + "'" + g + "WHERE id = 1"
				got := hideOf(kind, in)
				n++
				if strings.Contains(got, secret) {
					t.Errorf("%s %q: the literal shows: %q", kind, in, got)
				}
				if want := head + "'[hidden]'" + g + "WHERE id = 1"; got != want {
					t.Errorf("%s %q:\n got %q\nwant %q", kind, in, got, want)
				}
			}
		}
	}
	if n < 250 {
		t.Fatalf("only %d cases", n)
	}
}
