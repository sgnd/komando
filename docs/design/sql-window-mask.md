# The statement window: where a literal shows as [hidden]

The approval window shows the SQL of `database KIND query` whole. It hides a password literal in user statements and a plain literal
for a secret-named column: their content shows as `[hidden]`. The rest of
the statement shows in clear, and the statement runs as typed. This page
is the list of those two positions per engine; `driver.HideSecrets`
follows it, and its tests have one row per position and per form it does
not cover.

The rule: the window hides a literal only where it is a stored or compared
value that cannot become code. Anything komando is not sure of shows in
clear, so the window never hides text that runs.

## When nothing is hidden

Whatever the positions below say, the whole text shows in clear when:

| Condition | Why |
|---|---|
| The text holds a backslash anywhere | Whether `\'` ends a literal depends on server settings (`standard_conforming_strings`, `NO_BACKSLASH_ESCAPES`, ClickHouse and BigQuery escapes) |
| komando's lexer or `ClassifySQL` refuses the text | komando cannot say where its literals start and end |
| MySQL and MariaDB: an optimizer hint `/*+ ... */` holds `'`, `"` or a backtick | MySQL reads quoted text inside a hint, so a `*/` there does not end it; komando cannot tell where the hint ends, and its lexer refuses the text (so `ClassifySQL` does too) |
| ClickHouse: the text holds `$` | ClickHouse reads `$$...$$` and `$tag$...$tag$` as text; komando's ClickHouse lexer does not |
| The text holds a control character other than tab, `\n` and `\r\n` (a NUL, a lone `\r`, 0x7f, U+0085), or U+2028 or U+2029 | A server may end a line comment there where komando does not (MySQL and SQLite at a NUL, perhaps SQL Server at a control character), and a quote inside the server's comment would open a literal over the next line. komando's SQL Server, Oracle, Snowflake and BigQuery lexers refuse a line comment that ends there |
| The kind has no SQL dialect in komando | Nothing to read it with |
| A statement is neither a position 1 statement nor a plain statement (below) | It could read a hidden value back and run it, or write it to a file: `COPY ... PROGRAM`, `PREPARE ... FROM @v`, `EXEC`, `DO`, `CALL`, `SET`, `CREATE FUNCTION`, `ATTACH`, `DROP` ... MySQL keeps `IDENTIFIED WITH plugin AS 'x'` as typed, so even a password can be read back |

## The literal itself

Only a plain literal is hidden:

| Engine | Plain literal | Shown in clear |
|---|---|---|
| postgres | `'...'` | `E'...'`, `U&'...'`, `$$...$$`, `$tag$...$tag$`, `B'...'`, `X'...'` |
| mysql (and mariadb) | `'...'` | `"..."` (a name under `ANSI_QUOTES`), `_charset'...'`, `N'...'`, `X'...'`, `0x...` |
| sqlserver | `'...'`, `N'...'` | `"..."`, `0x...` |
| oracle | `'...'` | `q'[...]'`, `nq'...'`, `"..."`, a bare word |
| clickhouse | `'...'` with no `'` inside | `''` inside, `"..."`, heredocs |
| snowflake | `'...'` | `$$...$$` |
| sqlite | `'...'` | `"..."`, `X'...'` |
| bigquery | `'...'` with no `'` inside | `'''...'''`, `r'...'`, `b'...'`, `"..."` |

and only when it stands alone: no name or quote is written against its
opening quote, and the token after it is not another literal (Postgres
joins `'a'` and `'b'` on the next line, MySQL joins `'a' 'b'`). An empty
literal (`''`) shows as it is.

## Position 1: the password of a user, role or login statement

| Engine | Statement | The hidden literal |
|---|---|---|
| postgres | `CREATE` or `ALTER` `ROLE` or `USER` name (not `USER MAPPING`), with no `SET`, `RESET` or `RENAME` | after `PASSWORD` or `ENCRYPTED PASSWORD` |
| mysql | `CREATE USER`, `ALTER USER`, `GRANT` | after `IDENTIFIED BY`, `IDENTIFIED BY PASSWORD`, `IDENTIFIED WITH`/`VIA` plugin `BY`; after `AS`/`USING` only for a plugin whose value is a password hash (`mysql_native_password`, `caching_sha2_password`, `sha256_password`, `mysql_old_password`, `ed25519`, `parsec`); the same after each further `OR` plugin (MariaDB); the literal inside MariaDB's `PASSWORD('x')` in those places; and after `REPLACE` that follows such a literal. The `AS`/`USING` value of any other plugin (`auth_socket`, `unix_socket`, `authentication_pam`, `pam`, `gssapi`, `authentication_ldap_*`) and the `BY` value of `authentication_kerberos` (a realm) name who may log in and show in clear |
| mysql | `SET PASSWORD [FOR user] =` | the literal after `=` or inside `PASSWORD('x')` there, and after `REPLACE` that follows it |
| sqlserver | `CREATE`/`ALTER` `LOGIN`, `USER`, `APPLICATION ROLE` name `WITH` options, the option list running to the end of the statement (SQL Server needs no semicolon before the next one) | after `PASSWORD =` and `OLD_PASSWORD =` in the option list |
| clickhouse | `CREATE USER`, `ALTER USER` | after `IDENTIFIED BY` and `IDENTIFIED WITH` type `BY`, and each further `, type BY`, with `VALID UNTIL 'date'` between them |
| snowflake | `CREATE [OR REPLACE] USER [IF NOT EXISTS]` name props; `ALTER USER [IF EXISTS]` name `SET` props, the props (`NAME = value`, a value in parentheses, a dotted name such as `db.public`, a signed or decimal number, `WITH TAG (...)`) running to the end | the value of `PASSWORD =` in the props |
| oracle | none: `IDENTIFIED BY` takes a name, not a literal | shown in clear |
| sqlite, bigquery | no such statement | |

## Position 2: a plain literal as the whole value of a secret-named column

A column is secret-named when the last part of its name is `password`,
`passwd`, `pwd`, `secret`, `token` or `passphrase`, or `key` after `api`,
`master`, `access`, `private`, `account` or `secret` (also written as one
word: `apikey`, `secretkey`), or `hash`, `digest` or `enc` when an earlier
part is `password`, `passwd`, `pwd`, `secret` or `token`, in any case. A
name whose first part is `is` or `has` is a flag and never secret-named.
The name is cut into parts at `_` and at changes of case:

| Name | Last part | Hidden |
|---|---|---|
| `token`, `refresh_token`, `PASSWORD`, `"clientSecret"`, `user_secret` | `token`, `password`, `secret` | yes |
| `api_key`, `"apiKey"`, `apikey`, `secret_key`, `PRIVATE_KEY`, `master_key` | `key` after `api`, `secret`, `private`, `master`; `apikey` | yes |
| `password_hash`, `passwd_digest`, `token_enc`, `"passwordHash"` | `hash`, `digest`, `enc` after `password`, `passwd`, `token` | yes |
| `token_type`, `"tokenType"`, `token_count`, `api_key_scope`, `access_key_status`, `password_changed_at`, `secretary` | `type`, `count`, `scope`, `status`, `at`, `secretary` | no |
| `commit_hash`, `file_hash`, `"contentDigest"`, `key_enc` | `hash`, `digest`, `enc` with no `password`, `passwd`, `pwd`, `secret` or `token` before | no |
| `key`, `public_key`, `sort_key`, `cache_key`, `"partitionKey"` | `key` alone or after another word | no |
| `is_secret`, `has_token`, `"isPassword"` (but `this_secret` is hidden) | a flag: the first part is `is` or `has` | no |

| Form | The hidden literal |
|---|---|
| `column = 'x'` (`SET`, `WHERE`, `ON`, `HAVING`, a select list), `column` alone or qualified (`t.column`) | the literal, when the token before the column is `SET`, `,`, `WHERE`, `AND`, `OR`, `NOT`, `(`, `ON`, `HAVING`, `SELECT` or `DISTINCT`, and the token after the literal ends the value: the end, `,`, `)`, `WHERE`, `AND`, `OR`, `FROM`, `RETURNING`, `ORDER`, `GROUP`, `HAVING`, `LIMIT`, and in sqlserver `OUTPUT` |
| `INSERT [IGNORE] [INTO] table (columns) VALUES (...), (...)` (also `LOW_PRIORITY`, `HIGH_PRIORITY`, `DELAYED` in mysql, and `REPLACE INTO` in mysql and sqlite) | an item that is one plain literal, in the place of a secret-named column, when every row has as many items as there are columns |

The same in every engine with SQL in komando: postgres, mysql, sqlserver,
oracle, clickhouse, snowflake, sqlite, bigquery.

Position 2 applies only in a plain statement: an `UPDATE`, `DELETE`,
`SELECT`, `INSERT` or `REPLACE INTO` (mysql, sqlite) with no call (a name
before `(`, other than `VALUES`, `IN`, `WHERE`, `AND`, `OR`, `NOT`, `ON`,
`HAVING`, `SELECT`, `SET` and the column list of `INSERT`), no `CASE`, no
variable or parameter (`@`, `$`, `:`, `?`), no concatenation (`||`, `+`),
and no word after its first that starts another statement or writes a
file (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `REPLACE`, `EXEC`,
`EXECUTE`, `CALL`, `DO`, `DECLARE`, `PREPARE`, `CREATE`, `ALTER`, `DROP`,
`TRUNCATE`, `GRANT`, `REVOKE`, `COPY`, `BEGIN`, `IF`, `WHILE`, `PRINT`,
`WAITFOR`, `USE`, `OUTFILE`, `DUMPFILE`). So a subquery, `UNION`, `FOR
UPDATE`, `ON DUPLICATE KEY UPDATE` and `ON CONFLICT DO` show in clear.

## Always in clear

Everything else, for example: a value built by a function (other than
MariaDB's `PASSWORD('x')` in position 1), `CASE`, a cast,
a subquery or `||`; a comparison other than `=` (`LIKE`, `<>`, `!=`, `IN`);
a variable (`@token`, `token :=`, Snowflake `SET token`); settings
(`set_config`, `SET app.token`); text that runs (`EXECUTE`, `DO`,
`cron.schedule`, `COPY ... PROGRAM`); passwords of other objects (`CREATE
USER MAPPING`, `CREATE CREDENTIAL`, `MASTER KEY`, replication sources,
stages, ClickHouse table functions); a password inside a connection string
or URL; comments and quoted text that name a secret; Oracle passwords.

## What the window cannot see

SQL from a file or standard input (`database KIND query --file`) is shown
as a body, whole and in clear: the two positions apply only to the SQL
argument of the command line.

A column whose stored value the database itself runs later (a trigger or a
job of the schema that executes a `token` column) is out of the window's
sight: the value is hidden as any secret-named column value. komando does
not read the schema. The same holds for a hidden value that a later,
separate command reads back and runs: the window of that command shows
what it runs, not what was stored before.
