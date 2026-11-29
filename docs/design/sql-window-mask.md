# The statement window: where a literal shows as [hidden]

The approval window shows the SQL of `database KIND query` and `explain`
whole. It shows the statement in clear, except a literal in two positions,
whose content shows as `[hidden]`. The statement runs as typed. This page
is the list of those positions per engine; `driver.HideSecrets` follows it,
and its tests have one row per position and per form it does not cover.

The rule: the window hides a literal only where it is a stored or compared
value that cannot become code. Anything komando is not sure of shows in
clear: a clear window can show too much, never hide what runs.

## When nothing is hidden

Whatever the positions below say, the whole text shows in clear when:

| Condition | Why |
|---|---|
| The text holds a backslash anywhere | Whether `\'` ends a literal depends on server settings (`standard_conforming_strings`, `NO_BACKSLASH_ESCAPES`, ClickHouse and BigQuery escapes) |
| komando's lexer or `ClassifySQL` refuses the text | komando cannot say where its literals start and end |
| ClickHouse: the text holds `$` | ClickHouse reads `$$...$$` and `$tag$...$tag$` as text; komando's ClickHouse lexer does not |
| The kind has no SQL dialect in komando | Nothing to read it with |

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
| mysql | `CREATE USER`, `ALTER USER`, `GRANT` | after `IDENTIFIED BY`, `IDENTIFIED BY PASSWORD`, `IDENTIFIED WITH`/`VIA` plugin `BY`/`AS`/`USING`, and after `REPLACE` that follows such a literal |
| mysql | `SET PASSWORD [FOR user] =` | the literal after `=`, and after `REPLACE` that follows it |
| sqlserver | `CREATE`/`ALTER` `LOGIN`, `USER`, `APPLICATION ROLE` name `WITH` options | after `PASSWORD =` and `OLD_PASSWORD =` in the option list |
| clickhouse | `CREATE USER`, `ALTER USER` | after `IDENTIFIED BY` and `IDENTIFIED WITH` type `BY` |
| snowflake | `CREATE [OR REPLACE] USER [IF NOT EXISTS]` name props; `ALTER USER [IF EXISTS]` name `SET` props | the value of `PASSWORD =` in the props |
| oracle | none: `IDENTIFIED BY` takes a name, not a literal | shown in clear (a later row) |
| sqlite, bigquery | no such statement | |

Such a password cannot be read back as text by SQL (the server keeps a
hash), so other statements in the same text do not change this position.

## Position 2: a plain literal as the whole value of a secret-named column

A column is secret-named when its name holds `password`, `passwd`, `pwd`,
`secret`, `token`, `api_key`, `passphrase`, `master_key`, `access_key`,
`private_key` or `account_key` (any case, `_` optional in the two-word ones).

| Form | The hidden literal |
|---|---|
| `column = 'x'` (`SET`, `WHERE`, `ON`, `HAVING`, a select list), `column` alone or qualified (`t.column`) | the literal, when the token before the column is `SET`, `,`, `WHERE`, `AND`, `OR`, `NOT`, `(`, `ON`, `HAVING` or `SELECT`, and the token after the literal ends the value: the end, `,`, `)`, `WHERE`, `AND`, `OR`, `FROM`, `RETURNING`, `ORDER`, `GROUP`, `HAVING`, `LIMIT` |
| `INSERT [INTO] table (columns) VALUES (...), (...)` (and `REPLACE INTO` in mysql and sqlite) | an item that is one plain literal, in the place of a secret-named column, when every row has as many items as there are columns |

The same in every engine with SQL in komando: postgres, mysql, sqlserver,
oracle, clickhouse, snowflake, sqlite, bigquery.

Position 2 applies only when every statement of the text is one of:

- an `UPDATE`, `DELETE`, `SELECT`, `INSERT` or `REPLACE` (mysql, sqlite)
  with no call, `CASE`, subquery (`SELECT` after its first word),
  variable or parameter (`@`, `$`, `:`), or concatenation (`||`, `+`);
- a position 1 statement.

So a text with any other statement (`COPY`, `EXEC`, `DO`, `PREPARE`,
`CALL`, `SET`, `CREATE FUNCTION`, `ATTACH` ...) hides no column value: such
a statement could read the stored value back and run it.

## Always in clear

Everything else, for example: a value built by a function, `CASE`, a cast,
a subquery or `||`; a comparison other than `=` (`LIKE`, `<>`, `!=`, `IN`);
a variable (`@token`, `token :=`, Snowflake `SET token`); settings
(`set_config`, `SET app.token`); text that runs (`EXECUTE`, `DO`,
`cron.schedule`, `COPY ... PROGRAM`); passwords of other objects (`CREATE
USER MAPPING`, `CREATE CREDENTIAL`, `MASTER KEY`, replication sources,
stages, ClickHouse table functions); a password inside a connection string
or URL; comments and quoted text that name a secret; Oracle passwords.

## What the window cannot see

A column whose stored value the database itself runs later (a trigger or a
job of the schema that executes a `token` column) is out of the window's
sight: the value is hidden as any secret-named column value. komando does
not read the schema.
