package dbx

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

// A database user's password, set by `database KIND user add|edit` from a
// saved credential. The password never reaches the output or the audit log.
// PostgreSQL gets a SCRAM-SHA-256 verifier and ClickHouse a salted SHA-256
// hash, both computed here, so the password never reaches those servers or
// their logs. MySQL, SQL Server and Oracle take the password itself.

// UserSpec is a user to create, or whose password changes.
type UserSpec struct {
	Name     string
	Host     string // MySQL account host; "%" when empty
	Password string
}

// scramVerifier is PostgreSQL's stored form of a password (RFC 5802,
// RFC 7677): SCRAM-SHA-256$iterations:salt$StoredKey:ServerKey.
func scramVerifier(password string, salt []byte, iter int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b(salt), b(stored[:]), b(serverKey)), nil
}

func newScram(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	return scramVerifier(password, salt, 4096)
}

// chPassword is ClickHouse's IDENTIFIED clause: SHA-256 of the password and
// a random salt, as ClickHouse checks it.
func chPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	s := hex.EncodeToString(salt)
	sum := sha256.Sum256([]byte(password + s))
	return "identified with sha256_hash by " + chlit(hex.EncodeToString(sum[:])) + " salt " + chlit(s)
}

const chHiddenPassword = "identified with sha256_hash by '[hidden]' salt '[hidden]'"

// validRole: a user name komando puts in SQL (quoted as well).
var validRole = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.$@-]{0,62}$`)

// validMyHost: the host part of a MySQL account.
var validMyHost = regexp.MustCompile(`^[A-Za-z0-9_.%:/-]{1,255}$`)

// validOraUser: Oracle stores a name without quotes in upper case.
var validOraUser = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_$#]{0,127}$`)

func checkRole(name string) error {
	if !validRole.MatchString(name) {
		return out.Usage("user name %q: use letters, digits and _ . $ @ - (up to 63, not starting with a digit)", name)
	}
	return nil
}

// mysqlLit quotes a string for MySQL, with or without NO_BACKSLASH_ESCAPES.
func mysqlLit(s string, backslashEscapes bool) string {
	if backslashEscapes {
		s = strings.ReplaceAll(s, `\`, `\\`)
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// backslashEscapes reports whether the MySQL session treats \ as an escape.
func backslashEscapes(ctx context.Context, db *sql.DB) bool {
	var mode string
	if db == nil {
		return true
	}
	if err := db.QueryRowContext(ctx, "select @@sql_mode").Scan(&mode); err != nil {
		return true
	}
	return !strings.Contains(strings.ToUpper(mode), "NO_BACKSLASH_ESCAPES")
}

func msid(s string) string  { return "[" + strings.ReplaceAll(s, "]", "]]") + "]" }
func mslit(s string) string { return "N'" + strings.ReplaceAll(s, "'", "''") + "'" }
func oraid(s string) string { return `"` + strings.ToUpper(s) + `"` }
func oralit(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
func chid(s string) string { return "`" + strings.ReplaceAll(s, "`", "\\`") + "`" }
func chlit(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}

// userSQL is the statement that creates the user u (action "add") or sets
// its password ("edit"); shown is the same with the password hidden, for
// dry runs, the answer and the audit log.
func userSQL(ctx context.Context, db *sql.DB, kind, action string, u UserSpec) (stmt, shown string, err error) {
	if action != "add" && action != "edit" {
		return "", "", fmt.Errorf("komando has no user action %q (a bug: report it)", action)
	}
	if u.Password == "" {
		return "", "", out.Usage("the credential holds an empty password")
	}
	if u.Host != "" && kind != "mysql" {
		return "", "", out.Usage("--from-host is for MySQL; a %s user is not tied to a host", kind)
	}
	add := action == "add"
	switch kind {
	case "postgres":
		if err := checkRole(u.Name); err != nil {
			return "", "", err
		}
		v, err := newScram(u.Password)
		if err != nil {
			return "", "", err
		}
		head := "alter role " + pqid(u.Name)
		if add {
			head = "create role " + pqid(u.Name) + " login"
		}
		return head + " password " + pqlit(v), head + " password '[hidden]'", nil
	case "mysql":
		if err := checkRole(u.Name); err != nil {
			return "", "", err
		}
		host := u.Host
		if host == "" {
			host = "%"
		}
		if !validMyHost.MatchString(host) {
			return "", "", out.Usage("host %q: a name, an address, or a pattern with %%", host)
		}
		bs := backslashEscapes(ctx, db)
		head := "alter user " + mysqlLit(u.Name, bs) + "@" + mysqlLit(host, bs)
		if add {
			head = "create user " + mysqlLit(u.Name, bs) + "@" + mysqlLit(host, bs)
		}
		return head + " identified by " + mysqlLit(u.Password, bs), head + " identified by '[hidden]'", nil
	case "sqlserver":
		if err := checkRole(u.Name); err != nil {
			return "", "", err
		}
		// a login (on the server, with the password) and a user mapped to it in
		// the conn's database, in one transaction: neither is left alone
		id := msid(u.Name)
		if add {
			user := "; create user " + id + " for login " + id
			return "set xact_abort on; begin transaction; create login " + id + " with password = " + mslit(u.Password) + user + "; commit",
				"create login " + id + " with password = '[hidden]'" + user, nil
		}
		return "alter login " + id + " with password = " + mslit(u.Password), "alter login " + id + " with password = '[hidden]'", nil
	case "oracle":
		if !validOraUser.MatchString(u.Name) {
			return "", "", out.Usage("Oracle user name %q: a letter, then letters, digits and _ $ # (up to 128)", u.Name)
		}
		if strings.ContainsAny(u.Password, "\"\x00\n\r") {
			return "", "", out.Usage("an Oracle password cannot hold a double quote or a line break; save another one")
		}
		id := oraid(u.Name)
		pw := func(p string) string { return `identified by "` + p + `"` }
		if add {
			// the user may log in (CREATE SESSION); a failed grant drops it again
			block := func(p string) string {
				return "begin execute immediate " + oralit("create user "+id+" "+pw(p)) + "; " +
					"begin execute immediate " + oralit("grant create session to "+id) + "; " +
					"exception when others then execute immediate " + oralit("drop user "+id+" cascade") + "; raise; end; end;"
			}
			return block(u.Password), block("[hidden]"), nil
		}
		return "alter user " + id + " " + pw(u.Password), "alter user " + id + ` identified by "[hidden]"`, nil
	case "clickhouse":
		if err := checkRole(u.Name); err != nil {
			return "", "", err
		}
		head := "alter user " + chid(u.Name)
		if add {
			head = "create user " + chid(u.Name)
		}
		return head + " " + chPassword(u.Password), head + " " + chHiddenPassword, nil
	}
	return "", "", NotSupported(kind, "user "+action)
}

// UserChange creates the user or sets its password and returns the
// statement as it may be shown. With dry, nothing runs.
func UserChange(ctx context.Context, db *sql.DB, kind, provider, action string, u UserSpec, dry bool) (string, error) {
	stmt, shown, err := userSQL(ctx, db, kind, action, u)
	if err != nil || dry {
		return shown, err
	}
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return shown, userErr(err, provider, u.Name)
	}
	return shown, nil
}

// userErr names the common failures without echoing the statement.
func userErr(err error, provider, name string) error {
	msg := firstLine(err.Error())
	exists := func() error {
		return out.Errf(out.ExitConflict, "DB_USER_EXISTS", "set its password with `komando database "+provider+" user edit CONN "+name+" --credential NAME`", "user %s already exists", name)
	}
	missing := func() error {
		return out.Errf(out.ExitNotFound, "DB_USER_NOT_FOUND", "create it with `komando database "+provider+" user add CONN "+name+" --credential NAME`", "no database user named %q", name)
	}
	privilege := func(need string) error {
		return out.Errf(out.ExitRemote, "DB_PRIVILEGE", "the conn's user needs the right to manage users ("+need+")", "%s", msg)
	}
	var ce *chError
	switch n := oraNumber(err); {
	case n == 1920:
		return exists()
	case n == 1918:
		return missing()
	case n == 1031:
		return privilege("Oracle: CREATE USER, ALTER USER and GRANT ANY PRIVILEGE")
	case n == 28003, n == 28007, n == 988:
		return out.Errf(out.ExitRemote, "DB_ERROR", "the password does not meet the database's password rules; save another one", "%s", msg)
	case errors.As(err, &ce) && ce.Code == 493: // ACCESS_ENTITY_ALREADY_EXISTS
		return exists()
	case errors.As(err, &ce) && ce.Code == 192: // UNKNOWN_USER
		return missing()
	case errors.As(err, &ce) && ce.Code == 497:
		return privilege("ClickHouse: access_management, or CREATE USER and ALTER USER")
	case errors.As(err, &ce) && ce.Code == 495: // ACCESS_STORAGE_READONLY
		return out.Errf(out.ExitRemote, "DB_ERROR", "this user is defined in the server's users.xml, which SQL cannot change: edit that file on the server", "%s", msg)
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "1396") && strings.Contains(strings.ToLower(msg), "create user"):
		return exists()
	case strings.Contains(msg, "does not exist"), strings.Contains(msg, "1396"):
		return missing()
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "does not have permission"), strings.Contains(msg, "must have CREATEROLE"), strings.Contains(msg, "Access denied"), strings.Contains(msg, "1227"):
		return privilege("PostgreSQL: CREATEROLE; MySQL: CREATE USER; SQL Server: ALTER ANY LOGIN and ALTER ANY USER")
	}
	return out.Errf(out.ExitRemote, "DB_ERROR", "read the message; the statement komando sent is in the result, its password hidden (data.sql in -o json)", "%s", msg)
}
