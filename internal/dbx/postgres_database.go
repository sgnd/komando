package dbx

import (
	"net/url"
	"slices"
	"strings"
)

// PostgresDatabase is the database pgx opens for rawURL: the dbname or
// database option, else the path, else the one named after the user. It
// reads the URL alone, no file and no environment, and is "" when the URL
// does not tell: two names, a service file, no user.
func PostgresDatabase(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q, err := url.ParseQuery(strings.ReplaceAll(u.RawQuery, "+", "%2B")) // to pgx a + is a +
	if err != nil {
		return ""
	}
	db := strings.TrimPrefix(u.Path, "/")
	switch names := slices.Concat(q["dbname"], q["database"]); len(names) {
	case 0:
	case 1:
		db = names[0]
	default:
		return ""
	}
	if db == "" && !q.Has("service") {
		db = u.User.Username()
		if user := q["user"]; len(user) > 0 {
			db = user[len(user)-1]
		}
	}
	if len(db) > maxPostgresName {
		db = db[:maxPostgresName]
	}
	return db
}

// maxPostgresName is where a PostgreSQL server cuts a database name, in bytes.
const maxPostgresName = 63
