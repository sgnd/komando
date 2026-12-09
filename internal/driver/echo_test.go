package driver

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// A conn URL that does not parse is refused without repeating it: it may hold
// a password (a space in it, a bad port or a bad escape is enough to fail).
func TestParseDoesNotRepeatAURLItCannotRead(t *testing.T) {
	for _, u := range []string{
		"postgres://app:s3cr et@db/app", "postgres://app:s3cret@db:abc/app", "postgres://app:s3cr%zzet@db/app",
		"redis://:s3cr et@cache:6379", "mongodb://app:s3cr et@h1:27017,h2/app", "mysql://app:s3cret@[::1/app",
	} {
		_, err := Parse(u)
		if err == nil {
			t.Fatalf("%q: no error", u)
		}
		if strings.Contains(err.Error(), "s3cr") {
			t.Errorf("%q: the error repeats the password: %v", u, err)
		}
	}
}

// A password written in the query after a ; is read as one by a driver that
// splits there; Go's query reader drops such a pair, so the URL is checked raw.
func TestParseRefusesAPasswordAfterASemicolon(t *testing.T) {
	for _, u := range []string{
		"sqlserver://u@10.0.0.5?database=x;password=PWTOK91",
		"sqlserver://u@10.0.0.5?database=x;Password=PWTOK91&encrypt=true",
		"postgres://u@10.0.0.5/db?sslmode=disable;pwd=PWTOK91",
	} {
		_, err := Parse(u)
		var e *out.Error
		if !errors.As(err, &e) || e.Code != "URL_HAS_PASSWORD" {
			t.Errorf("%s: %v", u, err)
		} else if strings.Contains(e.Message+e.Hint, "PWTOK91") {
			t.Errorf("%s: the error repeats the password", u)
		}
	}
}
