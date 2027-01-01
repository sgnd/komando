package dbx

import (
	"cmp"
	"strings"
	"testing"
)

// PostgresDatabase names the database pgx logs in to: the one of its
// settings, or the user's when they hold none.
func TestPostgresDatabaseIsTheOneTheDriverOpens(t *testing.T) {
	for _, c := range []struct{ url, want string }{
		{"postgres://app@10.0.0.5/shop", "shop"},
		{"postgresql://app@10.0.0.5:5433/shop?sslmode=disable", "shop"},
		{"postgres://app@10.0.0.5", "app"},
		{"postgres://app@10.0.0.5/", "app"},
		{"postgres://app@10.0.0.5/?user=hr", "hr"},
		{"postgres://app@10.0.0.5/?dbname=hr", "hr"},
		{"postgres://app@10.0.0.5?database=hr", "hr"},
		{"postgres://app@10.0.0.5/shop?dbname=hr", "hr"},
		{"postgres://app@10.0.0.5/shop?dbname=", "app"},
		{"postgres://app@10.0.0.5/shop?dbname=a+b", "a+b"},
		{"postgres://app@10.0.0.5/a%20b", "a b"},
	} {
		if got := PostgresDatabase(c.url); got != c.want {
			t.Errorf("%s: %q, want %q", c.url, got, c.want)
		}
		cfg, err := parsePostgres(c.url)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		if opens := cmp.Or(cfg.Database, cfg.User); opens != c.want {
			t.Errorf("%s: the driver opens %q, want %q", c.url, opens, c.want)
		}
	}
	for _, url := range []string{
		"postgres://10.0.0.5", "postgres://app@10.0.0.5/shop?dbname=a&database=b", "postgres://app@10.0.0.5/?service=main",
	} {
		if got := PostgresDatabase(url); got != "" {
			t.Errorf("%s: %q, want none: the URL does not tell", url, got)
		}
	}
	long := strings.Repeat("a", 70)
	if got := PostgresDatabase("postgres://app@10.0.0.5/" + long); got != long[:63] {
		t.Errorf("a name of 70 letters: %q, want its first 63", got)
	}
}
