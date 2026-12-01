package cli

import (
	"testing"
	"time"
)

func TestDefaultDumpFile(t *testing.T) {
	now := time.Date(2026, 11, 2, 15, 0, 0, 0, time.UTC)
	if got := defaultDumpFile("prod-db", "plain", now); got != "prod-db-2026-11-02.sql.gz" {
		t.Errorf("plain: %q", got)
	}
	if got := defaultDumpFile("prod-db", "custom", now); got != "prod-db-2026-11-02.dump" {
		t.Errorf("custom: %q", got)
	}
	if got := defaultDumpFile("../x/y", "plain", now); got != "..-x-y-2026-11-02.sql.gz" {
		t.Errorf("path chars: %q", got)
	}
}
