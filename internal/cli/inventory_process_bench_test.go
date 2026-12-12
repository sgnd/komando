package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkInventoryProcess is a whole komando process per call: the real
// binary, built once, started in a copy of the template home with the
// keychain off. It shows what the in-process benchmark and the envelope's own
// duration_ms leave out: the start of the process, and the hide list and the
// print, which run after duration_ms is taken. Each line reports ms-inside/op,
// the mean of meta.duration_ms, beside the wall time of the process.
//
//	KOMANDO_BENCH_PROCESS=1 go test ./internal/cli -run '^$' -bench InventoryProcess -benchtime 5x
//
// It builds the binary with `go build`, so it runs only when asked.
func BenchmarkInventoryProcess(b *testing.B) {
	if os.Getenv("KOMANDO_BENCH_PROCESS") == "" {
		b.Skip("set KOMANDO_BENCH_PROCESS=1: this benchmark builds the binary")
	}
	benchTemplates.root = b.TempDir()
	bin := filepath.Join(b.TempDir(), "komando-bench")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/komando")
	if out, err := build.CombinedOutput(); err != nil {
		b.Fatalf("go build: %v\n%s", err, out)
	}
	ops := []benchOp{
		{"version", []string{"version"}, false},
		{"list", []string{"list", "-o", "json"}, false},
		{"status-changed", []string{"status", "--changed", "-o", "json"}, false},
	}
	for _, n := range benchSizes {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			tmpl := benchTemplate(b, n)
			for _, op := range ops {
				b.Run(op.name, func(b *testing.B) {
					// the home of a throwaway user: .komando in its HOME, which is
					// where komando looks without KOMANDO_HOME (a redirected home is
					// refused for what it is: NEEDS_PERSON)
					user := b.TempDir()
					benchCopyTo(b, tmpl, filepath.Join(user, ".komando"))
					run := func() (inside time.Duration) {
						cmd := exec.Command(bin, op.args...)
						cmd.Env = []string{"KOMANDO_KEYCHAIN=off", "HOME=" + user, "PATH=" + os.Getenv("PATH")}
						var o bytes.Buffer
						cmd.Stdout = &o
						if err := cmd.Run(); err != nil {
							b.Fatalf("%v: %v\n%.300s", op.args, err, o.String())
						}
						var env struct {
							Meta struct {
								DurationMS float64 `json:"duration_ms"`
							} `json:"meta"`
						}
						_ = json.Unmarshal(o.Bytes(), &env)
						return time.Duration(env.Meta.DurationMS * float64(time.Millisecond))
					}
					run()
					var inside time.Duration
					for b.Loop() {
						inside += run()
					}
					b.ReportMetric(float64(inside.Milliseconds())/float64(b.N), "ms-inside/op")
				})
			}
		})
	}
}

// BenchmarkSecurityToolSpawn is what one `security` child process costs
// before it reads any keychain: the start of macOS's tool, run with -h (its
// usage text). It touches no keychain. In keychain mode a komando call starts
// this tool for the store's key, for `default-keychain` and for the change
// count, and the real calls cost more than this (they read the keychain), so
// this is the least a call pays for each.
//
// It runs only with KOMANDO_BENCH_PROCESS=1, as the process benchmark does.
func BenchmarkSecurityToolSpawn(b *testing.B) {
	if os.Getenv("KOMANDO_BENCH_PROCESS") == "" {
		b.Skip("set KOMANDO_BENCH_PROCESS=1: this benchmark starts macOS's security tool")
	}
	const tool = "/usr/bin/security"
	if _, err := os.Stat(tool); err != nil {
		b.Skip("no", tool)
	}
	for b.Loop() {
		_ = exec.Command(tool, "-h").Run() // exit status 2 after its usage text
	}
}
