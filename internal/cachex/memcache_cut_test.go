package cachex

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"
)

// bigValue is a memcache client whose server answers the first command
// with a value of n bytes, sent in small pieces, and the second with OK.
func bigValue(t *testing.T, meta bool, n int) *memcache {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() { cli.Close(); srv.Close() })
	go func() {
		r := bufio.NewReader(srv)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		head, tail := fmt.Sprintf("VALUE k 0 %d\r\n", n), "\r\nEND\r\n"
		if meta {
			head, tail = fmt.Sprintf("VA %d t-1\r\n", n), "\r\n"
		}
		fmt.Fprint(srv, head)
		piece := bytes.Repeat([]byte("x"), 64<<10)
		for left := n; left > 0; left -= len(piece) {
			if _, err := srv.Write(piece[:min(left, len(piece))]); err != nil {
				return
			}
		}
		fmt.Fprint(srv, tail)
		if _, err := r.ReadString('\n'); err == nil {
			fmt.Fprint(srv, "OK\r\n")
		}
	}()
	return &memcache{c: cli, r: bufio.NewReaderSize(cli, 64<<10), tmo: 30 * time.Second, meta: meta}
}

// A value over the limit is cut while it arrives, not after all of it is
// in memory, and the connection still reads the next answer.
func TestMemcacheGetKeepsOnlyTheLimit(t *testing.T) {
	const size, limit = 32 << 20, 1000
	for name, meta := range map[string]bool{"meta": true, "classic": false} {
		t.Run(name, func(t *testing.T) {
			m := bigValue(t, meta, size)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			v, err := m.Get(context.Background(), "k", 0, limit)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatal(err)
			}
			if s, _ := v.Value.(string); len(s) != limit || !v.Truncated || v.Size != size {
				t.Errorf("kept %d bytes, truncated %v, size %d", len(s), v.Truncated, v.Size)
			}
			if used := after.TotalAlloc - before.TotalAlloc; used > size/4 {
				t.Errorf("reading %d bytes of a %d byte value took %d bytes of memory", limit, size, used)
			}
			if line, err := m.cmd(context.Background(), "mn"); err != nil || line != "OK" {
				t.Errorf("the next answer: %q %v", line, err)
			}
		})
	}
}
