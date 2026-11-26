package cli

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/cachex"
	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/snippet"
)

// The cache and cluster clients hand a body a store and a Kubernetes client
// with full rights, whatever the snippet's tier (Audit A-458-2): each read
// body's review is the control, and these pins are its test. Every
// registered read-tier body of those types runs against a client that
// records writes, and none may make one.

// recordingStore is a cache store that answers empty and records every call
// that would change the cache.
type recordingStore struct {
	writes []string
}

func (r *recordingStore) Get(context.Context, string, int64, int) (*cachex.Value, error) {
	return &cachex.Value{}, nil
}

func (r *recordingStore) Keys(context.Context, string, int) ([]cachex.KeyInfo, bool, error) {
	return nil, false, nil
}

func (r *recordingStore) Info(context.Context, string) (map[string]map[string]string, error) {
	return map[string]map[string]string{}, nil
}

func (r *recordingStore) Exists(context.Context, string) (bool, error) { return false, nil }

func (r *recordingStore) Set(_ context.Context, key, _ string, _ time.Duration) error {
	r.writes = append(r.writes, "SET "+key)
	return nil
}

func (r *recordingStore) Del(_ context.Context, keys ...string) (int64, error) {
	r.writes = append(r.writes, "DEL "+strings.Join(keys, " "))
	return 0, nil
}

// Run is a read only when the raw command rates read.
func (r *recordingStore) Run(_ context.Context, args []string) (any, error) {
	if cachex.ClassifyFor("redis", args).Risk != driver.RiskRead {
		r.writes = append(r.writes, "RUN "+strings.Join(args, " "))
	}
	return nil, nil
}

func (r *recordingStore) Close() error { return nil }

// pinValues are the values a body is run with: each variable's default, or
// its longest value.
func pinValues(b snippet.Builtin) map[string]string {
	kv := map[string]string{}
	for _, v := range b.Vars {
		if v.Required || v.Default == "" {
			kv[v.Name] = v.Longest
		}
	}
	return kv
}

// writesOf runs b's body against a recording client of b's type and answers
// the writes it made. A body's own error is not the pin's concern.
func writesOf(t *testing.T, b snippet.Builtin) []string {
	t.Helper()
	ctx := context.Background()
	switch b.Type {
	case "cache":
		rec := &recordingStore{}
		snippet.RunClient(ctx, b, &cacheClient{store: rec}, pinValues(b))
		return rec.writes
	case "cluster":
		lab := newLabCluster(t)
		snippet.RunClient(ctx, b, &clusterClient{kube: lab.client(t)}, pinValues(b))
		lab.mu.Lock()
		defer lab.mu.Unlock()
		var w []string
		for _, r := range lab.reqs {
			if !strings.HasPrefix(r, "GET ") {
				w = append(w, r)
			}
		}
		return w
	}
	t.Fatalf("no recording client for the type %q", b.Type)
	return nil
}

// Every registered read-tier cache or cluster body makes no write call: no
// SET, DEL or raw write command on a cache, no POST, PUT, PATCH or DELETE
// on a cluster.
func TestReadClientSnippetsMakeNoWriteCall(t *testing.T) {
	pinned := 0
	for _, list := range builtinLists() {
		for _, b := range list {
			if b.Run == nil || b.Tier > capability.Read || (b.Type != "cache" && b.Type != "cluster") {
				continue
			}
			pinned++
			if w := writesOf(t, b); len(w) > 0 {
				t.Errorf("snippet %s (read tier) made write calls: %v", b.Name, w)
			}
		}
	}
	t.Logf("%d read-tier cache and cluster bodies pinned", pinned)
}

// The pin sees a write: bodies that SET, DEL, run a raw write command, or
// POST, PATCH or DELETE on the cluster are all caught by the same helper
// (a pin that records nothing would pass for ever).
func TestWritePinCatchesAWritingBody(t *testing.T) {
	cacheBody := func(call func(c *cacheClient) error) snippet.Builtin {
		b := clientSnippet("cache", capability.Read, func(c snippet.Client, _ snippet.Values) (any, error) {
			return nil, call(c.(*cacheClient))
		})
		b.Vars = nil
		return b
	}
	ctx := context.Background()
	for name, call := range map[string]func(c *cacheClient) error{
		"set":   func(c *cacheClient) error { return c.store.Set(ctx, "k", "v", 0) },
		"del":   func(c *cacheClient) error { _, err := c.store.Del(ctx, "k"); return err },
		"flush": func(c *cacheClient) error { _, err := c.store.Run(ctx, []string{"FLUSHALL"}); return err },
	} {
		if w := writesOf(t, cacheBody(call)); len(w) != 1 {
			t.Errorf("cache %s: recorded %v, want one write", name, w)
		}
	}
	if w := writesOf(t, cacheBody(func(c *cacheClient) error {
		_, err := c.store.Run(ctx, []string{"GET", "k"})
		return err
	})); len(w) != 0 {
		t.Errorf("a raw GET was recorded as a write: %v", w)
	}
	for method, call := range map[string]func(c *clusterClient) error{
		"POST": func(c *clusterClient) error {
			_, err := c.kube.Do(ctx, "POST", "/api/v1/namespaces/shop/pods", nil, []byte("{}"), "application/json")
			return err
		},
		"PATCH": func(c *clusterClient) error {
			_, err := c.kube.Do(ctx, "PATCH", "/api/v1/namespaces/shop/pods/a", nil, []byte("{}"), "application/merge-patch+json")
			return err
		},
		"DELETE": func(c *clusterClient) error {
			_, err := c.kube.Do(ctx, "DELETE", "/api/v1/namespaces/shop/pods/a", nil, nil, "")
			return err
		},
	} {
		b := clientSnippet("cluster", capability.Read, func(c snippet.Client, _ snippet.Values) (any, error) {
			return nil, call(c.(*clusterClient))
		})
		b.Vars = nil
		if w := writesOf(t, b); len(w) != 1 || !strings.HasPrefix(w[0], method+" ") {
			t.Errorf("cluster %s: recorded %v, want one write", method, w)
		}
	}
}

// RefuseNoSudo finds sudo as a command word only (Audit A-457-1): a built-in
// whose text raises itself another way (doas, pkexec, runuser, su -c, sudo
// after a backtick) would elevate under --no-sudo unseen. None may exist
// until the word list is widened.
func TestNoBuiltinRaisesItselfByAnotherWord(t *testing.T) {
	other := regexp.MustCompile("(^|[\\s;&|(`])(doas|pkexec|runuser)(\\s|$)|(^|[\\s;&|(`])su\\s+(-\\S*\\s+)*-c(\\s|$)|`\\s*sudo(\\s|$)")
	for _, list := range builtinLists() {
		for _, b := range list {
			for f, text := range b.Text {
				if other.MatchString(text) {
					t.Errorf("snippet %s (%s text) raises itself by a word RefuseNoSudo does not read", b.Name, f)
				}
			}
		}
	}
}
