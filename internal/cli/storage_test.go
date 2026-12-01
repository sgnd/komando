package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/storex"
)

// An sftp:// conn reaches an SSH server, so it must not be a way around
// that server's protection.
func TestSFTPConnInheritsHostProtection(t *testing.T) {
	st := &store.State{
		Hosts: map[string]*store.Host{"web1": {Name: "web1", Address: "10.0.0.5", Protected: true}},
		Conns: map[string]*store.Conn{},
	}
	same := &store.Conn{Name: "files", URL: "sftp://deploy@10.0.0.5/uploads"}
	other := &store.Conn{Name: "elsewhere", URL: "sftp://deploy@10.0.0.6/uploads"}
	port := &store.Conn{Name: "otherport", URL: "sftp://deploy@10.0.0.5:2222/uploads"}
	if !protectedConn(st, same) {
		t.Error("sftp conn to a protected host is not protected")
	}
	if protectedConn(st, other) || protectedConn(st, port) {
		t.Error("sftp conn to another server counted as protected")
	}
}

// smb:// conns open an SMB share; KOMANDO_TEST_SMB (with the password in
// KOMANDO_TEST_SMB_PASSWORD) names a real one to list.
func TestOpenBucketSMB(t *testing.T) {
	t.Setenv("KOMANDO_TEST_SMB_PW", os.Getenv("KOMANDO_TEST_SMB_PASSWORD"))
	st := &store.State{Hosts: map[string]*store.Host{}, Conns: map[string]*store.Conn{}}
	c := &store.Conn{Name: "share", URL: "smb://alice@127.0.0.1:1/team", PasswordRef: "env:KOMANDO_TEST_SMB_PW"}
	if _, err := openBucket(tcl, context.Background(), st, c); toErr(err).Code != "STORAGE_CONNECT" {
		t.Errorf("closed port: %v", err)
	}
	if c.URL = os.Getenv("KOMANDO_TEST_SMB"); c.URL == "" {
		return
	}
	b, err := openBucket(tcl, context.Background(), st, c)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, _, err := b.List(context.Background(), "", false, 10); err != nil {
		if oe, ok := err.(*out.Error); !ok || oe.Code != "FOLDER_NOT_FOUND" {
			t.Error(err)
		}
	}
}

// memBucket is a storage conn in memory, for the command layer's tests.
type memBucket struct {
	objs   map[string]string
	listed int // List calls
}

func (m *memBucket) List(_ context.Context, prefix string, recursive bool, limit int) ([]storex.Object, bool, error) {
	m.listed++
	var objs []storex.Object
	dirs := map[string]bool{}
	for k, v := range m.objs {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if strings.HasSuffix(k, "/") && (recursive || k == prefix) {
			continue // a folder marker, as a bucket lists it
		}
		rest := strings.TrimPrefix(k, prefix)
		if i := strings.Index(rest, "/"); !recursive && i >= 0 {
			if d := prefix + rest[:i+1]; !dirs[d] {
				dirs[d] = true
				objs = append(objs, storex.Object{Key: d, Dir: true})
			}
			continue
		}
		objs = append(objs, storex.Object{Key: k, Size: int64(len(v)), Modified: time.Now().Add(-time.Hour)})
	}
	sort.Slice(objs, func(i, j int) bool { return objs[i].Key < objs[j].Key })
	if limit > 0 && len(objs) > limit {
		return objs[:limit], true, nil
	}
	return objs, false, nil
}

func (m *memBucket) Get(_ context.Context, key string, w io.Writer) (int64, error) {
	v, ok := m.objs[key]
	if !ok {
		return 0, out.Errf(out.ExitNotFound, "OBJECT_NOT_FOUND", "list objects with `komando storage s3 object list NAME [PREFIX]`", "object not found")
	}
	n, err := io.WriteString(w, v)
	return int64(n), err
}

func (m *memBucket) Exists(_ context.Context, key string) (bool, error) {
	_, ok := m.objs[key]
	return ok, nil
}

func (m *memBucket) Stat(_ context.Context, key string) (storex.Object, error) {
	v, ok := m.objs[key]
	if !ok {
		return storex.Object{}, out.Errf(out.ExitNotFound, "OBJECT_NOT_FOUND", "list objects with `komando storage s3 object list NAME [PREFIX]`", "%s not found", key)
	}
	return storex.Object{Key: key, Size: int64(len(v))}, nil
}

func (m *memBucket) Put(_ context.Context, key string, r io.Reader, _ int64, _ string) error {
	b, err := io.ReadAll(r)
	if err == nil { // a store keeps nothing of an upload that failed
		m.objs[key] = string(b)
	}
	return err
}

func (m *memBucket) Remove(_ context.Context, key string) error { delete(m.objs, key); return nil }

func (m *memBucket) Link(context.Context, string, time.Duration) (*url.URL, error) {
	return nil, out.Errf(out.ExitUsage, "NOT_SUPPORTED", "", "no links")
}

// Lookup: a key is a file; a folder is any key under name/.
func (m *memBucket) Lookup(_ context.Context, rel string) (storex.Object, bool, error) {
	r := strings.Trim(rel, "/")
	if err := storex.CheckKey(r); err != nil {
		return storex.Object{}, false, err
	}
	if v, ok := m.objs[r]; ok {
		return storex.Object{Key: r, Size: int64(len(v))}, true, nil
	}
	for k := range m.objs {
		if strings.HasPrefix(k, r+"/") {
			return storex.Object{Key: r + "/", Dir: true}, true, nil
		}
	}
	return storex.Object{}, false, nil
}

// Mkdir makes a folder marker, as on S3.
func (m *memBucket) Mkdir(ctx context.Context, rel string) (bool, error) {
	o, found, err := m.Lookup(ctx, rel)
	if err != nil || found {
		if found && !o.Dir {
			err = out.Errf(out.ExitConflict, "FILE_EXISTS", "", "a file named %q is already there", rel)
		}
		return found, err
	}
	m.objs[strings.Trim(rel, "/")+"/"] = ""
	return false, nil
}

// Move copies and deletes, as on S3: one object, no folders.
func (m *memBucket) Move(ctx context.Context, src, dst string, o storex.MoveOpts) (storex.Moved, error) {
	so, found, err := m.Lookup(ctx, src)
	switch {
	case err != nil:
		return storex.Moved{}, err
	case !found:
		return storex.Moved{}, storex.NotThere(src)
	case so.Dir:
		return storex.Moved{}, out.Errf(out.ExitUsage, "STORAGE_UNSUPPORTED", "", "%q is a folder", src)
	}
	_, replaced, _ := m.Lookup(ctx, dst)
	if replaced && !o.Overwrite {
		return storex.Moved{}, out.Errf(out.ExitConflict, "FILE_EXISTS", "", "a file named %q is already there", dst)
	}
	mv := storex.Moved{Replaced: replaced, Size: so.Size, Copied: true}
	if !o.DryRun {
		m.objs[dst] = m.objs[src]
		delete(m.objs, src)
	}
	return mv, nil
}

func (m *memBucket) Close() error { return nil }

// withMemBucket adds the storage conn bk, backed by m.
func withMemBucket(t *testing.T, m *memBucket) {
	t.Helper()
	invHome(t)
	mustRun(t, "storage", "s3", "add", "bk", "s3://AKIAEXAMPLE@shop-dev/backups?region=eu-west-1")
	saved := openBucket
	openBucket = func(*call, context.Context, *store.State, *store.Conn) (storex.Bucket, error) { return m, nil }
	t.Cleanup(func() { openBucket = saved })
}

// typing answers what komando asks on the terminal with answer.
func typing(t *testing.T, answer string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(answer)
	w.Close()
	saved, savedI := tcl.stdin, tcl.terminal
	tcl.stdin, tcl.terminal = r, true
	t.Cleanup(func() { tcl.stdin, tcl.terminal = saved, savedI; r.Close() })
}

// rm --prefix at a person's terminal lists what goes before asking for
// how many go (S-7.3: several items, so the count, labelled); the bucket's
// name deletes nothing, the right count deletes it all.
func TestStorageRmPrefixShowsBeforeAsking(t *testing.T) {
	m := &memBucket{objs: map[string]string{"daily/a.gz": "aa", "daily/b.gz": "bbb", "keep.txt": "k"}}
	withMemBucket(t, m)
	typing(t, "bk\n")
	var e *out.Error
	said := stderrOf(t, func() { _, e = invRun(t, "storage", "s3", "object", "delete", "bk", "--prefix", "daily") })
	if e == nil || e.Code != "POLICY_BLOCKED" || len(m.objs) != 3 {
		t.Fatalf("a wrong name: %+v, %d objects left", e, len(m.objs))
	}
	list, typeName := strings.Index(said, "daily/b.gz"), strings.Index(said, "Type 2 (objects under daily/ in bk) to continue")
	if list < 0 || typeName < list || !strings.Contains(said, "2 objects (5 B) under daily/ in bk") {
		t.Errorf("the list comes before the question:\n%s", said)
	}
	typing(t, "2\n")
	stderrOf(t, func() { mustRun(t, "storage", "s3", "object", "delete", "bk", "--prefix", "daily/") })
	if _, ok := m.objs["keep.txt"]; len(m.objs) != 1 || !ok {
		t.Errorf("after the right name: %v", m.objs)
	}
}

// An agent (no terminal) is stopped before komando lists anything.
func TestStorageRmPrefixAgentStopsFirst(t *testing.T) {
	m := &memBucket{objs: map[string]string{"daily/a.gz": "aa"}}
	withMemBucket(t, m)
	saved := tcl.terminal
	tcl.terminal = false
	t.Cleanup(func() { tcl.terminal = saved })
	if e := wantCode(t, "POLICY_BLOCKED", "storage", "s3", "object", "delete", "bk", "--prefix", "daily/"); e.Exit != out.ExitPolicy || m.listed != 0 || len(m.objs) != 1 {
		t.Errorf("exit %d, listed %d, %d objects", e.Exit, m.listed, len(m.objs))
	}
}

// Storage errors name the conn in the command they suggest.
func TestStorageHintNamesTheConn(t *testing.T) {
	withMemBucket(t, &memBucket{objs: map[string]string{}})
	e := wantCode(t, "OBJECT_NOT_FOUND", "storage", "s3", "object", "read", "bk", "nope.txt")
	if e.Hint != "list objects with `komando storage s3 object list bk [PREFIX]`" {
		t.Errorf("hint: %q", e.Hint)
	}
	bk := &store.Conn{Name: "bk", URL: "s3://bucket"}
	for _, tc := range []struct{ hint, want string }{
		{"store a key with `komando credential password add NAME` and pass --credential NAME; then `komando test NAME`",
			"store a key with `komando credential password add NAME` and pass --credential NAME; then `komando test bk`"},
		// the conn's own type and provider are filled, another type's words are not
		{"check `komando storage PROVIDER show NAME`, then `komando storage s3 edit NAME --url URL`, not `komando cache PROVIDER show NAME`",
			"check `komando storage s3 show bk`, then `komando storage s3 edit bk --url URL`, not `komando cache PROVIDER show NAME`"},
	} {
		in := out.Errf(out.ExitConnect, "STORAGE_AUTH", tc.hint, "x")
		if got := namedHint(in, bk).(*out.Error).Hint; got != tc.want {
			t.Errorf("namedHint(%q) = %q, want %q", tc.hint, got, tc.want)
		}
	}
}

// The storage bodies write the path of s3 in their hints and messages; every
// other provider's leaf must say its own path, or a person who runs the hint
// gets WRONG_KIND (each leaf refuses another provider's conn).
func TestStorageHintsNameTheProvider(t *testing.T) {
	invHome(t)
	urls := map[string]string{"s3": "s3://AKIAEXAMPLE@shop-dev/backups?region=eu-west-1"}
	maps.Copy(urls, tierProviders["storage"])
	if len(urls) != 7 {
		t.Fatalf("want the seven storage providers, got %v", slices.Sorted(maps.Keys(urls)))
	}
	for _, p := range slices.Sorted(maps.Keys(urls)) {
		name := p + "-c"
		mustRun(t, "storage", p, "add", name, urls[p])
		for _, args := range [][]string{
			{"storage", p, "object", "delete", name},
			{"storage", p, "object", "delete", name, "dir/"},
		} {
			e := wantCode(t, map[bool]string{true: "USAGE", false: "IS_A_DIRECTORY"}[len(args) == 5], args...)
			want := "komando storage " + p + " object "
			if !strings.Contains(e.Hint, want) {
				t.Errorf("%v: the hint does not name %q: %q", args, want, e.Hint)
			}
			if p != "s3" && strings.Contains(e.Hint+e.Message, "storage s3 object") {
				t.Errorf("%v: the text names the s3 path: %q / %q", args, e.Hint, e.Message)
			}
		}
	}
}

// storage s3 object list CONN db lists what is in the folder db/ on a bucket too, as
// on a file server; a prefix that names no folder still lists by prefix.
func TestStorageLsFolderWithoutSlash(t *testing.T) {
	withMemBucket(t, &memBucket{objs: map[string]string{"db/a.sql": "a", "db/b.sql": "b", "dbx.txt": "x"}})
	keys := func(d map[string]any) string {
		var k []string
		for _, o := range d["objects"].([]any) {
			k = append(k, o.(map[string]any)["key"].(string))
		}
		return strings.Join(k, ",")
	}
	if got := keys(mustRun(t, "storage", "s3", "object", "list", "bk", "db/")); got != "db/a.sql,db/b.sql" {
		t.Errorf("db/: %s", got)
	}
	d := mustRun(t, "storage", "s3", "object", "list", "bk", "db")
	if got := keys(d); got != "db/a.sql,db/b.sql" || d["prefix"] != "db/" {
		t.Errorf("db: %s (prefix %v)", got, d["prefix"])
	}
	if got := keys(mustRun(t, "storage", "s3", "object", "list", "bk", "d")); got != "db/,dbx.txt" {
		t.Errorf("d: %s", got)
	}
}

// tempKeyBucket makes links with temporary keys, as an S3 conn with an
// SSO or role profile does.
type tempKeyBucket struct{ *memBucket }

func (tempKeyBucket) TemporaryKeys() bool { return true }

func (tempKeyBucket) Link(_ context.Context, key string, _ time.Duration) (*url.URL, error) {
	return url.Parse("https://shop-dev.s3.amazonaws.com/" + key + "?X-Amz-Security-Token=x")
}

// A link signed with temporary AWS keys says it can end early.
func TestStorageLinkTemporaryKeysWarns(t *testing.T) {
	invHome(t)
	mustRun(t, "storage", "s3", "add", "bk", "s3://shop-dev/backups?region=eu-west-1", "--option", "aws_profile=dev")
	saved := openBucket
	openBucket = func(*call, context.Context, *store.State, *store.Conn) (storex.Bucket, error) {
		return tempKeyBucket{&memBucket{objs: map[string]string{"a.txt": "a"}}}, nil
	}
	t.Cleanup(func() { openBucket = saved })
	d := mustRun(t, "storage", "s3", "object", "link", "bk", "a.txt", "--expires", "24h")
	if w, _ := d["warning"].(string); !strings.Contains(w, "temporary AWS keys (profile dev)") {
		t.Errorf("warning: %q", w)
	}
}

// The steps around the storage's own entry, as storage --help names them.
func TestStorageJourneyCommands(t *testing.T) {
	withMemBucket(t, &memBucket{objs: map[string]string{}})
	if d := mustRun(t, "list", "kind:storage"); !strings.Contains(fmt.Sprint(d), "bk") {
		t.Errorf("list kind:storage: %v", d)
	}
	e := wantCode(t, "USAGE", "storage", "s3", "object", "delete", "bk")
	if !strings.Contains(e.Hint, "komando storage s3 remove bk") || !strings.Contains(e.Hint, "komando storage s3 object list bk") {
		t.Errorf("rm without keys: %q", e.Hint)
	}
	// the hint is the provider's own, not s3's
	mustRun(t, "storage", "gcs", "add", "gb", "gs://my-bucket/site")
	e = wantCode(t, "USAGE", "storage", "gcs", "object", "delete", "gb")
	if !strings.Contains(e.Hint, "komando storage gcs remove gb") || !strings.Contains(e.Hint, "komando storage gcs object list gb") || strings.Contains(e.Hint, "storage s3") {
		t.Errorf("gcs rm without keys: %q", e.Hint)
	}
	mustRun(t, "storage", "s3", "edit", "bk", "--add-tag", "backup")
	mustRun(t, "storage", "s3", "remove", "bk")
}

// C-F03: storage s3 object delete's cap is --max-remove, with no short form, so it is
// not taken for a list's --limit.
func TestStorageRmMaxRemove(t *testing.T) {
	m := &memBucket{objs: map[string]string{"daily/a.gz": "aa", "daily/b.gz": "bbb"}}
	withMemBucket(t, m)
	defer func() { setGate(tcl, false, gateDryRun) }()
	tcl.out.Reset()
	e := wantCode(t, "TOO_MANY", "storage", "s3", "object", "delete", "bk", "--prefix", "daily/", "--dry-run", "--max-remove", "1")
	if !strings.Contains(e.Message, "more than --max-remove 1") || !strings.Contains(e.Hint, "raise --max-remove") {
		t.Errorf("--max-remove 1: %+v", e)
	}
	if len(m.objs) != 2 {
		t.Errorf("a dry run removed objects: %v", m.objs)
	}
	c, _, _ := newRoot(tcl).Find([]string{"storage", "s3", "object", "delete"})
	if c.Flags().ShorthandLookup("n") != nil || c.Flags().Lookup("limit") != nil || c.Flags().Lookup("max-remove").Shorthand != "" {
		t.Error("storage s3 object delete has -n or --limit, or a short --max-remove")
	}
}

// A folder given where a file goes is IS_A_DIRECTORY, as a read of a folder says it
// (C79): storage download without -r, storage s3 object delete without --prefix. A
// pattern is a usage error.
func TestStorageFolderIsADirectory(t *testing.T) {
	withMemBucket(t, &memBucket{objs: map[string]string{"logs/a.txt": "x"}})
	if e := wantCode(t, "IS_A_DIRECTORY", "copy", "bk:logs/", t.TempDir()); e.Exit != out.ExitUsage || !strings.Contains(e.Hint, "-r") {
		t.Errorf("download: %+v", e)
	}
	if e := wantCode(t, "IS_A_DIRECTORY", "storage", "s3", "object", "delete", "bk", "logs/"); !strings.Contains(e.Hint, "--prefix") {
		t.Errorf("rm: %+v", e)
	}
	wantCode(t, "USAGE", "storage", "s3", "object", "delete", "bk", "logs/*.txt")
}

// An AI agent's read of an object on a protected storage conn hides personal
// data in the reply, the same way for every built provider of the type.
func TestStorageReadHidesPersonalDataForEveryProvider(t *testing.T) {
	invHome(t)
	const email = "ada@example.com"
	saved := openBucket
	openBucket = func(*call, context.Context, *store.State, *store.Conn) (storex.Bucket, error) {
		return &memBucket{objs: map[string]string{"a.txt": "contact " + email + "\n"}}, nil
	}
	t.Cleanup(func() { openBucket = saved })
	urls := map[string]string{"s3": "s3://AKIAEXAMPLE@shop-dev/backups?region=eu-west-1"} // the first provider; tierProviders has the others
	maps.Copy(urls, tierProviders["storage"])
	var providers []string
	for _, l := range capability.All() {
		if l.Type != "storage" || l.Area != "object" || l.Verb != "read" || handlers[l.Key] == nil {
			continue
		}
		if urls[l.Provider] == "" {
			t.Errorf("storage %s object read: no conn URL here; add one", l.Provider)
			continue
		}
		providers = append(providers, l.Provider)
		mustRun(t, "storage", l.Provider, "add", l.Provider+"-c", urls[l.Provider], "--protected")
	}
	if len(providers) < 2 {
		t.Fatalf("want every built provider of storage, got %v", providers)
	}
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	hidden := map[string]int{}
	for _, p := range providers {
		b, _ := json.Marshal(mustRun(t, "storage", p, "object", "read", p+"-c", "a.txt"))
		if s := string(b); strings.Contains(s, email) || !strings.Contains(s, "[hidden: email]") {
			t.Errorf("storage %s object read: %s", p, s)
		}
		hidden[p] = strings.Count(string(b), "[hidden: email]")
	}
	if len(slices.Compact(slices.Sorted(maps.Values(hidden)))) > 1 {
		t.Errorf("the providers hide differently: %v", hidden)
	}
}

// A selector names conns, not one conn: `storage s3 object delete @grp` is
// refused when the group holds an entry of another provider, as a plain name
// is, so the run never reaches it under the wrong provider's ID.
func TestStorageObjectRefusesAnotherProvidersSelector(t *testing.T) {
	invHome(t)
	mustRun(t, "storage", "sftp", "add", "files1", "sftp://deploy@10.0.0.5/uploads", "--label", "k=v")
	mustRun(t, "group", "create", "grp", "files1")
	for _, sel := range []string{"files1", "@grp", "label:k=v"} {
		wantCode(t, "WRONG_KIND", "storage", "s3", "object", "delete", sel, "a.txt", "--dry-run")
	}
}

// A Next: line suggests object link only where the provider has the leaf
// (s3, gcs, azblob); sftp, ftp, smb and webdav have none.
func TestNextLinkLineOnlyWhereTheLeafExists(t *testing.T) {
	const line = "storage {P} object link {} OBJECT --expires 24h"
	for p, want := range map[string]bool{"s3": false, "gcs": false, "azblob": false, "sftp": true, "ftp": true, "smb": true, "webdav": true, "PROVIDER": false} {
		if got := noLinkLeaf(line, p); got != want {
			t.Errorf("noLinkLeaf(link line, %s) = %v, want %v", p, got, want)
		}
	}
	if noLinkLeaf("storage {P} object list {}", "sftp") {
		t.Error("only the link line is dropped")
	}
}

// providerHint copies the error it changes and leaves a nil or foreign error alone.
func TestProviderHintCopiesTheError(t *testing.T) {
	in := out.Errf(out.ExitUsage, "USAGE", "try `komando storage s3 object list NAME`, or `komando storage s3 remove NAME`", "see komando storage s3 object read")
	got := providerHint(in, "sftp").(*out.Error)
	if got.Hint != "try `komando storage sftp object list NAME`, or `komando storage sftp remove NAME`" || got.Message != "see komando storage sftp object read" {
		t.Errorf("hint %q, message %q", got.Hint, got.Message)
	}
	if !strings.Contains(in.Hint, "storage s3 object") || !strings.Contains(in.Message, "storage s3 object") {
		t.Errorf("the original changed: %q, %q", in.Hint, in.Message)
	}
	if providerHint(nil, "sftp") != nil {
		t.Error("a nil error came back non-nil")
	}
	plain := fmt.Errorf("boom")
	if providerHint(plain, "sftp") != plain {
		t.Error("an error that is no out.Error changed")
	}
}
