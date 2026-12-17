package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// How fast komando stays with many entries. One synthetic inventory per size
// is made once (a template home), and each benchmark works on its own copy.
// Every command runs in this process through RunCall, as an app that embeds
// the engine runs it, in a throwaway home with the keychain off: what is
// measured is the store passes, the sort and the output, not the `security`
// child processes or the start of the process.
//
//	go test ./internal/cli -run '^$' -bench 'Inventory' -benchtime 5x
//
// Besides ns/op, every line reports the store passes one call makes:
// steps/op (View and Update), scans/op (steps that scanned the policy rows)
// and loads/op (full reads of the inventory).

// benchLive is how many hosts of an inventory point at the local SSH server
// (the targets of `test`).
const benchLive = 20

// benchLiveName is the name of the k-th live host: the servers of an inventory
// are the entries i with i%8 < 4, and the first benchLive of them are live (the
// group "live").
func benchLiveName(k int) string { return fmt.Sprintf("h%05d", (k/4)*8+k%4) }

// benchSizes are the numbers of entries (servers, conns and VPNs together).
var benchSizes = []int{200, 2000, 10000}

var benchTemplates = struct {
	sync.Mutex
	dir   map[int]string
	root  string
	ssh   net.Listener
	key   string
	ready bool
}{dir: map[int]string{}}

// benchSSH starts the one loopback SSH server of the run (it runs nothing)
// and writes the client key every live host uses.
func benchSSH(b *testing.B) (port int, keyPath string) {
	t := &benchTemplates
	if t.ready {
		return t.ssh.Addr().(*net.TCPAddr).Port, t.key
	}
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		b.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	s := &fakeServer{}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		b.Fatal(err)
	}
	t.key = filepath.Join(t.root, "id_bench")
	if err := os.WriteFile(t.key, pem.EncodeToMemory(blk), 0o600); err != nil {
		b.Fatal(err)
	}
	t.ssh, t.ready = ln, true
	return ln.Addr().(*net.TCPAddr).Port, t.key
}

// KOMANDO_BENCH_CACHE names a folder that keeps the template homes between runs. A
// template holds a store and its key file (store.key) with made-up secrets, so use
// a folder in the temporary folder and delete it when the runs are done.
//
// benchTemplate is the inventory of n entries, made once: half servers, a
// quarter conns (postgres with a stored password, redis), the rest VPNs, in
// ten groups, with one stored secret per four entries.
func benchTemplate(b *testing.B, n int) string {
	t := &benchTemplates
	t.Lock()
	defer t.Unlock()
	if d, ok := t.dir[n]; ok {
		return d
	}
	port, key := benchSSH(b)
	home := filepath.Join(t.root, fmt.Sprintf("home-%d", n))
	if c := os.Getenv("KOMANDO_BENCH_CACHE"); c != "" { // a folder that keeps the templates between runs
		home = filepath.Join(c, fmt.Sprintf("home-%d", n))
		if _, err := os.Stat(home); err == nil {
			t.dir[n] = home
			return home
		}
	}
	b.Setenv("KOMANDO_HOME", home)
	b.Setenv("KOMANDO_KEYCHAIN", "off")
	store.Close()
	err := store.Update(store.Save(), func(s *store.State) error {
		for i := range n {
			g := []string{fmt.Sprintf("g%d", i%10)}
			tags := []string{fmt.Sprintf("t%d", i%7)}
			switch i % 8 {
			case 0, 1, 2, 3:
				name := fmt.Sprintf("h%05d", i)
				h := &store.Host{Name: name, Address: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), Port: 22,
					User: "deploy", Identity: key, Groups: g, Tags: tags, Protected: i%20 == 0}
				if k := i/8*4 + i%8; k < benchLive {
					h.Address, h.Port = "127.0.0.1", port
					h.Groups = append(h.Groups, "live") // `test @live`
				}
				s.Hosts[name] = h
			case 4, 5:
				name := fmt.Sprintf("c%05d", i)
				s.Conns[name] = &store.Conn{Name: name, Kind: "postgres", URL: fmt.Sprintf("postgres://app@10.1.%d.%d:5432/db", i>>8&255, i&255),
					PasswordRef: fmt.Sprintf("credential:pw%05d", i), Groups: g, Tags: tags}
			case 6:
				name := fmt.Sprintf("c%05d", i)
				s.Conns[name] = &store.Conn{Name: name, Kind: "redis", URL: fmt.Sprintf("redis://10.2.%d.%d:6379", i>>8&255, i&255), Groups: g, Tags: tags}
			default:
				name := fmt.Sprintf("v%05d", i)
				s.Vpns[name] = &store.Vpn{Name: name, Kind: "system", Service: "bench-" + name}
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	for i := 4; i < n; i += 8 { // a stored password for each postgres conn of the first kind
		if err := vault.Set(store.Save(), fmt.Sprintf("pw%05d", i), fmt.Sprintf("secret-value-%05d-xx", i)); err != nil {
			b.Fatal(err)
		}
	}
	// a real home has runtime.json (a store move writes it, and so does any VPN, login or
	// tunnel): a record of no session makes the file, so the idle-session reaper takes the
	// path it takes there
	if err := store.UpdateRuntime(store.Save(), func(s *store.State) error {
		s.LoginDeclined = map[string]time.Time{"bench": time.Now()}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	store.Close()
	t.dir[n] = home
	return home
}

// benchPointLive points the live hosts at this run's SSH server and key (a
// template kept from an earlier run holds the port and key path of that run).
func benchPointLive(b *testing.B) {
	port, key := benchSSH(b)
	err := store.Update(store.Save(), func(s *store.State) error {
		for i := range benchLive {
			h := s.Hosts[benchLiveName(i)]
			h.Port, h.Identity = port, key
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	store.Close()
}

// benchCopy gives a benchmark its own copy of the template, so one that
// writes (test) never changes what the next one reads.
func benchCopy(b *testing.B, from string) string {
	return benchCopyTo(b, from, filepath.Join(b.TempDir(), "home"))
}

// benchCopyTo is benchCopy into the folder to.
func benchCopyTo(b *testing.B, from, to string) string {
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o600)
	})
	if err != nil {
		b.Fatal(err)
	}
	return to
}

// benchRun is one komando call in this process: its output and exit code.
func benchRun(home string, args ...string) (string, int) {
	env := map[string]string{"KOMANDO_HOME": home, "KOMANDO_KEYCHAIN": "off", "HOME": home}
	var o, e bytes.Buffer
	c := engine.Call{Program: "komando", LookupEnv: envOf(env, &sync.Map{}), Stdout: &o, Stderr: &e}
	code := RunCall(context.Background(), c, args)
	return o.String() + e.String(), code
}

type benchOp struct {
	name string
	args []string
	cold bool // the store handle is closed before each call
}

// benchOps are the calls an app or a script makes most.
func benchOps() []benchOp {
	return []benchOp{
		{"version", []string{"version"}, false},
		{"list", []string{"list", "-o", "json"}, false},
		{"list-cold", []string{"list", "-o", "json"}, true},
		{"list-kind", []string{"database", "postgres", "list", "-o", "json"}, false},
		{"list-hosts", []string{"host", "ssh", "list", "-o", "json"}, false},
		{"show-host", []string{"host", "ssh", "show", "h00000", "-o", "json"}, false},
		{"show-conn", []string{"database", "postgres", "show", "c00004", "-o", "json"}, false},
		{"status", []string{"status", "-o", "json"}, false},
		{"status-changed", []string{"status", "--changed", "-o", "json"}, false},
		{"export-hosts", []string{"export", "kind:host", "-o", "json"}, false},
		{"export-missing", []string{"export", "no-such-name", "-o", "json"}, false}, // exit 3: the fixed cost before an entry is looked at
		// cold: a new process opens the store for every call, which asks the keychain
		{"status-cold", []string{"status", "-o", "json"}, true},
		{"export-hosts-cold", []string{"export", "kind:host", "-o", "json"}, true},
		{"export-missing-cold", []string{"export", "no-such-name", "-o", "json"}, true},
		{"test20", []string{"test", "@live", "-o", "json"}, false},
	}
}

// benchKeychain counts what a call asks the keychain for, with stand-ins that
// touch no keychain: the store's key (store.KeySource) and its change count
// (read and raised: store.GenerationKeeper). In keychain mode each of them is
// one `security` child process, and so is `default-keychain`, once per process;
// the home of these benchmarks keeps its key in a file, so only the count is
// asked there. The stand-in says "no count is kept", which is what a key-file
// home on a Mac with no count left in the keychain answers.
type benchKeychain struct{ key, get, set atomic.Int64 }

func benchCountKeychain(b *testing.B) *benchKeychain {
	c := &benchKeychain{}
	key, keeper := store.KeySource, store.GenerationKeeper
	store.KeySource = func(meta map[string]string, create bool) ([]byte, map[string]string, error) {
		c.key.Add(1)
		return key(meta, create)
	}
	store.GenerationKeeper = store.GenerationKeep{
		Get: func() (uint64, bool, error) { c.get.Add(1); return 0, false, nil },
		Set: func(uint64) error { c.set.Add(1); return nil },
		Del: func() {},
	}
	b.Cleanup(func() { store.KeySource, store.GenerationKeeper = key, keeper })
	return c
}

func BenchmarkInventory(b *testing.B) {
	benchTemplates.root = b.TempDir()
	b.Cleanup(func() { store.Close() })
	for _, n := range benchSizes {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			tmpl := benchTemplate(b, n)
			for _, op := range benchOps() {
				b.Run(op.name, func(b *testing.B) {
					home := benchCopy(b, tmpl)
					b.Setenv("KOMANDO_HOME", home)
					b.Setenv("KOMANDO_KEYCHAIN", "off")
					store.Close()
					if strings.HasPrefix(op.name, "test") {
						benchPointLive(b)
					}
					out, code := benchRun(home, op.args...)
					if code > 1 && code != 3 && !strings.HasPrefix(op.name, "test") {
						b.Fatalf("%v: exit %d: %.300s", op.args, code, out)
					}
					if strings.HasPrefix(op.name, "test") { // the targets must be reached, not refused
						i := strings.Index(out, `"summary"`)
						if i < 0 || !strings.Contains(out[i:], fmt.Sprintf(`"total":%d`, benchLive)) {
							b.Fatalf("%v: exit %d: %.400s", op.args, code, out)
						}
						b.Logf("%s: %.120s", op.name, out[i:])
					}
					kc := benchCountKeychain(b)
					kc.key.Store(0)
					kc.get.Store(0)
					kc.set.Store(0)
					steps, scans, loads := sealdb.Steps(), sealdb.PolicyScans(), store.Loads()
					b.ResetTimer()
					for b.Loop() {
						if op.cold {
							b.StopTimer()
							store.Close()
							b.StartTimer()
						}
						benchRun(home, op.args...)
					}
					b.StopTimer()
					f := float64(b.N)
					b.ReportMetric(float64(sealdb.Steps()-steps)/f, "steps/op")
					b.ReportMetric(float64(sealdb.PolicyScans()-scans)/f, "scans/op")
					b.ReportMetric(float64(store.Loads()-loads)/f, "loads/op")
					b.ReportMetric(float64(kc.key.Load())/f, "keysrc/op")
					b.ReportMetric(float64(kc.get.Load())/f, "cntget/op")
					b.ReportMetric(float64(kc.set.Load())/f, "cntset/op")
				})
			}
		})
	}
}
