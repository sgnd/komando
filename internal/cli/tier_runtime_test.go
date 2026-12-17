package cli

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/store"
)

// The tier table (internal/capability) describes what each command needs;
// what really stops a command is code in its handler (Guard, GuardConns,
// guardSafety, guardProtection, the person checks). TestTierMatchesRuntime
// is the proof that the two agree: every tier row above read, and the
// floor of every leaf that changes something, is run here as an AI agent
// through the real entry with --dry-run, and the stop it reports
// (meta.would_be_blocked, or the error a command gives even under
// --dry-run) must be the one its tier names.

// tierRun is one run. row names the tier row it proves (tierRowName), or
// "floor" for a leaf's plain run with no row applying.
type tierRun struct {
	row       string
	id        string   // today's command ID; its path is the ID's words
	args      []string // the words after the path
	protected bool     // the target is protected: change expects PROTECTED_TARGET
}

var tierRuns = []tierRun{
	// dangerous
	{"storage object delete dangerous", "storage.s3.object.delete", []string{"s3", "a.txt"}, false},
	{"registry image delete dangerous", "registry.oci.image.delete", []string{"reg", "app:1"}, false},
	{"registry image prune dangerous", "registry.oci.image.prune", []string{"reg", "app", "--keep", "1"}, false},
	{"credential key remove --delete-file dangerous", "credential.key.remove", []string{"k1", "--delete-file"}, false},
	{"host exec dynamic dangerous", "host.ssh.exec", []string{"dev", "--", "rm -rf /"}, false},
	{"snippet exec dynamic dangerous", "snippet.exec", []string{"wipe", "dev"}, false},
	{"cluster exec dynamic dangerous", "cluster.kubernetes.exec", []string{"k8s", "pod/a", "--", "rm", "-rf", "/"}, false}, // a pod runs its words as given: one word would be a program named "rm -rf /"
	{"cluster raw dynamic dangerous", "cluster.kubernetes.raw", []string{"k8s", "--write", "--", "delete", "pod", "a"}, false},
	{"cache raw dynamic dangerous", "cache.redis.raw", []string{"r", "--write", "--", "FLUSHALL"}, false},
	{"host ssh add --proxy-command dynamic dangerous", "host.ssh.add", []string{"x", "--address", "10.0.0.9", "--proxy-command", "rm -rf /"}, false},
	{"host ssh edit --proxy-command dynamic dangerous", "host.ssh.edit", []string{"dev", "--proxy-command", "rm -rf /"}, false},
	// safety
	{"policy remove safety", "policy.remove", []string{"kubectl apply"}, false},
	{"policy edit --off safety", "policy.edit", []string{"docker-prune", "--off"}, false},
	{"policy edit --add-server safety", "policy.edit", []string{"docker-prune", "--off", "--add-server", "dev"}, false},
	{"policy edit --add-group safety", "policy.edit", []string{"docker-prune", "--off", "--add-group", "g1"}, false},
	{"floor", "policy.edit", []string{"docker-prune", "--rm-server", "dev"}, false},
	{"config set dynamic safety", "config.set", []string{"audit", "false"}, false},
	{"host tunnel start dynamic safety", "host.ssh.tunnel.start", []string{"dev", "-L", "0.0.0.0:15432:localhost:5432"}, false},
	{"host ssh add --proxy-command dynamic safety", "host.ssh.add", []string{"y", "--address", "10.0.0.9", "--proxy-command", "nc %h %p"}, false},
	{"host ssh edit --proxy-command dynamic safety", "host.ssh.edit", []string{"dev", "--proxy-command", "nc %h %p"}, false},
	{"snippet create --overwrite --read-only dynamic safety", "snippet.create", []string{"r1", "--overwrite", "--read-only", "--", "uptime"}, false},
	{"host ssh trust dynamic safety", "host.ssh.trust", []string{"dev"}, false},
	{"agent skill uninstall dynamic safety", "agent.skill.uninstall", []string{"--project"}, false},
	{"host edit --protected=false safety", "host.ssh.edit", []string{"prod", "--protected=false"}, false},
	{"cache edit --protected=false safety", "cache.redis.edit", []string{"r-prot", "--protected=false"}, false},
	{"storage edit --protected=false safety", "storage.s3.edit", []string{"s3-prot", "--protected=false"}, false},
	{"registry edit --protected=false safety", "registry.oci.edit", []string{"reg-prot", "--protected=false"}, false},
	{"site edit --protected=false safety", "site.web.edit", []string{"site-prot", "--protected=false"}, false},
	{"cluster edit --protected=false safety", "cluster.kubernetes.edit", []string{"k8s-prot", "--protected=false"}, false},
	{"credential password remove dangerous", "credential.password.remove", []string{"pw"}, false},
	{"credential token remove dangerous", "credential.token.remove", []string{"pw"}, false},
	{"floor", "credential.password.rename", []string{"pw", "pw2"}, false},
	{"floor", "credential.token.rename", []string{"pw", "pw2"}, false},
	{"floor", "credential.password.add", []string{"pw3", "--from-env", "PW"}, false},
	{"floor", "credential.token.add", []string{"pw3", "--from-env", "PW"}, false},
	{"copy --sync --delete dangerous", "copy", []string{"dev:/tmp/a", "b", "--sync", "--delete"}, false},
	{"floor", "copy", []string{"dev:/tmp/a", "b", "--sync"}, false},
	{"floor", "copy", []string{"dev:/tmp/a", "b"}, false},
	{"floor", "copy", []string{"a.txt", "dev:/tmp/"}, false},
	{"floor", "copy", []string{"dev:/tmp/a", "."}, false},
	{"floor", "copy", []string{"a.txt", "s3:"}, false},
	{"floor", "copy", []string{"s3:a.txt", "."}, false},
	// person
	{"config approval-code person", "config.approval-code", nil, false},
	{"config vault passphrase person", "config.vault.passphrase", nil, false},
	{"config vault keychain not --off person", "config.vault.keychain", nil, false},
	{"cluster shell person", "cluster.kubernetes.shell", []string{"k8s", "pod/a"}, false},
	{"credential certificate add person", "credential.certificate.add", []string{"ca1", "--key", "ca.pub", "--hosts", "*.corp.example"}, false},
	{"host shell person", "host.ssh.shell", []string{"dev"}, false},
	{"host ssh trust --reset person", "host.ssh.trust", []string{"prod", "--reset"}, false},
	{"export --sealed person", "export", []string{"--sealed", "--to", "out.kmd"}, false},
	{"export --for-phone person", "export", []string{"--for-phone", "--to", "out.kmd"}, false},
	// change rows
	{"host ssh test --end change", "host.ssh.test", []string{"dev", "--end"}, false},
	{"host ssh test --end change", "host.ssh.test", []string{"prod", "--end"}, true}, // #558: the change-tier guard
	{"test --end change", "test", []string{"--end"}, false},
	{"group remove change", "group.remove", []string{"g1"}, false},
	{"host ssh exec --stop change", "host.ssh.exec", []string{"dev", "--attach", attachID, "--stop"}, false},
	{"host ssh exec --stop change", "host.ssh.exec", []string{"prod", "--attach", tierProdSession, "--stop"}, true},
	{"host ssh exec --remove change", "host.ssh.exec", []string{"dev", "--attach", attachID, "--remove"}, false},
	{"host ssh exec --remove change", "host.ssh.exec", []string{"prod", "--attach", tierProdSession, "--remove"}, true},
	// the floor: a leaf that changes something, run with no row applying
	{"floor", "cache.redis.add", []string{"c2", "redis://127.0.0.1:1"}, false},
	{"floor", "cache.redis.edit", []string{"r", "--notes", "x"}, false},
	{"floor", "cache.redis.raw", []string{"r", "--", "GET", "k"}, false},
	{"floor", "cache.redis.remove", []string{"r"}, false},
	{"floor", "cache.redis.rename", []string{"r", "r9"}, false},
	{"floor", "cluster.kubernetes.edit", []string{"k8s", "--notes", "x"}, false},
	{"floor", "cluster.kubernetes.exec", []string{"k8s", "pod/a", "--", "ls"}, false},
	{"floor", "cluster.kubernetes.raw", []string{"k8s", "--", "get", "pods"}, false},
	{"floor", "cluster.kubernetes.remove", []string{"k8s"}, false},
	{"floor", "cluster.kubernetes.rename", []string{"k8s", "k8s9"}, false},
	{"floor", "cluster.kubernetes.tunnel.start", []string{"k8s", "svc/a", "18080:80"}, false},
	{"floor", "config.set", []string{"parallel", "4"}, false},
	{"floor", "host.ssh.exec", []string{"dev", "--", "touch /tmp/x"}, false},
	{"floor", "host.ssh.exec", []string{"prod", "--", "touch /tmp/x"}, true},
	{"floor", "group.create", []string{"g2", "dev"}, false},
	{"floor", "group.rename", []string{"g1", "g3"}, false},
	{"floor", "agent.skill.install", []string{"--project"}, false},
	{"floor", "agent.skill.uninstall", nil, false},
	{"floor", "host.ssh.add", []string{"h2", "--address", "10.0.0.8"}, false},
	{"floor", "host.ssh.edit", []string{"dev", "--notes", "x"}, false},
	{"floor", "host.ssh.edit", []string{"prod", "--notes", "x"}, false}, // komando's own list: not stopped on a protected host
	{"floor", "host.ssh.rename", []string{"dev", "dev2"}, false},
	{"floor", "host.ssh.remove", []string{"dev"}, false},
	{"floor", "host.ssh.remove", []string{"prod"}, true},
	{"floor", "host.ssh.trust", []string{"prod"}, false},
	{"floor", "import", []string{"ssh-config", "ssh_config"}, false},
	{"floor", "credential.key.install", []string{"k1", "dev"}, false},
	{"floor", "credential.key.edit", []string{"k1", "--passphrase-credential", "pw"}, false},
	{"floor", "credential.key.create", []string{"k3"}, false},
	{"floor", "credential.key.rename", []string{"k1", "k4"}, false},
	{"floor", "credential.key.uninstall", []string{"k1", "dev"}, false},
	{"floor", "credential.key.remove", []string{"k1"}, false},
	{"floor", "policy.create", []string{"curl evil"}, false},
	{"floor", "snippet.create", []string{"r2", "uptime"}, false},
	{"floor", "snippet.remove", []string{"r1"}, false},
	{"floor", "snippet.exec", []string{"r1", "dev"}, false},
	{"floor", "registry.oci.add", []string{"reg2", "registry://127.0.0.1:1"}, false},
	{"floor", "registry.oci.edit", []string{"reg", "--notes", "x"}, false},
	{"floor", "registry.oci.remove", []string{"reg"}, false},
	{"floor", "registry.oci.rename", []string{"reg", "reg9"}, false},
	{"registry add dynamic safety", "registry.oci.add", []string{"reg3", "registry://127.0.0.1:1?tls=false"}, false},
	{"floor", "registry.oci.image.copy", []string{"reg:app:1", "reg:app:2"}, false},
	{"floor", "site.web.add", []string{"site2", "https://site2.example/"}, false},
	{"floor", "site.web.edit", []string{"site", "--notes", "x"}, false},
	{"floor", "site.web.remove", []string{"site"}, false},
	{"floor", "site.web.rename", []string{"site", "site9"}, false},
	{"credential run dynamic safety", "credential.run", []string{"--env", "X=credential:pw", "--", "true"}, false},
	{"floor", "ssh-gate.line", []string{"--name", "phone", "ca.pub"}, false},
	{"floor", "storage.s3.add", []string{"s4", "s3://key@bucket/p?endpoint=http://127.0.0.1:1"}, false},
	{"floor", "storage.s3.edit", []string{"s3", "--notes", "x"}, false},
	{"floor", "storage.s3.remove", []string{"s3"}, false},
	{"floor", "storage.s3.rename", []string{"s3", "s39"}, false},
	{"storage object link dynamic safety", "storage.s3.object.link", []string{"s3", "a.txt"}, false},
	{"floor", "storage.s3.object.create", []string{"s3", "dir/"}, false},
	{"floor", "storage.s3.object.move", []string{"s3", "a.txt", "b.txt"}, false},
	{"floor", "host.ssh.tunnel.start", []string{"dev", "-L", "15432:localhost:5432"}, false},
	{"floor", "credential.key.add", []string{"k5", "id_k5"}, false},
	{"credential key uninstall dynamic dangerous", "credential.key.uninstall", []string{"k6", "kh"}, false},
	{"import dynamic dangerous", "import", []string{"ssh-config", "ssh_config_rm"}, false},
	{"import dynamic safety", "import", []string{"ssh-config", "ssh_config_nc"}, false},
}

// tierUnreached are the rows and floors this test cannot run, by name
// and today's ID, with the reason and where the stop is proved instead.
var tierUnreached = map[string]string{
	// the condition needs what a unit run cannot give; the stop is proved there
	"host ssh test dynamic person | host.ssh.test":                             "needs a server that asks a second factor",
	"import dynamic person | import":                                           "needs a sealed file from export --sealed, which only a person makes",
	"ssh-gate person | ssh-gate":                                               "sshd starts it for a key; an agent never runs ssh-gate itself",
	"update dynamic safety | update":                                           "needs a release site",
	"floor | update":                                                           "needs a release site",
	"config vault keychain dynamic safety | config.vault.keychain":             "tests run with KOMANDO_KEYCHAIN=off",
	"floor | config.vault.keychain":                                            "tests run with KOMANDO_KEYCHAIN=off; a plain run is the not --off person row",
	"floor | credential.certificate.remove":                                    "adding the CA it removes needs a person",
	"credential key install --public-key-file person | credential.key.install": "a device's key is put by a person at a terminal: a unit run has none",
	"floor | host.ssh.tunnel.stop":                                             "no stop for an agent: change on an unprotected target",
	"floor | cluster.swarm.raw":                                                "a swarm manager is a server until E1 gives it an entry; kubernetes raw holds the run",
	"cluster raw dynamic dangerous | cluster.swarm.raw":                        "a swarm manager is a server until E1 gives it an entry; kubernetes raw holds the run",
	"floor | cluster.kubernetes.add":                                           "a Kubernetes conn logs in with a whole kubeconfig from the vault, which a unit run has not got",
	"floor | credential.run":                                                   "an agent always meets the row: credential run always hands a secret on",
	"floor | storage.s3.object.link":                                           "an agent always meets the row: a link is always --reveal for an agent",
}

// databaseTierConns are one conn of each database provider: the runs of
// the database leaves use the conn of their provider. Snowflake goes
// through dev, so no run looks up a Snowflake host; BigQuery has an
// emulator endpoint, so no run asks Google for a login.
var databaseTierConns = []struct{ name, provider, url, prot, via, drop string }{
	{"pg", "postgres", "postgres://u@127.0.0.1:1/app", "postgres://u@127.0.0.1:2/app", "", "DROP TABLE t"},
	{"my", "mysql", "mysql://u@127.0.0.1:1/app", "mysql://u@127.0.0.1:2/app", "", "DROP TABLE t"},
	{"ms", "sqlserver", "sqlserver://u@127.0.0.1:1/app", "sqlserver://u@127.0.0.1:2/app", "", "DROP TABLE t"},
	{"ora", "oracle", "oracle://u@127.0.0.1:1/APP", "oracle://u@127.0.0.1:2/APP", "", "DROP TABLE t"},
	{"lite", "sqlite", "", "", "", "DROP TABLE t"}, // files in the seed's folder
	{"mg", "mongodb", "mongodb://u@127.0.0.1:1/app", "mongodb://u@127.0.0.1:2/app", "", `{"dropDatabase": 1}`},
	{"ch", "clickhouse", "clickhouse://u@127.0.0.1:1/app", "clickhouse://u@127.0.0.1:2/app", "", "DROP TABLE t"},
	{"sf", "snowflake", "snowflake://u@acct/APP/PUBLIC", "snowflake://u@acct2/APP/PUBLIC", "dev", "DROP TABLE t"},
	{"bq", "bigquery", "bigquery://my-project/app?endpoint=http://127.0.0.1:1", "bigquery://my-project/app?endpoint=http://127.0.0.1:2", "", "DROP TABLE t"},
}

// The database runs: today's db query, dump, restore, shell and add, on
// every provider of the table that has the verb (moving a type keeps the
// runs of each of its IDs on every new path).
func init() {
	for _, d := range databaseTierConns {
		id := "database." + d.provider + "."
		tierRuns = append(tierRuns,
			tierRun{"database query dynamic dangerous", id + "query", []string{d.name, "--write", d.drop}, false},
			tierRun{"floor", id + "query", []string{d.name, map[bool]string{true: `{"find": "t"}`, false: "SELECT 1"}[d.provider == "mongodb"]}, false},
			// add saves another one; a plain-HTTP endpoint would need a yes there
			tierRun{"floor", id + "add", []string{d.name + "2", strings.Replace(cmp.Or(d.url, "sqlite:///var/lib/app2.db"), "endpoint=http:", "endpoint=https:", 1)}, false},
			tierRun{"database edit --protected=false safety", id + "edit", []string{d.name + "-prot", "--protected=false"}, false},
			tierRun{"floor", id + "edit", []string{d.name, "--notes", "x"}, false},
			tierRun{"floor", id + "remove", []string{d.name}, false},
			tierRun{"floor", id + "rename", []string{d.name, d.name + "9"}, false},
		)
		tierDisagree[id+"edit "+d.name+"-prot --protected=false"] = "PROTECTED_TARGET" // as the other edits (C429)
		built := func(verb string) bool {
			l, ok := capability.Find(capability.Key{Type: "database", Provider: d.provider, Verb: verb})
			return ok && l.State == capability.Built
		}
		if built("shell") {
			tierRuns = append(tierRuns, tierRun{"database shell person", id + "shell", []string{d.name}, false})
		}
		if built("backup") { // C424: every connection
			tierRuns = append(tierRuns, tierRun{"database backup dynamic person", id + "backup", []string{d.name, "--to", d.name + "-copy.sql"}, false})
		}
		if built("restore") {
			tierRuns = append(tierRuns, tierRun{"database restore dangerous", id + "restore", []string{d.name, "--from", "dump.sql"}, false})
		}
		// user add and edit give a user a saved password: dangerous, as
		// restore (D3, C495)
		for _, verb := range []string{capability.UserAdd, capability.UserEdit} {
			l, ok := capability.Find(capability.Key{Type: "database", Provider: d.provider, Area: capability.UserArea, Verb: verb})
			if ok && l.State == capability.Built {
				tierRuns = append(tierRuns, tierRun{"database user " + verb + " dangerous", id + capability.UserArea + "." + verb,
					[]string{d.name, "app_ro", "--" + capability.UserCredential, "pw"}, false})
			}
		}
	}
}

// tierDisagree are the runs whose stop is not the one the tier names, with
// the stop they give. Each was sent to the CLI coordinator (C418 B4a); the
// stricter side holds until it is decided. A run that agrees again fails
// until its line goes.
var tierDisagree = map[string]string{
	// the same strength under another code (C429: one code later)
	"host.ssh.edit prod --protected=false":               "PROTECTED_TARGET", // vpn edit gives SAFETY_SETTING
	"cache.redis.edit r-prot --protected=false":          "PROTECTED_TARGET",
	"storage.s3.edit s3-prot --protected=false":          "PROTECTED_TARGET",
	"registry.oci.edit reg-prot --protected=false":       "PROTECTED_TARGET",
	"site.web.edit site-prot --protected=false":          "PROTECTED_TARGET",
	"cluster.kubernetes.edit k8s-prot --protected=false": "PROTECTED_TARGET",
	// stricter than its read tier: an AI agent's raw command whose reply
	// can hold stored data asks a person (cachex.RepliesWithData), as key
	// read does; the tier stays read for a person's forms
	"cache.redis.raw r -- GET k": "POLICY_BLOCKED",
}

// tierProof is the test that asserts a stop without --dry-run.
type tierProof struct {
	test string // the test function
	via  string // the table variable it runs, when the case sits there
	cmd  string // the command it runs, when not the one of the key
	stop string // the code it asserts, when not the one the tier names
}

// tierProvedBy names, for each run pinned with no stop under --dry-run and
// each unreached row whose stop a run can meet, the test that asserts that
// stop without --dry-run (Audit's lows on #550). tierProofsExist checks
// that the test exists and that its body (with the table it runs) names
// the command and the code.
var tierProvedBy = map[string]tierProof{
	"host ssh test dynamic person | host.ssh.test":                             {test: "TestTestKeepsATwoFactorSession", cmd: "test", stop: "NO_AUTH"},
	"import dynamic person | import":                                           {test: "TestSealedNeedsPerson"},
	"update dynamic safety | update":                                           {test: "TestUpdateOlderAgentNeedsWindow"},
	"floor | update":                                                           {test: "TestUpdateInstallsNewest"},
	"config vault keychain dynamic safety | config.vault.keychain":             {test: "TestSecretKeychainOff"},
	"floor | config.vault.keychain":                                            {test: "TestSecretKeychainNeedsPerson"},
	"floor | credential.certificate.remove":                                    {test: "TestHostCAPersonAddsAndAnyoneRemoves"},
	"floor | cluster.kubernetes.add":                                           {test: "TestClusterAddKind"},
	"credential key install --public-key-file person | credential.key.install": {test: "TestDeviceKeyChecksFirst"},
}

func TestTierMatchesRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every command above read")
	}
	covered := map[string]bool{}
	for _, r := range tierRuns {
		covered[r.row+" | "+r.id] = true
	}
	needed := tierNeeded()
	tierProofsExist(t)
	for _, r := range tierRuns {
		if _, ok := needed[r.row+" | "+r.id]; !ok {
			t.Errorf("run %q | %s proves no row the table has for that command: remove or rename it", r.row, r.id)
		}
	}
	for need := range tierUnreached {
		if _, ok := needed[need]; !ok {
			t.Errorf("tierUnreached %q names no row the table has: remove it", need)
		}
	}
	for need, why := range needed {
		if !covered[need] && tierUnreached[need] == "" {
			t.Errorf("%s (%s): no run and no reason in tierUnreached", need, why)
		}
	}
	// every provider of a moved type has a run of each leaf shape the
	// table pins: a kind or a leaf that was left out fails here
	shapes := map[string][]string{
		"vpn":   {"add", "edit", "rename", "remove", "start", "stop"},
		"queue": {"add", "edit", "rename", "remove", "topic.create", "topic.delete", "message.create", "message.delete"},
	}
	hasRun := map[string]bool{}
	for _, r := range tierRuns {
		hasRun[r.id] = true
	}
	for typ, verbs := range shapes {
		for _, p := range capability.Children(typ) {
			for _, verb := range verbs {
				if id := typ + "." + p + "." + verb; !hasRun[id] {
					t.Errorf("no tier run of %s", id)
				}
			}
		}
	}
	// the home is seeded once (hosts, conns, keys, fake servers: most of what
	// a case cost) and put back from a copy before each case: a case starts
	// from the seed, as it did from a home of its own, and no run keeps what
	// an earlier run changed
	invHome(t)
	tierSeed(t)
	store.Close()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	restore := snapshotDirs(t, os.Getenv("HOME"), wd)
	ran := 0
	for _, r := range tierRuns {
		name := r.id + " " + strings.Join(r.args, " ")
		t.Run(name, func(t *testing.T) {
			store.Close()
			restore(t)
			invEnv(t)
			want := tierStop(r)
			args := append([]string{"--dry-run", "-o", "json"}, strings.Split(r.id, ".")...)
			stdout, _, _ := goldenExec(t, true, append(args, r.args...), "")
			got := runStop(stdout)
			if slices.Contains(tierStopAlso[want], got) {
				got = want // the same stop under its handler's code
			}
			if e := runErr(stdout); e == "USAGE" || strings.HasSuffix(e, "_NOT_FOUND") {
				t.Fatalf("the command never reached its checks (%s):\n%s", e, stdout)
			}
			ran++
			if d, ok := tierDisagree[name]; ok {
				if got == want {
					t.Errorf("the table and the handler agree now (%q): remove the tierDisagree line", got)
				} else if got != d {
					t.Errorf("stop %q, want %q (tierDisagree says %q)", got, want, d)
				}
				return
			}
			if got != want {
				t.Errorf("row %q: stop %q, want %q", r.row, got, want)
			}
		})
	}
	if err := pinCount("tier run", ran, len(tierRuns)); err != nil {
		t.Error(err)
	}
}

// tierProofsExist: every run pinned with no stop has a named proof, no
// reason points at a file instead of a function, and every named test
// function exists.
func tierProofsExist(t *testing.T) {
	for run, code := range tierDisagree {
		if _, ok := tierProvedBy[run]; code == "" && !ok {
			t.Errorf("%q shows no stop under --dry-run: name the test that asserts its stop in tierProvedBy", run)
		}
	}
	for need, why := range tierUnreached {
		if strings.Contains(why, "_test.go") {
			t.Errorf("tierUnreached %q names a file: name the test function in tierProvedBy", need)
		}
	}
	files, _ := filepath.Glob("*_test.go")
	var src strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src.Write(b)
	}
	for key, pr := range tierProvedBy {
		_, pinned := tierDisagree[key]
		if _, unreached := tierUnreached[key]; !pinned && !unreached {
			t.Errorf("tierProvedBy %q names no pinned run or unreached row: remove it", key)
		}
		body := goBlock(src.String(), "func "+pr.test+"(t *testing.T)")
		if body == "" {
			t.Errorf("tierProvedBy %q: no test function %s", key, pr.test)
			continue
		}
		cmd, stop := tierProofWant(key, pr)
		if pr.via != "" {
			table := goBlock(src.String(), "var "+pr.via+" = ")
			if table == "" || !strings.Contains(body, pr.via) {
				t.Errorf("tierProvedBy %q: %s does not run a table %s", key, pr.test, pr.via)
			}
			// the command and its code on one entry of the table
			if !tableHasCase(table, cmd, stop) {
				t.Errorf("tierProvedBy %q: no entry of %s runs %q and asserts %s", key, pr.via, cmd, stop)
			}
			continue
		}
		if !runsCmd(body, cmd) {
			t.Errorf("tierProvedBy %q: %s does not run %q", key, pr.test, cmd)
		}
		if stop != "" && !strings.Contains(body, `"`+stop+`"`) {
			t.Errorf("tierProvedBy %q: %s does not assert %s", key, pr.test, stop)
		}
	}
}

// runsCmd: text names every word of cmd quoted, or the whole phrase.
func runsCmd(text, cmd string) bool {
	if strings.Contains(text, cmd) {
		return true
	}
	for _, w := range strings.Fields(cmd) {
		if !strings.Contains(text, `"`+w+`"`) {
			return false
		}
	}
	return true
}

// tableHasCase: one entry of a table literal (a composite literal that
// starts a line at one tab) runs cmd and names stop.
func tableHasCase(table, cmd, stop string) bool {
	var entries []string
	for _, line := range strings.Split(table, "\n") {
		if strings.HasPrefix(line, "\t{") || len(entries) == 0 {
			entries = append(entries, line)
			continue
		}
		entries[len(entries)-1] += "\n" + line
	}
	for _, e := range entries[1:] {
		if runsCmd(e, cmd) && (stop == "" || strings.Contains(e, `"`+stop+`"`)) {
			return true
		}
	}
	return false
}

// TestTableHasCase: the command and its code must sit on the same entry.
func TestTableHasCase(t *testing.T) {
	table := "var cases = []c{\n" +
		"\t{args: []string{\"host\", \"trust\", \"web1\"}, code: \"POLICY_BLOCKED\"},\n" +
		"\t{args: []string{\"policy\", \"remove\", \"x\"},\n\t\tcode: \"SAFETY_SETTING\"},\n"
	tests := []struct {
		name, cmd, stop string
		want            bool
	}{
		{"code on another entry", "host trust", "SAFETY_SETTING", false},
		{"same entry", "host trust", "POLICY_BLOCKED", true},
		{"entry over two lines", "policy remove", "SAFETY_SETTING", true},
		{"no such command", "host shell", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tableHasCase(table, tt.cmd, tt.stop); got != tt.want {
				t.Errorf("tableHasCase(%q, %q) = %v, want %v", tt.cmd, tt.stop, got, tt.want)
			}
		})
	}
}

// tierProofWant is the command a proof must run and the code it must
// assert: from the key (a pinned run, or "row | ID") unless the proof says.
func tierProofWant(key string, pr tierProof) (cmd, stop string) {
	if row, id, ok := strings.Cut(key, " | "); ok {
		cmd, stop = strings.ReplaceAll(id, ".", " "), tierStop(tierRun{row: row})
	} else {
		id := strings.Fields(key)[0]
		cmd = strings.ReplaceAll(id, ".", " ")
		for _, r := range tierRuns {
			if r.id+" "+strings.Join(r.args, " ") == key {
				stop = tierStop(r)
			}
		}
	}
	if pr.cmd != "" {
		cmd = pr.cmd
	}
	if pr.stop != "" {
		stop = pr.stop
	}
	return cmd, stop
}

// goBlock is the Go source from head to the end of its block (a line that
// is only "}" or ")"), or "".
func goBlock(src, head string) string {
	i := strings.Index(src, head)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	if j := strings.Index(rest, "\n}\n"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// tierStopAlso are other codes that are the stop of a tier: the same stop
// under the code its handler gives (chief, 2026-11-25: C428 for
// NEEDS_TERMINAL and OPEN_BIND, C431 for SECRET_DESTINATION and
// SENSITIVE_FILE).
var tierStopAlso = map[string][]string{
	"NEEDS_PERSON":   {"NEEDS_TERMINAL"},
	"SAFETY_SETTING": {"OPEN_BIND", "SECRET_DESTINATION", "SENSITIVE_FILE"},
}

// tierStop is the stop a run's tier names.
func tierStop(r tierRun) string {
	words := strings.Fields(r.row)
	switch words[len(words)-1] {
	case "dangerous":
		return "POLICY_BLOCKED"
	case "safety":
		return "SAFETY_SETTING"
	case "person":
		return "NEEDS_PERSON"
	}
	if r.protected {
		return "PROTECTED_TARGET"
	}
	return ""
}

// tierNeeded is every (row or floor, today ID) the table says is above
// read, keyed as tierRuns and tierUnreached name it.
func tierNeeded() map[string]string {
	need := map[string]string{}
	for _, l := range capability.All() {
		if l.State != capability.Built || capability.Highest(l.Key) == capability.Read {
			continue
		}
		ids := l.Today // a leaf with no command of its own is run as the one it carries
		if handlers[l.Key] != nil {
			own := strings.Join(l.Path(), ".")
			ids = []string{own} // a moved leaf is run as itself
		}
		if len(ids) == 0 {
			ids = l.Carries
		}
		if len(ids) == 0 {
			ids = []string{"(no path today)"}
		}
		always := false // a row with no condition decides the base instead of the floor
		for _, r := range capability.Rows(l.Key) {
			always = always || (len(r.When.Flags) == 0 && len(r.When.Words) == 0 && !r.When.Not && r.Dynamic == "")
			if r.Tier == capability.Read {
				continue
			}
			for _, id := range ids {
				need[tierRowName(r)+" | "+id] = l.Key.String()
			}
		}
		if !always && capability.Base(l.Key) > capability.Read {
			for _, id := range ids {
				need["floor | "+id] = l.Key.String()
			}
		}
	}
	return need
}

// tierRowName names a row: its words, its condition and its tier.
func tierRowName(r capability.TierRow) string {
	n := r.Key.String()
	for i, f := range r.When.Flags {
		switch {
		case r.When.Not:
			n += " not --" + f
		case i == 0 && r.When.Value != "":
			n += " --" + f + "=" + r.When.Value
		default:
			n += " --" + f
		}
	}
	for _, w := range r.When.Words {
		n += " " + w
	}
	if r.Dynamic != "" {
		n += " dynamic"
	}
	return n + " " + [...]string{"read", "change", "protected", "dangerous", "safety", "person"}[r.Tier]
}

// runStop is the stop a run reports: meta.would_be_blocked's code, else
// the code of a policy error a command gives even under --dry-run.
func runStop(stdout string) string {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var env struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
		Meta struct {
			Blocked *struct {
				Code string `json:"code"`
			} `json:"would_be_blocked"`
		} `json:"meta"`
	}
	_ = json.Unmarshal([]byte(lines[len(lines)-1]), &env)
	switch {
	case env.Meta.Blocked != nil:
		return env.Meta.Blocked.Code
	case env.Error != nil && slices.Contains(policyStopCodes, env.Error.Code):
		return env.Error.Code
	}
	return ""
}

// runErr is the code of the error a run ends with, or "".
func runErr(stdout string) string {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var env struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(lines[len(lines)-1]), &env)
	if env.Error == nil {
		return ""
	}
	return env.Error.Code
}

// policyStopCodes are the codes of the stops a tier can name or meet.
var policyStopCodes = []string{"NEEDS_PERSON", "NEEDS_TERMINAL", "POLICY_BLOCKED", "SAFETY_SETTING",
	"PROTECTED_TARGET", "WRITE_REQUIRES_FLAG", "CONFIRM_REQUIRED", "OPEN_BIND", "SSH_GATE_REFUSED"}

// tierSeed fills the home: hosts dev and prod (protected, its key pinned)
// on a fake SSH server, the WinRM servers wdev and wprod (protected), one conn or VPN of each kind a run names, and the
// secret, key, snippets, group and deny rule the runs remove.
// tierProdSession is the session of prod that tierSeed records: --stop
// needs the record of the run on this computer.
var tierProdSession = "b" + attachID[1:]

func tierSeed(t *testing.T) {
	t.Chdir(t.TempDir())
	startFakeServer(t)
	// prod on a server of its own: komando takes two names of one server
	// as one, so dev would be protected too
	prodPort := listenFakeSSH(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["prod"].Port = prodPort
		st.Hosts["wdev"] = &store.Host{Name: "wdev", Address: "127.0.0.3", Port: 5985, User: "deploy", OS: store.OSWindows, Transport: store.TransportWinRM, WinRMOpts: &store.WinRMOpts{TLS: "off"}}
		st.Hosts["wprod"] = &store.Host{Name: "wprod", Address: "127.0.0.4", Port: 5985, User: "deploy", OS: store.OSWindows, Transport: store.TransportWinRM, WinRMOpts: &store.WinRMOpts{TLS: "off"}, Protected: true}
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		for _, d := range databaseTierConns {
			c := &store.Conn{Name: d.name, Kind: d.provider, URL: d.url, Via: d.via}
			if d.provider == "sqlite" {
				c.URL = "sqlite://" + filepath.Join(wd, "tier.db")
			}
			st.Conns[d.name] = c
			// its protected twin at another address: one address is one target
			p := &store.Conn{Name: d.name + "-prot", Kind: d.provider, URL: d.prot, Via: d.via, Protected: true}
			if d.provider == "sqlite" {
				p.URL = "sqlite://" + filepath.Join(wd, "tier-prot.db")
			}
			st.Conns[p.Name] = p
		}
		st.Conns["r-prot"] = &store.Conn{Name: "r-prot", Kind: "redis", URL: "redis://127.0.0.1:3", Protected: true}
		st.Conns["s3-prot"] = &store.Conn{Name: "s3-prot", Kind: "s3", URL: "s3://key@bucket2/p?endpoint=http://127.0.0.1:3", Protected: true}
		st.Conns["reg-prot"] = &store.Conn{Name: "reg-prot", Kind: "registry", URL: "registry://127.0.0.1:3?tls=false", Protected: true}
		st.Conns["k8s-prot"] = &store.Conn{Name: "k8s-prot", Kind: "k8s", URL: "k8s://127.0.0.1:3", Protected: true}
		st.Conns["r"] = &store.Conn{Name: "r", Kind: "redis", URL: "redis://127.0.0.1:1"}
		maps.Copy(st.Conns, tierProviderConns())
		st.Conns["s3"] = &store.Conn{Name: "s3", Kind: "s3", URL: "s3://key@bucket/p?endpoint=http://127.0.0.1:1"}
		for _, q := range queueTierConns {
			st.Conns[q.name] = &store.Conn{Name: q.name, Kind: q.provider, URL: q.url}
			st.Conns[q.name+"-prot"] = &store.Conn{Name: q.name + "-prot", Kind: q.provider, URL: strings.Replace(q.url, "127.0.0.1:1", "127.0.0.1:3", 1), Protected: true} // another address: one address is one target
		}
		st.Conns["reg"] = &store.Conn{Name: "reg", Kind: "registry", URL: "registry://127.0.0.1:1?tls=false"}
		st.Conns["site"] = &store.Conn{Name: "site", Kind: "web", URL: "https://site.example/"}
		st.Conns["site-prot"] = &store.Conn{Name: "site-prot", Kind: "web", URL: "https://site-prot.example/", Protected: true}
		st.Conns["k8s"] = &store.Conn{Name: "k8s", Kind: "k8s", URL: "k8s://127.0.0.1:1"}
		for i, p := range capability.Children("vpn") { // one VPN of each kind, with its two twins
			addr := "127.0.0.1:" + strconv.Itoa(2000+i)
			// an edit of a system or openvpn VPN needs its --check, of an l2tp or ipsec VPN its pre-shared key
			var check, psk string
			if oneOf(p, "system", "openvpn") {
				check = addr
			}
			if oneOf(p, "l2tp", "ipsec") {
				psk = "credential:vpn-psk" // not pw: a stored secret that a VPN uses changes what the credential rows stop at
			}
			st.Vpns["vp-"+p] = &store.Vpn{Name: "vp-" + p, Kind: p, Address: addr, Check: check, PSKRef: psk}
			st.Vpns["vp-"+p+"-mfa"] = &store.Vpn{Name: "vp-" + p + "-mfa", Kind: p, Address: addr, Check: check, PSKRef: psk, MFA: true}
			st.Vpns["vp-"+p+"-prot"] = &store.Vpn{Name: "vp-" + p + "-prot", Kind: p, Address: addr, Check: check, PSKRef: psk, Protected: true}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// the runs of dev and prod, started by this agent: stopping one's own run
	// asks no window, so the stop is the tier's alone
	setCallerEnv(t, "KOMANDO_ACTOR", "tier-actor")
	for id, host := range map[string]string{attachID: "dev", tierProdSession: "prod"} {
		putExecSession(t, &store.ExecSession{ID: id, Host: host, Command: "sleep 99", PID: 4242, PGID: 4242, ProcStart: "proc 99", Actor: "tier-actor", Agent: true})
	}
	t.Setenv("PW", "secret-value-1")
	mustRun(t, "credential", "password", "add", "pw", "--from-env", "PW")
	saveSecrets(t, "office-psk")
	mustRun(t, "credential", "key", "create", "k1")
	mustRun(t, "credential", "key", "create", "k6")
	mustRun(t, "snippet", "create", "wipe", "rm -rf /")
	mustRun(t, "snippet", "create", "r1", "uptime")
	mustRun(t, "group", "create", "g1", "dev")
	mustRun(t, "policy", "create", "kubectl apply")
	mustRun(t, "agent", "skill", "install", "--project")
	mustRun(t, "host", "ssh", "trust", "prod", "--yes")
	mustRun(t, "config", "set", "host_key_policy", "strict")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	_ = os.WriteFile("ca.pub", ssh.MarshalAuthorizedKey(sp), 0o600)
	blk, _ := ssh.MarshalPrivateKey(priv, "")
	_ = os.WriteFile("id_k5", pem.EncodeToMemory(blk), 0o600)
	_ = os.WriteFile("ssh_config", []byte("Host imp1\n  HostName 10.0.0.5\n"), 0o600)
	_ = os.WriteFile("ssh_config_rm", []byte("Host imp2\n  HostName 10.0.0.6\n  ProxyCommand rm -rf /\n"), 0o600)
	_ = os.WriteFile("ssh_config_nc", []byte("Host imp3\n  HostName 10.0.0.7\n  ProxyCommand nc %h %p\n"), 0o600)
	// kh logs in with k6: revoking k6 there locks komando out
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["kh"] = &store.Host{Name: "kh", Address: "127.0.0.1", Port: 1, User: "deploy", Key: "k6"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile("a.txt", []byte("a\n"), 0o600)
	_ = os.WriteFile("dump.sql", []byte("select 1;\n"), 0o600)
	key := func(seed string) string { return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(seed, 16))) }
	_ = os.WriteFile("wg.conf", []byte("[Interface]\nPrivateKey = "+key("a1")+"\nAddress = 10.77.0.2/32\n\n[Peer]\nPublicKey = "+key("b0")+
		"\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.77.0.0/24\n"), 0o600)
	_ = os.WriteFile("office.ovpn", []byte("client\ndev tun\nproto udp\nremote vpn1.example.com 1194\nremote-cert-tls server\n<ca>\nx\n</ca>\n<cert>\nx\n</cert>\n<key>\ny\n</key>\n"), 0o600)
}

// listenFakeSSH starts one more fake SSH server and gives its port.
func listenFakeSSH(t *testing.T) int {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &fakeServer{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	return s.port
}

// tierProviders are the providers a moved type runs: each provider of a key
// has its own run of every row, on its own path (TestTierRunsNeverShrink).
var tierProviders = map[string]map[string]string{
	"cache": {"memcached": "memcached://127.0.0.1:1"},
	"storage": {"gcs": "gs://bucket/p", "azblob": "azblob://acct@box/p", "sftp": "sftp://u@127.0.0.1:1/p",
		"ftp": "ftps://u@127.0.0.1:1/p", "smb": "smb://u@127.0.0.1:1/share", "webdav": "webdav://u@127.0.0.1:1/dav?insecure=1"},
}

// tierProviderConns are the conns the runs of tierProviders name: one for
// each provider and a protected one.
func tierProviderConns() map[string]*store.Conn {
	conns := map[string]*store.Conn{}
	for _, byProvider := range tierProviders {
		for p, url := range byProvider {
			kind := strings.SplitN(url, "://", 2)[0]
			if p == "gcs" {
				kind = "gcs" // gs://
			}
			conns[p] = &store.Conn{Name: p, Kind: kind, URL: url}
			// komando takes two names of one server as one: the protected conn has an address of its own
			prot := strings.NewReplacer("127.0.0.1:1", "127.0.0.1:3", "bucket/", "bucket-prot/", "box/", "box-prot/").Replace(url)
			conns[p+"-prot"] = &store.Conn{Name: p + "-prot", Kind: kind, URL: prot, Protected: true}
		}
	}
	return conns
}

func init() {
	for p, url := range tierProviders["cache"] {
		id := "cache." + p
		tierRuns = append(tierRuns,
			tierRun{"cache raw dynamic dangerous", id + ".raw", []string{p, "--write", "--", "flush_all"}, false},
			tierRun{"cache edit --protected=false safety", id + ".edit", []string{p + "-prot", "--protected=false"}, false},
			tierRun{"floor", id + ".add", []string{p + "2", url}, false},
			tierRun{"floor", id + ".edit", []string{p, "--notes", "x"}, false},
			tierRun{"floor", id + ".raw", []string{p, "--", "stats"}, false},
			tierRun{"floor", id + ".remove", []string{p}, false},
			tierRun{"floor", id + ".rename", []string{p, p + "9"}, false})
		tierDisagree[id+".edit "+p+"-prot --protected=false"] = "PROTECTED_TARGET"
	}
	for p, url := range tierProviders["storage"] {
		id := "storage." + p
		tierRuns = append(tierRuns,
			tierRun{"storage object delete dangerous", id + ".object.delete", []string{p, "a.txt"}, false},
			tierRun{"storage edit --protected=false safety", id + ".edit", []string{p + "-prot", "--protected=false"}, false},
			tierRun{"floor", id + ".add", []string{p + "2", url}, false},
			tierRun{"floor", id + ".edit", []string{p, "--notes", "x"}, false},
			tierRun{"floor", id + ".remove", []string{p}, false},
			tierRun{"floor", id + ".rename", []string{p, p + "9"}, false},
			tierRun{"floor", id + ".object.create", []string{p, "dir/"}, false},
			tierRun{"floor", id + ".object.move", []string{p, "a.txt", "b.txt"}, false})
		tierDisagree[id+".edit "+p+"-prot --protected=false"] = "PROTECTED_TARGET"
		if p == "gcs" || p == "azblob" {
			tierRuns = append(tierRuns, tierRun{"storage object link dynamic safety", id + ".object.link", []string{p, "a.txt"}, false})
			tierUnreached["floor | "+id+".object.link"] = "an agent always meets the row: a link is always --reveal for an agent"
		}
	}
}

// queueTierConns are one conn of each queue provider: the runs of the queue
// leaves use the conn of their provider, and its -prot twin where a run
// names a protected target.
var queueTierConns = []struct{ name, provider, url string }{
	{"qk", "kafka", "kafka://127.0.0.1:1"},
	{"qr", "rabbitmq", "amqp://guest@127.0.0.1:1/"},
	{"q", "nats", "nats://127.0.0.1:1"},
	{"qs", "sqs", "sqs://us-east-1?endpoint=http://127.0.0.1:1"},
	{"qp", "pubsub", "pubsub://test-project?endpoint=http://127.0.0.1:1"},
}

// The queue runs: today's queue purge, rm, create, send and the edit with
// --protected=false, once for each provider of the table (moving a type
// keeps the runs of each of its IDs on every new path).
func init() {
	for _, q := range queueTierConns {
		id := "queue." + q.provider + "."
		tierRuns = append(tierRuns,
			tierRun{"queue message delete --all dangerous", id + "message.delete", []string{"--all", q.name, "jobs"}, false},
			tierRun{"queue topic delete dangerous", id + "topic.delete", []string{q.name, "jobs"}, false},
			tierRun{"queue edit --protected=false safety", id + "edit", []string{q.name + "-prot", "--protected=false"}, false},
			tierRun{"floor", id + "add", []string{q.name + "2", q.url}, false},
			tierRun{"floor", id + "topic.create", []string{q.name, "t1"}, false},
			tierRun{"floor", id + "message.create", []string{q.name, "t1", "--value", "hello"}, false},
			tierRun{"floor", id + "edit", []string{q.name, "--notes", "x"}, false},
			tierRun{"floor", id + "remove", []string{q.name}, false},
			tierRun{"floor", id + "rename", []string{q.name, q.name + "9"}, false},
		)
		tierUnreached["floor | "+id+"message.delete"] = "today's queue purge is v2.7's message delete --all: its run is that row"
		tierDisagree[id+"edit "+q.name+"-prot --protected=false"] = "PROTECTED_TARGET"
	}
}

// The vpn runs: today's vpn edit with --mfa=false and --protected=false, and
// the floors of add, edit, rename, rm, up and down, once for each kind of
// the table (moving a type keeps the runs of each of its IDs on every new
// path). The VPN of a run is the fixture of its kind (tierSeed): the plain
// one, its --mfa twin or its --protected twin.
func init() {
	for _, p := range capability.Children("vpn") {
		id := "vpn." + p + "."
		tierRuns = append(tierRuns,
			tierRun{"vpn edit --mfa=false safety", id + "edit", []string{"vp-" + p + "-mfa", "--mfa=false"}, false},
			tierRun{"vpn edit --protected=false safety", id + "edit", []string{"vp-" + p + "-prot", "--protected=false"}, false},
			tierRun{"floor", id + "add", append([]string{"nv-" + p}, vpnFloorArgs[p]...), false},
			tierRun{"floor", id + "stop", []string{"vp-" + p}, false},
			tierRun{"floor", id + "edit", []string{"vp-" + p, "--notes", "x"}, false},
			tierRun{"floor", id + "rename", []string{"vp-" + p, "vp-" + p + "9"}, false},
			tierRun{"floor", id + "remove", []string{"vp-" + p}, false},
			tierRun{"floor", id + "start", []string{"vp-" + p}, false},
		)
	}
	// an add that names a pre-shared key sends that secret to the server: an
	// agent's add is for a person's yes (SECRET_DESTINATION), as `guardVpnSends` has it
	for _, p := range []string{"l2tp", "ipsec"} {
		tierDisagree["vpn."+p+".add nv-"+p+" "+strings.Join(vpnFloorArgs[p], " ")] = "SECRET_DESTINATION"
	}
}

// vpnFloorArgs are the words after the name of the floor run of vpn KIND
// add: what the kind needs to be added, with the files tierSeed writes.
var vpnFloorArgs = map[string][]string{
	"wireguard":     {"--config", "wg.conf"},
	"openvpn":       {"--config", "office.ovpn", "--check", "10.8.0.1:22"},
	"globalprotect": {"--portal", "vpn.client.com"},
	"fortinet":      {"--portal", "vpn.client.com"},
	"anyconnect":    {"--portal", "vpn.client.com"},
	"pulse":         {"--portal", "vpn.client.com"},
	"f5":            {"--portal", "vpn.client.com"},
	"l2tp":          {"--server", "vpn.example.com", "--user", "alice", "--psk-credential", "office-psk"},
	"ipsec":         {"--server", "asa.client.com", "--psk-credential", "office-psk"},
	"ikev2":         {"--server", "vpn.example.com", "--user", "alice"},
	"tailscale":     {},
	"system":        {"--check", "10.20.0.1:443"},
	"socks":         {"--proxy-address", "127.0.0.1:1082"},
	"proxy":         {"--proxy-address", "proxy.corp.example:3128"},
}

// The runs of the WinRM provider of host: the rows that reach it (exec,
// shell, protection off) and the floor of each of its leaves that changes
// something.
func init() {
	tierRuns = append(tierRuns,
		tierRun{"host exec dynamic dangerous", "host.winrm.exec", []string{"wdev", "--", "rm -rf /"}, false},
		tierRun{"host edit --protected=false safety", "host.winrm.edit", []string{"wprod", "--protected=false"}, false},
		tierRun{"host shell person", "host.winrm.shell", []string{"wdev"}, false},
		tierRun{"floor", "host.winrm.exec", []string{"wdev", "--", "touch /tmp/x"}, false},
		tierRun{"floor", "host.winrm.exec", []string{"wprod", "--", "touch /tmp/x"}, true},
		tierRun{"floor", "host.winrm.add", []string{"w2", "--address", "10.0.0.8"}, false},
		tierRun{"floor", "host.winrm.edit", []string{"wdev", "--notes", "x"}, false},
		tierRun{"floor", "host.winrm.edit", []string{"wprod", "--notes", "x"}, false},
		tierRun{"floor", "host.winrm.rename", []string{"wdev", "wdev2"}, false},
		tierRun{"floor", "host.winrm.remove", []string{"wdev"}, false},
		tierRun{"floor", "host.winrm.remove", []string{"wprod"}, true},
	)
	tierDisagree["host.winrm.edit wprod --protected=false"] = "PROTECTED_TARGET"
}
