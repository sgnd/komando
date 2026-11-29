package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
)

// testPGArchive is a real pg_dump 17 custom archive: komando refuses an
// archive whose table of contents it cannot read (C135).
func testPGArchive(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../driver/testdata/pgdump17.custom")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRestorePlainSQLIsBuiltIn: a plain SQL backup is never piped into psql
// or mysql on the --via server (they would obey \! inside it); komando
// runs it itself, and the file is checked first, also in a dry run.
func TestRestorePlainSQLIsBuiltIn(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "bastion", "deploy@10.0.0.1")
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.0.0.2/app", "--via", "bastion")
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@10.0.0.3:3306/app", "--via", "bastion")
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := write("ok.sql", "CREATE TABLE t (id int);\n")
	for conn, kind := range map[string]string{"pg": "postgres", "my": "mysql"} {
		d := mustRun(t, "database", kind, "restore", conn, "--from", plain, "--dry-run")
		if tool, _ := d["tool"].([]any); len(tool) != 1 || tool[0] != "komando" {
			t.Errorf("%s: plain SQL restore uses %v, want komando", conn, d["tool"])
		}
		if d["runs_on"] != "local" { // komando runs here, only tunnelling through bastion
			t.Errorf("%s: runs_on %v, want local", conn, d["runs_on"])
		}
	}
	// what the SQL does beyond writing data is named in the stop
	program := write("program.sql", "CREATE TABLE t (id int);\nCOPY t FROM PROGRAM 'id';\n")
	d := mustRun(t, "database", "postgres", "restore", "pg", "--from", program, "--dry-run")
	blocked := fmt.Sprint(d["_meta"].(map[string]any)["would_be_blocked"])
	if !strings.Contains(blocked, "db-restore,sql-program") || !strings.Contains(blocked, "(line 2)") {
		t.Errorf("COPY ... PROGRAM: would_be_blocked %s, want db-restore,sql-program with its line", blocked)
	}
	hidden := write("bad.sql", "SELECT E'\\'';\n\\! touch /tmp/pwned\nSELECT 1;\n")
	if _, e := invRun(t, "database", "postgres", "restore", "pg", "--from", hidden, "--dry-run"); e == nil || e.Code != "UNSAFE_BACKUP" {
		t.Errorf("hidden \\! after an E-string: want UNSAFE_BACKUP, got %v", e)
	}
	connect := write("all.sql", "CREATE DATABASE app;\n\\connect app\nSELECT 1;\n")
	if _, e := invRun(t, "database", "postgres", "restore", "pg", "--from", connect, "--dry-run"); e == nil || e.Code != "RESTORE_UNSUPPORTED" {
		t.Errorf("\\connect: want RESTORE_UNSUPPORTED, got %v", e)
	}
	archive := write("a.dump", testPGArchive(t))
	d = mustRun(t, "database", "postgres", "restore", "pg", "--from", archive, "--dry-run")
	if tool, _ := d["tool"].([]any); len(tool) == 0 || tool[0] != "pg_restore" {
		t.Errorf("archive restore uses %v, want pg_restore", d["tool"])
	}
	// C113: the SQL inside a real archive is named as in a plain dump
	real, err := os.ReadFile("../driver/testdata/pgdump17.custom")
	if err != nil {
		t.Fatal(err)
	}
	grant := "GRANT SELECT ON TABLE public.t TO helper;"
	evil := "COPY public.t TO PROGRAM 'id';" + strings.Repeat(" ", len(grant)-len("COPY public.t TO PROGRAM 'id';"))
	tampered := write("evil.dump", strings.Replace(string(real), grant, evil, 1))
	d = mustRun(t, "database", "postgres", "restore", "pg", "--from", tampered, "--dry-run")
	if blocked := fmt.Sprint(d["_meta"].(map[string]any)["would_be_blocked"]); !strings.Contains(blocked, "sql-program") {
		t.Errorf("COPY ... PROGRAM inside an archive: would_be_blocked %s, want sql-program", blocked)
	}
	// a gzipped archive is said to be one, not read as SQL
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(real)
	zw.Close()
	if _, e := invRun(t, "database", "postgres", "restore", "pg", "--from", write("a.dump.gz", gz.String()), "--dry-run"); e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, "archive") {
		t.Errorf("a gzipped archive: %+v", e)
	}
}

// TestDumpTableIsNotAnOption: mysqldump reads options even after the
// database name, so a --table value that starts with - would be one
// (--result-file=... writes a file on the --via server).
func TestDumpTableIsNotAnOption(t *testing.T) {
	for _, kind := range []string{"mysql", "postgres"} {
		for _, table := range []string{"--result-file=/home/deploy/.ssh/authorized_keys", "-r/x", "--plugin-dir=/tmp", " "} {
			_, err := dumpOpts{format: "plain", tables: []string{"orders", table}}.args(kind, []string{"tool", "app"})
			if e, ok := err.(*out.Error); !ok || e.Exit != out.ExitUsage {
				t.Errorf("%s --table %q: want a usage error, got %v", kind, table, err)
			}
		}
		argv, err := dumpOpts{format: "plain", tables: []string{"orders", "public.items"}}.args(kind, []string{"tool", "app"})
		if err != nil || len(argv) != 4 {
			t.Errorf("%s: plain tables refused: %v %v", kind, argv, err)
		}
	}
	invHome(t)
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@10.0.0.3:3306/app")
	if _, e := invRun(t, "database", "mysql", "backup", "my", "--to", filepath.Join(t.TempDir(), "x.sql"), "--table=--result-file=/tmp/x", "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("db dump --table=--result-file: want a usage error, got %v", e)
	}
	mustRun(t, "database", "mysql", "add", "dash", "mysql://app@10.0.0.3:3306/--result-file=x")
	if _, e := invRun(t, "database", "mysql", "backup", "dash", "--to", filepath.Join(t.TempDir(), "y.sql"), "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("database name starting with -: want a usage error, got %v", e)
	}
}

// TestDumpOnHost: --on HOST runs pg_dump on that server, whatever the
// conn's own path: the password reaches it on stdin only (never in the
// command), it runs under nice and ionice, and the backup streams back
// into the local file. pg_restore for an archive goes the same way.
func TestDumpOnHost(t *testing.T) {
	invHome(t)
	srv := startFakeServer(t)
	const pw = "s3cret-Pa55"
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.8.0.5:5432/app?sslmode=require", "--credential", savedName(t, "pg-pw", pw))
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite:///tmp/x.db")
	dir := t.TempDir()
	run := func(args ...string) (map[string]any, *out.Error) {
		return invRun(t, append([]string{"--host-key-policy", "accept-new"}, args...)...)
	}

	// no server to run pg_dump on: custom is refused, with --on in the hint
	if _, e := run("database", "postgres", "backup", "pg", "--to", filepath.Join(dir, "a.dump"), "--format", "custom", "--dry-run"); e == nil || !strings.Contains(e.Message, "--run-on HOST") {
		t.Fatalf("custom without a server: %+v", e)
	}
	d, e := run("database", "postgres", "backup", "pg", "--to", filepath.Join(dir, "a.dump"), "--format", "custom", "--run-on", "dev", "--dry-run")
	if e != nil {
		t.Fatal(e)
	}
	tool := fmt.Sprint(d["tool"])
	if d["runs_on"] != "dev" || d["low_priority"] != true || !strings.HasPrefix(tool, "[pg_dump") || !strings.Contains(tool, "--format=custom") || strings.Contains(tool, pw) {
		t.Errorf("dry run: %v", d)
	}
	if len(srv.take()) != 0 {
		t.Error("a dry run connected to the server")
	}
	// only inventory servers: the password goes there
	if _, e := run("database", "postgres", "backup", "pg", "--to", filepath.Join(dir, "b.dump"), "--format", "custom", "--run-on", "deploy@127.0.0.1", "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("ad-hoc --on: want a usage error, got %+v", e)
	}
	if _, e := run("database", "sqlite", "backup", "lite", "--to", filepath.Join(dir, "c.db"), "--run-on", "dev", "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("sqlite --on: want a usage error, got %+v", e)
	}
	if _, e := run("database", "postgres", "backup", "pg", "--to", filepath.Join(dir, "d.sql"), "--run-on", "dev", "--table=--file=/tmp/x", "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("--table option: want a usage error, got %+v", e)
	}

	// the real run: the fake server answers with the "dump"
	arch := testPGArchive(t)
	srv.reply(arch)
	to := filepath.Join(dir, "prod.dump")
	if _, e = run("database", "postgres", "backup", "pg", "--to", to, "--format", "custom", "--run-on", "dev"); e != nil {
		t.Fatal(e)
	}
	if b, _ := os.ReadFile(to); string(b) != arch {
		t.Errorf("file holds %q", b)
	}
	if fi, _ := os.Stat(to); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", fi.Mode().Perm())
	}
	ex := srv.take()
	if len(ex) != 1 {
		t.Fatalf("execs: %v", ex)
	}
	if strings.Contains(ex[0].cmd, pw) {
		t.Error("the password is in the command line")
	}
	if !strings.HasPrefix(ex[0].stdin, pw+"\n") {
		t.Errorf("stdin does not start with the password line: %q", ex[0].stdin)
	}
	for _, want := range []string{"PGPASSWORD=$KOMANDO_PW", "nice -n 10", "ionice -c3", "pg_dump", "postgres://app@10.8.0.5:5432/app", "--format=custom", `exec "$@"`} {
		if !strings.Contains(ex[0].cmd, want) {
			t.Errorf("command lacks %q:\n%s", want, ex[0].cmd)
		}
	}

	// restore: an archive goes to pg_restore on --on, behind the same gate
	d, e = run("database", "postgres", "restore", "pg", "--from", to, "--run-on", "dev", "--dry-run")
	if e != nil {
		t.Fatal(e)
	}
	if d["runs_on"] != "dev" || !strings.HasPrefix(fmt.Sprint(d["tool"]), "[pg_restore") {
		t.Errorf("restore dry run: %v", d)
	}
	if blocked := fmt.Sprint(d["_meta"].(map[string]any)["would_be_blocked"]); !strings.Contains(blocked, "db-restore") {
		t.Errorf("restore: would_be_blocked %s", blocked)
	}
	if _, e = run("database", "postgres", "restore", "pg", "--from", to, "--run-on", "dev"); e == nil || e.Code != "POLICY_BLOCKED" {
		t.Errorf("restore without --allow-dangerous: %+v", e)
	}
	if _, e = run("database", "postgres", "restore", "pg", "--from", to); e == nil || !strings.Contains(e.Message, "--run-on HOST") {
		t.Errorf("archive restore without a server: %+v", e)
	}
	srv.reply()
	if _, e = run("database", "postgres", "restore", "pg", "--from", to, "--run-on", "dev", "--allow-dangerous"); e != nil {
		t.Fatal(e)
	}
	ex = srv.take()
	if len(ex) != 1 || strings.Contains(ex[0].cmd, pw) || ex[0].stdin != pw+"\n"+arch {
		t.Fatalf("restore execs: %+v", ex)
	}
	if strings.Contains(ex[0].cmd, "nice") || !strings.Contains(ex[0].cmd, "pg_restore") {
		t.Errorf("restore command:\n%s", ex[0].cmd)
	}
	// plain SQL is never sent to psql: --on does not apply
	plain := filepath.Join(dir, "p.sql")
	_ = os.WriteFile(plain, []byte("SELECT 1;\n"), 0o600)
	if _, e = run("database", "postgres", "restore", "pg", "--from", plain, "--run-on", "dev", "--dry-run"); e == nil || e.Exit != out.ExitUsage {
		t.Errorf("plain SQL with --on: want a usage error, got %+v", e)
	}
}

func TestToolScriptLowPriority(t *testing.T) {
	s := toolScript([]string{"pg_dump", "--dbname", "postgres://a@h/db"}, "PGPASSWORD", "", false)
	if strings.Contains(s, "nice") {
		t.Errorf("not low: %s", s)
	}
	s = toolScript([]string{"pg_dump", "--dbname", "postgres://a@h/db"}, "PGPASSWORD", "", true)
	if strings.Index(s, "nice -n 10") > strings.Index(s, "ionice -c3") || !strings.HasSuffix(s, `exec "$@"`) {
		t.Errorf("low: %s", s)
	}
}

// C135: pg_dump tar (-Ft) and directory (-Fd) archives are refused by name,
// and a custom archive komando cannot read is refused, not approved unread.
func TestRestoreOtherPGArchives(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "dev", "deploy@10.0.0.1")
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.0.0.2/app")
	dir := t.TempDir()
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	for _, m := range []string{"toc.dat", "restore.sql"} {
		body := "-- schema only, no data\n"
		tw.WriteHeader(&tar.Header{Name: m, Mode: 0o600, Size: int64(len(body)), Format: tar.FormatUSTAR})
		tw.Write([]byte(body))
	}
	tw.Close()
	tarFile := filepath.Join(dir, "a.tar")
	folder := filepath.Join(dir, "a.dir")
	var gb bytes.Buffer
	gw := tar.NewWriter(&gb)
	gw.WriteHeader(&tar.Header{Name: "notes.txt", Mode: 0o600, Size: 2, Format: tar.FormatUSTAR})
	gw.Write([]byte("hi"))
	gw.Close()
	generic := filepath.Join(dir, "files.tar")
	os.WriteFile(generic, gb.Bytes(), 0o600)
	bad := filepath.Join(dir, "bad.dump")
	os.WriteFile(tarFile, tb.Bytes(), 0o600)
	os.Mkdir(folder, 0o700)
	os.WriteFile(filepath.Join(folder, "toc.dat"), []byte("PGDMP"), 0o600)
	os.WriteFile(bad, []byte(testPGArchive(t)[:300]), 0o600)
	for _, c := range []struct{ from, code, want string }{
		{tarFile, "USAGE", "tar archive (pg_dump -Ft)"},
		{folder, "USAGE", "directory archive (pg_dump -Fd)"},
		{generic, "USAGE", "is a tar file"},
		{bad, "BAD_FILE", "cannot read this pg_dump archive"},
	} {
		_, e := invRun(t, "database", "postgres", "restore", "pg", "--from", c.from, "--run-on", "dev", "--dry-run")
		if e == nil || e.Code != c.code || !strings.Contains(e.Message, c.want) {
			t.Errorf("%s: want %s %q, got %+v", filepath.Base(c.from), c.code, c.want, e)
		}
	}
}

// The database leaves run today's db query, dump, restore and shell
// (databaseBodies): each option a leaf names is a flag of its body, with
// the default the body has, and each flag of a body is an option of the
// leaf of at least one provider, so the cut loses no flag.
func TestDatabaseBodyDefaultsMatchTable(t *testing.T) {
	named := map[string]map[string]bool{} // verb -> options some provider's leaf names
	leaves := 0
	for _, l := range capability.All() {
		body := databaseBodies[l.Verb]
		if l.Type != "database" || l.State != capability.Built || body == nil {
			continue
		}
		leaves++
		b := body()
		if named[l.Verb] == nil {
			named[l.Verb] = map[string]bool{}
		}
		for _, o := range l.Options {
			named[l.Verb][o.Name] = true
			f := b.Flags().Lookup(o.Name)
			switch {
			case f == nil:
				t.Errorf("%s: --%s is not a flag of the body", l.Key, o.Name)
			case o.Default != "" && f.DefValue != o.Default:
				t.Errorf("%s: --%s defaults to %q in the table, %q in the body", l.Key, o.Name, o.Default, f.DefValue)
			case o.Short != f.Shorthand:
				t.Errorf("%s: --%s is -%s in the table, -%s in the body", l.Key, o.Name, o.Short, f.Shorthand)
			}
		}
	}
	if leaves != 22 { // 9 query, 3 backup, 2 restore, 8 shell
		t.Fatalf("%d database leaves with a body, want 22", leaves)
	}
	for verb, body := range databaseBodies {
		body().Flags().VisitAll(func(f *pflag.Flag) {
			if !named[verb][f.Name] {
				t.Errorf("database KIND %s: no leaf has --%s of today's body", verb, f.Name)
			}
		})
	}
}

// A selector given to a database path picks one database, and one of
// another provider is refused with the path that fits it, as a name is:
// a group holding it, and label:k=v.
func TestDatabaseSelectorWrongKind(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@10.0.0.3:3306/app", "--label", "env=shop")
	mustRun(t, "group", "create", "g", "my")
	cases := 0
	for _, sel := range []string{"my", "@g", "label:env=shop"} {
		for _, verb := range [][]string{
			{"query", "select 1"},
			{"backup", "--to", filepath.Join(t.TempDir(), "x.sql")},
			{"restore", "--from", filepath.Join(t.TempDir(), "x.sql")},
			{"shell"},
		} {
			args := append([]string{"database", "postgres", verb[0], sel}, verb[1:]...)
			if e := wantCode(t, "WRONG_KIND", args...); e != nil && !strings.Contains(e.Hint, "komando database mysql "+verb[0]) {
				t.Errorf("%v: hint %q", args, e.Hint)
			}
			cases++
		}
	}
	if cases != 12 {
		t.Fatalf("%d cases, want 12", cases)
	}
}

// A database whose provider has no such verb (MongoDB has no shell) is no
// WRONG_KIND: the body refuses it with the way to do it.
func TestDatabaseVerbTheProviderLacks(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "mongodb", "add", "mg", "mongodb://10.0.0.9:27017/app")
	personAnswers(t, "")
	if e := wantCode(t, "NOT_SUPPORTED", "database", "postgres", "shell", "mg"); !strings.Contains(e.Hint, "komando database mongodb query") {
		t.Errorf("hint %q", e.Hint)
	}
}
