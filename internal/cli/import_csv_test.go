package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

func writeCSV(t *testing.T, text string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "hosts.csv")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestImportCSV(t *testing.T) {
	invHome(t)
	if err := vault.Set(store.Save(), "ubuntu-sudo", "pw"); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "host", "ssh", "add", "old", "u@10.0.0.99")
	f := writeCSV(t, "\xef\xbb\xbfName,IP,User,Port,Role,Tags,Sudo_Credential,Protected,Via,Notes\n"+
		"# a comment\n"+
		"bastion,10.0.0.1,ubuntu,,edge,prod,credential:ubuntu-sudo,no,,\n"+
		"web1,10.0.0.11,ubuntu,2222,\"web,ubuntu\",prod,credential:ubuntu-sudo,yes,bastion,front end\n"+
		"old,10.0.0.98,ubuntu,,,,,,,\n")
	d := mustRun(t, "import", "csv", f, "--dry-run")
	if d["action"] != "would_add" || len(d["hosts"].([]any)) != 2 || len(d["skipped"].([]any)) != 1 {
		t.Errorf("dry run: %v", d)
	}
	if st, _ := store.Load(); st.Hosts["web1"] != nil {
		t.Fatal("a dry run imported")
	}
	mustRun(t, "import", "csv", f, "-g", "fleet")
	st, _ := store.Load()
	w := st.Hosts["web1"]
	if w == nil || w.Port != 2222 || w.User != "ubuntu" || !w.Protected || w.Via != "bastion" || w.SudoRef != "credential:ubuntu-sudo" ||
		strings.Join(w.Groups, ",") != "fleet,ubuntu,web" || w.Notes != "front end" {
		t.Errorf("web1: %+v", w)
	}
	if st.Hosts["old"].Address != "10.0.0.99" {
		t.Error("an existing server is skipped without --overwrite")
	}
	mustRun(t, "import", "csv", f, "--overwrite")
	if st, _ := store.Load(); st.Hosts["old"].Address != "10.0.0.98" {
		t.Error("--overwrite replaces it")
	}

	for _, c := range []struct{ text, want string }{
		{"name,address,colour\nx,10.0.0.1,red\n", `does not import: "colour"`},
		{"name,address,env\nx,10.0.0.1,prod\n", `does not import: "env"`},
		{"name,address,password-ref\nx,10.0.0.1,credential:a\n", `does not import: "password-ref"`},
		{"name,address,sudo-ref\nx,10.0.0.1,credential:a\n", `does not import: "sudo-ref"`},
		{"name,user\nx,u\n", "name and an address column"},
		{"name,address,address\n", "appears twice"},
		{"name,address\n", "only the header row"},
		{"name,address,port,protected\nok,10.0.0.1,22,no\nbad name,10.0.0.2,,\ny,10.0.0.3,99999,\nz,10.0.0.4,,maybe\nok,10.0.0.5,,\n",
			"4 rows cannot be imported"},
		{"name,address\nnew1,10.0.0.1\nnew2,10.0.0.2,extra\n", "wrong number of fields"},
	} {
		e := wantCode(t, "USAGE", "import", "csv", writeCSV(t, c.text))
		if !strings.Contains(e.Message, c.want) {
			t.Errorf("%q: %s", c.text, e.Message)
		}
	}
	// checks that need the inventory stop the whole file too
	e := wantCode(t, "USAGE", "import", "csv", writeCSV(t, "name,address,via\nnew1,10.0.0.1,\nnew2,10.0.0.2,nosuch\n"))
	if !strings.Contains(e.Message, "new2") {
		t.Errorf("via check: %s", e.Message)
	}
	if st, _ := store.Load(); st.Hosts["new1"] != nil {
		t.Error("one bad row: nothing is imported")
	}

	// an AI agent cannot point the import at komando's own folder
	setCallerEnv(t, "CLAUDECODE", "1")
	p := filepath.Join(os.Getenv("KOMANDO_HOME"), "x.csv")
	os.WriteFile(p, []byte("name,address\nx,10.0.0.1\n"), 0o600)
	wantCode(t, "SENSITIVE_FILE", "import", "csv", p)
}

// Imports: an agent's import that names a secret for a new place asks too.
func TestImportSecretDestinationsNeedAPerson(t *testing.T) {
	secretHome(t)
	csv := filepath.Join(t.TempDir(), "hosts.csv")
	os.WriteFile(csv, []byte("name,address,user,credential\nweb9,10.0.0.9,deploy,credential:db-pass\n"), 0o600)
	texts := windowText(t, true)
	wantCode(t, "SECRET_DESTINATION", "import", "csv", csv)
	st, _ := store.Load()
	if st.Hosts["web9"] != nil {
		t.Fatal("a refused import added a server")
	}
	mustRun(t, "import", "csv", csv, "--yes")
	if len(*texts) != 1 || !strings.Contains((*texts)[0], "credential:db-pass to deploy@10.0.0.9:22 (server web9)") {
		t.Errorf("window: %q", *texts)
	}
}

// A row that cannot be imported is named by its line and, when it has one,
// its name: "line 3 (bad name)". A row with no name has only the line.
func TestImportCSVProblemLabels(t *testing.T) {
	_, err := parseHostsCSV([]byte("name,address,port\nok,10.0.0.1,22\nbad name,10.0.0.2,\n,10.0.0.3,\nx,10.0.0.4,\nx,10.0.0.5,\nn,10.0.0.6,abc\n"))
	if err == nil {
		t.Fatal("rows that cannot be imported were accepted")
	}
	msg := toErr(err).Message
	for _, want := range []string{
		"4 rows cannot be imported",
		"line 3 (bad name): ",
		"line 4: no name",
		"line 6 (x): the name is also on line 5",
		`line 7 (n): port "abc" is not a number`,
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "()") {
		t.Errorf("a row with no name shows empty brackets:\n%s", msg)
	}
}

// The file as a whole: an empty file, a header that cannot be read, a row
// that cannot be read (stops the import, with the reader's own reason).
func TestImportCSVFileErrors(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"empty", "", "the file is empty"},
		{"bad header", "na\"me,address\n", "cannot read the CSV"},
		{"bad row", "name,address\nx,\"10.0.0.1\ny,10.0.0.2\n", "cannot read the CSV"},
	} {
		t.Run(c.name, func(t *testing.T) {
			hosts, err := parseHostsCSV([]byte(c.text))
			if err == nil || hosts != nil {
				t.Fatalf("accepted: %v %v", hosts, err)
			}
			if e := toErr(err); e.Code != "USAGE" || !strings.Contains(e.Message, c.want) || !strings.Contains(e.Message, "nothing was imported") {
				t.Errorf("error: %+v", e)
			}
		})
	}
}

// Column titles are read as people write them; one row's cells split into
// their fields (list cells by comma, semicolon, space), a port by number.
func TestImportCSVColumnsAndCells(t *testing.T) {
	hosts, err := parseHostsCSV([]byte("\xef\xbb\xbf Server ,HostName,Login,port,Groups,TAG,Jump\n" +
		"web1,WEB.Example.com,deploy,2222,\"a;b c\",\"x,x\",\"j1, j2\"\n" +
		"web2,10.0.0.2,,,,,\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts %+v", hosts)
	}
	w, v := hosts[0], hosts[1]
	if w.Name != "web1" || w.Address != "web.example.com" || w.User != "deploy" || w.Port != 2222 ||
		strings.Join(w.Groups, ",") != "a,b,c" || strings.Join(w.Tags, ",") != "x" || w.Via != "j1,j2" {
		t.Errorf("web1 %+v", w)
	}
	if v.Port != 0 || v.User != "" || len(v.Groups) != 0 {
		t.Errorf("web2 %+v", v)
	}
}

// A server that names a secret neither the vault nor the file has comes in
// with a note, in the dry run too, instead of failing later without a word.
// The note names the server, not what stands in the secret's place.
func TestImportNotesAMissingSecret(t *testing.T) {
	invHome(t)
	setSecret(t, "here-pass", "pw")
	csv := writeCSV(t, "name,address,user,credential\nok1,10.0.0.1,u,credential:here-pass\nlost1,10.0.0.2,u,credential:gone-pass\nkey1,10.0.0.3,u,\n")
	for _, args := range [][]string{{"import", "csv", csv, "--dry-run"}, {"import", "csv", csv}} {
		d := mustRun(t, args...)
		if len(d["hosts"].([]any)) != 3 {
			t.Fatalf("%v: hosts %v", args, d["hosts"])
		}
		notes, _ := d["notes"].([]any)
		if len(notes) != 1 {
			t.Fatalf("%v: notes %v, want one", args, notes)
		}
		n := notes[0].(string)
		if !strings.HasPrefix(n, "lost1: names a secret that is not in the vault") || !strings.Contains(n, "komando credential password add NAME") || strings.Contains(n, "gone-pass") {
			t.Errorf("%v: note %q", args, n)
		}
	}
	// a password the import stores itself is not missing
	d := mustRun(t, "import", "env", writeTemp(t, ".env", "DATABASE_URL=postgres://app:pw@127.0.0.1:5432/shop\n"))
	if s := asJSON(d["notes"]); len(d["secrets"].([]any)) != 1 || strings.Contains(s, "not in the vault") {
		t.Errorf("secrets %v, notes %s", d["secrets"], s)
	}
}

// A plain export lists every secret to set in one line, so its entries get
// no note of their own; a secret that line leaves out still gets one.
func TestImportExportSaysMissingSecretsOnce(t *testing.T) {
	invHome(t)
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1","secrets_needed":["listed-pass"],"hosts":[`+
		`{"name":"web1","address":"192.0.2.60","user":"app","password_ref":"credential:listed-pass"},`+
		`{"name":"web2","address":"192.0.2.61","user":"app","password_ref":"credential:other-pass"}]}`)
	d := mustRun(t, "import", "komando", file, "--dry-run")
	if s := asJSON(d["not_imported"]); !strings.Contains(s, "for: listed-pass") {
		t.Errorf("no line with the secrets to set: %s", s)
	}
	notes, _ := d["notes"].([]any)
	if len(notes) != 1 || !strings.HasPrefix(notes[0].(string), "web2: names a secret") {
		t.Errorf("notes %v, want one, for web2", notes)
	}
}
