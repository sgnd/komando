package cli

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// FileZilla: a server's port 22 is the default, its password is stored
// (plain or base64) unless FileZilla's master password protects it, and
// its key file is kept. A file that is not XML is refused.
func TestImportFileZillaServers(t *testing.T) {
	site := func(name, port, pass, keyfile string) string {
		return "<Server><Host>" + name + ".example</Host><Port>" + port + "</Port><Protocol>1</Protocol><User>u</User>" + pass +
			"<Keyfile>" + keyfile + "</Keyfile><Name>" + name + "</Name></Server>"
	}
	p, err := importFileZilla(tcl, writeTemp(t, "sitemanager.xml", `<?xml version="1.0"?><FileZilla3><Servers>`+
		site("plain", "22", `<Pass>plainpw</Pass>`, "/keys/id_plain")+
		site("bare", "2222", ``, "")+
		site("crypt", "0", `<Pass encoding="crypt">c2VjcmV0</Pass>`, "")+
		site("b64", "22", `<Pass encoding="base64">czNjcmV0</Pass>`, "")+
		`</Servers></FileZilla3>`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range p.Hosts {
		got[h.Name] = fmt.Sprintf("port=%d ref=%s identity=%s", h.Port, h.PasswordRef, h.Identity)
	}
	want := map[string]string{
		"plain": "port=0 ref=credential:plain-pass identity=/keys/id_plain",
		"bare":  "port=2222 ref= identity=",
		"crypt": "port=0 ref= identity=",
		"b64":   "port=0 ref=credential:b64-pass identity=",
	}
	if !maps.Equal(got, want) {
		t.Errorf("hosts %v, want %v", got, want)
	}
	if !maps.Equal(p.Secrets, map[string]string{"plain-pass": "plainpw", "b64-pass": "s3cret"}) {
		t.Errorf("secrets %v", slices.Sorted(maps.Keys(p.Secrets)))
	}
	if _, err := importFileZilla(tcl, writeTemp(t, "sitemanager.xml", "<FileZilla3><Servers>")); err == nil || toErr(err).Code != "USAGE" {
		t.Errorf("a cut XML file: %v", err)
	}
}

// rclone keeps passwords obscured: the import says how to set one and
// stores none.
func TestImportRclonePasswordNote(t *testing.T) {
	p, err := importRclone(tcl, writeTemp(t, "rclone.conf", "[box]\ntype = sftp\nhost = box.lan\nuser = me\npass = obscured-text\n[nopass]\ntype = sftp\nhost = n.lan\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 2 || len(p.Secrets) != 0 || len(p.Notes) != 1 ||
		p.Notes[0] != "box: rclone keeps the password obscured; set it with `komando credential password add box-pass` and `--credential`" {
		t.Errorf("hosts %d, secrets %d, notes %q", len(p.Hosts), len(p.Secrets), p.Notes)
	}
}

// A section named twice is one section, its keys merged.
func TestImportParseINIRepeatedSection(t *testing.T) {
	sections, order := parseINI("[a]\nx = 1\n[b]\ny = 2\n[a]\nz = 3\n")
	if !slices.Equal(order, []string{"a", "b"}) || !maps.Equal(sections["a"], map[string]string{"x": "1", "z": "3"}) {
		t.Errorf("order %v, a %v", order, sections["a"])
	}
}

// DBeaver: a provider komando does not know is named in a note, SQLite is
// a file path, a connection with no port has none in its URL, and a file
// that is not JSON is refused.
func TestImportDBeaverKinds(t *testing.T) {
	p, err := importDBeaver(tcl, writeTemp(t, "data-sources.json", `{"connections":{
		"a":{"name":"Mongo","provider":"mongodb","configuration":{}},
		"b":{"name":"Lite","provider":"sqlite","configuration":{"database":"/data/app.db"}},
		"c":{"name":"Noport","provider":"postgresql","configuration":{"host":"db.lan","database":"shop","user":"app"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range p.Conns {
		got[c.Name] = c.URL
	}
	if !maps.Equal(got, map[string]string{"lite": "sqlite:///data/app.db", "noport": "postgres://app@db.lan/shop"}) {
		t.Errorf("conns %v", got)
	}
	if !slices.Equal(p.Notes, []string{`Mongo: DBeaver provider "mongodb" is not a kind komando knows`}) {
		t.Errorf("notes %q", p.Notes)
	}
	if _, err := importDBeaver(tcl, writeTemp(t, "data-sources.json", `{"connections":`)); err == nil || toErr(err).Code != "USAGE" {
		t.Errorf("a cut JSON file: %v", err)
	}
}

// fakeS3 answers ListBuckets by the access key a request is signed with:
// KEYA sees two buckets (one whose name is not a bucket name), NONE sees
// none, FAIL is refused. A client with a region never asks a bucket's.
func fakeS3(t *testing.T) string {
	t.Helper()
	key := regexp.MustCompile(`Credential=([A-Z]+)/`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := key.FindStringSubmatch(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case m == nil || m[1] == "FAIL":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `<Error><Code>AccessDenied</Code><Message>denied by the test</Message></Error>`)
		case r.URL.Path == "/":
			buckets := ""
			if m[1] == "KEYA" {
				for _, b := range []string{"logs", "bad:name"} {
					buckets += "<Bucket><Name>" + b + "</Name><CreationDate>2024-01-01T00:00:00.000Z</CreationDate></Bucket>"
				}
			}
			io.WriteString(w, `<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>o</ID></Owner><Buckets>`+buckets+`</Buckets></ListAllMyBucketsResult>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// import aws (against a local stand-in for S3): a conn per bucket, named
// with its profile unless it is the default one, with the bucket's region
// and the profile's endpoint; a bucket name komando refuses, a profile
// that sees no bucket, one whose listing fails and one whose settings
// cannot be read are each named in a note.
func TestImportAWSBuckets(t *testing.T) {
	awsHome(t)
	endpoint := fakeS3(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	prof := func(name, key string) string {
		return "[" + name + "]\nregion = us-east-1\nendpoint_url = " + endpoint + "\naws_access_key_id = " + key + "\naws_secret_access_key = s\n"
	}
	if err := os.WriteFile(cfg, []byte(prof("default", "KEYA")+prof("profile prod", "KEYA")+prof("profile none", "NONE")+prof("profile fail", "FAIL")+
		"[profile chain]\nrole_arn = arn:aws:iam::111122223333:role/r\nsource_profile = nowhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "no-credentials"))
	p, err := importAWS(tcl, cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range p.Conns {
		got[c.Name] = c.Options["aws_profile"] + " " + c.URL
	}
	q := "?endpoint=" + strings.ReplaceAll(strings.ReplaceAll(endpoint, ":", "%3A"), "/", "%2F") + "&region=us-east-1"
	if want := map[string]string{"logs": "default s3://logs" + q, "prod-logs": "prod s3://logs" + q}; !maps.Equal(got, want) {
		t.Errorf("conns %v, want %v", got, want)
	}
	notes := strings.Join(p.Notes, "\n")
	for _, w := range []string{"profile default, bucket bad:name: komando cannot read the conn URL", "profile prod, bucket bad:name:",
		"profile none: no buckets\n", "profile fail: cannot list its buckets: denied by the test", "profile chain: "} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	if strings.Contains(notes, "no SSO login") {
		t.Errorf("a profile whose settings cannot be read is not a missing login:\n%s", notes)
	}
	if n := strings.Count(notes, "\n") + 1; n != 5 {
		t.Errorf("%d notes, want 5:\n%s", n, notes)
	}
}

// An AWS config with no profile says so; the credentials file named by
// AWS_SHARED_CREDENTIALS_FILE adds its profiles, else the one next to the
// config does.
func TestImportAWSProfiles(t *testing.T) {
	awsHome(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("[sso-session s]\nsso_region = eu-west-1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "credentials"), []byte("[nextdoor]\naws_access_key_id = A\n"), 0o600)
	elsewhere := filepath.Join(t.TempDir(), "creds")
	os.WriteFile(elsewhere, []byte("[named]\naws_access_key_id = A\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", elsewhere)
	if profiles, file, err := awsImportProfiles(tcl, cfg); err != nil || file != elsewhere || !slices.Equal(profiles, []string{"named"}) {
		t.Errorf("with the variable: %v %q %v", profiles, file, err)
	}
	os.WriteFile(elsewhere, []byte("# none\n"), 0o600)
	p, err := importAWS(tcl, cfg)
	if err != nil || !slices.Equal(p.Notes, []string{cfg + ": no AWS profiles"}) {
		t.Errorf("no profiles: %v %v", p, err)
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	if profiles, file, err := awsImportProfiles(tcl, cfg); err != nil || file != filepath.Join(dir, "credentials") || !slices.Equal(profiles, []string{"nextdoor"}) {
		t.Errorf("next to the config: %v %q %v", profiles, file, err)
	}
}
