package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ec2Page1 = `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
<reservationSet><item><instancesSet>
<item><instanceId>i-0aaa</instanceId><privateIpAddress>10.0.1.5</privateIpAddress><ipAddress>203.0.113.5</ipAddress>
<dnsName>ec2-203-0-113-5.eu-west-1.compute.amazonaws.com</dnsName><keyName>deploy-key</keyName>
<placement><availabilityZone>eu-west-1a</availabilityZone></placement>
<tagSet><item><key>Name</key><value>web 1</value></item><item><key>env</key><value>prod</value></item></tagSet></item>
</instancesSet></item></reservationSet><nextToken>page2</nextToken></DescribeInstancesResponse>`

const ec2Page2 = `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
<reservationSet><item><instancesSet>
<item><instanceId>i-0bbb</instanceId><privateIpAddress>10.0.2.9</privateIpAddress><platform>windows</platform>
<placement><availabilityZone>eu-west-1b</availabilityZone></placement></item>
</instancesSet></item></reservationSet></DescribeInstancesResponse>`

// import aws-ec2 reads each profile's running instances (signed for ec2
// in the profile's region, two pages) and adds a server for each: named
// by its Name tag or ID, grouped by region, labelled with its ID; one with
// no public address and a Windows one are listed with what to do.
func TestImportAWSEC2(t *testing.T) {
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(b))
		auths = append(auths, r.Header.Get("Authorization"))
		if q.Get("Action") != "DescribeInstances" || q.Get("Filter.1.Value.1") != "running" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		if q.Get("NextToken") == "page2" {
			io.WriteString(w, ec2Page2)
			return
		}
		io.WriteString(w, ec2Page1)
	}))
	defer srv.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte("[profile shop]\nregion = eu-west-1\nendpoint_url = "+srv.URL+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "credentials"), []byte("[shop]\naws_access_key_id = AKIATEST\naws_secret_access_key = s\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	p, err := importAWSEC2(tcl, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(auths) != 2 || !strings.Contains(auths[0], "/eu-west-1/ec2/aws4_request") {
		t.Fatalf("requests %q", auths)
	}
	if len(p.Hosts) != 2 {
		t.Fatalf("hosts %+v notes %v", p.Hosts, p.Notes)
	}
	web, win := p.Hosts[0], p.Hosts[1]
	if web.Name != "web-1" || web.Address != "ec2-203-0-113-5.eu-west-1.compute.amazonaws.com" || web.Groups[0] != "eu-west-1" || web.Labels["aws-instance"] != "i-0aaa" {
		t.Errorf("web %+v", web)
	}
	if win.Name != "i-0bbb" || win.Address != "10.0.2.9" || win.OS != "windows" {
		t.Errorf("win %+v", win)
	}
	notes := strings.Join(p.Notes, "\n")
	for _, want := range []string{"deploy-key", "no public address", "--via BASTION", "Windows server"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

// ec2Setup is an AWS config with one profile (region as given, none when
// empty) whose EC2 endpoint is h. It returns the config's path and a count
// of the requests h received.
func ec2Setup(t *testing.T, region string, h http.HandlerFunc) (string, *int) {
	t.Helper()
	n := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*n++
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	body := "[profile shop]\n"
	if region != "" {
		body += "region = " + region + "\n"
	}
	os.WriteFile(cfg, []byte(body+"endpoint_url = "+srv.URL+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "credentials"), []byte("[shop]\naws_access_key_id = AKIATEST\naws_secret_access_key = s\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	return cfg, n
}

func ec2Reply(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, body)
	}
}

const ec2None = `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet/></DescribeInstancesResponse>`

// What import aws-ec2 says when a profile gives nothing: no profile, no
// region (nothing is asked of AWS), a refused call (not an empty account),
// an account with no running server; and no such note when servers come.
func TestImportAWSEC2Notes(t *testing.T) {
	t.Run("no profiles", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "config")
		os.WriteFile(cfg, []byte("# nothing here\n"), 0o600)
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
		p, err := importAWSEC2(tcl, cfg)
		if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "no AWS profiles") {
			t.Errorf("%v %+v", err, p)
		}
	})
	t.Run("no region", func(t *testing.T) {
		cfg, n := ec2Setup(t, "", ec2Reply(ec2None))
		p, err := importAWSEC2(tcl, cfg)
		if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "profile shop: no region") {
			t.Errorf("%v %+v", err, p)
		}
		if *n != 0 {
			t.Errorf("AWS was asked %d times for a profile with no region", *n)
		}
	})
	t.Run("call refused", func(t *testing.T) {
		cfg, _ := ec2Setup(t, "eu-west-1", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
		p, err := importAWSEC2(tcl, cfg)
		if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "profile shop: cannot list its EC2 servers in eu-west-1") {
			t.Errorf("%v %+v", err, p)
		}
	})
	t.Run("no running servers", func(t *testing.T) {
		cfg, _ := ec2Setup(t, "eu-west-1", ec2Reply(ec2None))
		p, err := importAWSEC2(tcl, cfg)
		if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "profile shop: no running EC2 servers in eu-west-1") {
			t.Errorf("%v %+v", err, p)
		}
	})
	t.Run("servers", func(t *testing.T) {
		cfg, _ := ec2Setup(t, "eu-west-1", ec2Reply(ec2Page2))
		p, err := importAWSEC2(tcl, cfg)
		if err != nil || len(p.Hosts) != 1 {
			t.Fatalf("%v %+v", err, p)
		}
		if strings.Contains(strings.Join(p.Notes, "\n"), "no running EC2 servers") {
			t.Errorf("a profile with a server says it has none: %v", p.Notes)
		}
	})
}

// One instance each: a public DNS name and a key pair; a public IP and no
// DNS name; a private address only on Windows. The address is the DNS name,
// else the public IP, else the private one (with a note); only a Windows
// instance gets the OS and its note; only one with a key pair gets the key
// note.
func TestImportAWSEC2Hosts(t *testing.T) {
	page := `<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet>
<item><instanceId>i-0dns</instanceId><privateIpAddress>10.0.1.1</privateIpAddress><ipAddress>203.0.113.1</ipAddress><dnsName>ec2-1.example.compute.amazonaws.com</dnsName><keyName>k1</keyName><placement><availabilityZone>eu-west-1a</availabilityZone></placement></item>
<item><instanceId>i-0ip</instanceId><privateIpAddress>10.0.1.2</privateIpAddress><ipAddress>203.0.113.2</ipAddress><placement><availabilityZone>eu-west-1a</availabilityZone></placement></item>
<item><instanceId>i-0win</instanceId><privateIpAddress>10.0.1.3</privateIpAddress><platform>windows</platform><placement><availabilityZone>eu-west-1a</availabilityZone></placement></item>
</instancesSet></item></reservationSet></DescribeInstancesResponse>`
	cfg, _ := ec2Setup(t, "eu-west-1", ec2Reply(page))
	p, err := importAWSEC2(tcl, cfg)
	if err != nil || len(p.Hosts) != 3 {
		t.Fatalf("%v %+v %v", err, p.Hosts, p.Notes)
	}
	byName := map[string]string{}
	for _, h := range p.Hosts {
		byName[h.Name] = h.Address + "|" + h.OS
	}
	for name, want := range map[string]string{
		"i-0dns": "ec2-1.example.compute.amazonaws.com|",
		"i-0ip":  "203.0.113.2|",
		"i-0win": "10.0.1.3|windows",
	} {
		if byName[name] != want {
			t.Errorf("%s: %q, want %q", name, byName[name], want)
		}
	}
	var keyNotes, winNotes, privNotes []string
	for _, n := range p.Notes {
		switch {
		case strings.Contains(n, "EC2 key pair"):
			keyNotes = append(keyNotes, n)
		case strings.Contains(n, "Windows server"):
			winNotes = append(winNotes, n)
		case strings.Contains(n, "no public address"):
			privNotes = append(privNotes, n)
		}
	}
	if len(keyNotes) != 1 || !strings.HasPrefix(keyNotes[0], "i-0dns: launched with the EC2 key pair \"k1\"") {
		t.Errorf("key notes %q", keyNotes)
	}
	if len(winNotes) != 1 || !strings.HasPrefix(winNotes[0], "i-0win: ") {
		t.Errorf("windows notes %q", winNotes)
	}
	if len(privNotes) != 1 || !strings.HasPrefix(privNotes[0], "i-0win: no public address, only 10.0.1.3") {
		t.Errorf("private-address notes %q", privNotes)
	}
	if len(p.Notes) != 3 {
		t.Errorf("notes %q", p.Notes)
	}
}
