// Package driver describes the kinds of non-SSH resources komando can talk
// to (databases, caches, queues, object storage) and the risk levels its safety
// checks work with.
package driver

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

// Risk says how much an operation can change. The safety check (guard)
// decides from it whether --yes or --allow-dangerous is needed.
type Risk int

const (
	RiskRead        Risk = iota // changes nothing
	RiskWrite                   // changes data
	RiskDestructive             // hard or impossible to undo
)

func (r Risk) String() string {
	switch r {
	case RiskRead:
		return "read"
	case RiskWrite:
		return "write"
	case RiskDestructive:
		return "destructive"
	}
	return "unknown"
}

func (r Risk) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// Verdict is the result of classifying one operation.
type Verdict struct {
	Risk    Risk     `json:"risk"`
	RuleIDs []string `json:"rules,omitempty"` // matched rules, for error messages
	Reasons []string `json:"reasons,omitempty"`
}

// Kind is a resource type komando knows.
type Kind struct {
	Name        string   `json:"name"`
	Family      string   `json:"family"` // the command that works with it: db | cache | queue | storage | cluster | registry | site
	Schemes     []string `json:"schemes"`
	DefaultPort int      `json:"default_port,omitempty"`
	File        bool     `json:"file,omitempty"` // a local file, not a network service
	Example     string   `json:"example"`
}

var kinds = map[string]Kind{}

func register(k Kind) { kinds[k.Name] = k }

func init() {
	register(Kind{Name: "postgres", Family: "db", Schemes: []string{"postgres", "postgresql"}, DefaultPort: 5432,
		Example: "postgres://app@10.0.0.5:5432/app?sslmode=require"})
	register(Kind{Name: "mysql", Family: "db", Schemes: []string{"mysql", "mariadb"}, DefaultPort: 3306,
		Example: "mysql://shop@db.internal:3306/shop?tls=true"})
	register(Kind{Name: "sqlserver", Family: "db", Schemes: []string{"sqlserver", "mssql"}, DefaultPort: 1433,
		Example: "sqlserver://app@db.internal:1433/sales?encrypt=true (self-signed: &tls=skip-verify; private CA: &ca=credential:NAME)"})
	register(Kind{Name: "oracle", Family: "db", Schemes: []string{"oracle"}, DefaultPort: 1521,
		Example: "oracle://app@db.internal:1521/ORCLPDB1?tls=true (the path is the service name; TCPS with a private CA: &ca=credential:NAME)"})
	register(Kind{Name: "clickhouse", Family: "db", Schemes: []string{"clickhouse"}, DefaultPort: clickhouseHTTP,
		Example: "clickhouse://app@ch.internal:8443/analytics?tls=true (HTTP interface: 8443 with TLS, 8123 without; private CA: &ca=credential:NAME)"})
	register(Kind{Name: "snowflake", Family: "db", Schemes: []string{"snowflake"}, DefaultPort: 443,
		Example: "snowflake://APP_RO@myorg-myaccount/ANALYTICS/PUBLIC?warehouse=REPORTING&role=ANALYST_RO (the account in place of a host; --credential holds a programmatic access token or a private key)"})
	register(Kind{Name: "bigquery", Family: "db", Schemes: []string{"bigquery"}, DefaultPort: 443,
		Example: "bigquery://my-project/analytics?location=EU (the project jobs run in, a default dataset; the login is gcloud's, or a service account key in --credential)"})
	register(Kind{Name: "sqlite", Family: "db", Schemes: []string{"sqlite", "sqlite3"}, File: true,
		Example: "sqlite:///var/lib/app.db"})
	register(Kind{Name: "mongodb", Family: "db", Schemes: []string{"mongodb", "mongodb+srv"}, DefaultPort: 27017,
		Example: "mongodb://app@db1.internal:27017,db2.internal/shop?replicaSet=rs0&authSource=admin (Atlas: mongodb+srv://app@cluster0.abcde.mongodb.net/shop)"})
	register(Kind{Name: "redis", Family: "cache", Schemes: []string{"redis", "rediss"}, DefaultPort: 6379,
		Example: "rediss://default@cache.internal:6379/0 (rediss = TLS)"})
	register(Kind{Name: "memcached", Family: "cache", Schemes: []string{"memcached", "memcacheds"}, DefaultPort: 11211,
		Example: "memcached://cache.internal:11211 (memcacheds = TLS)"})
	register(Kind{Name: "kafka", Family: "queue", Schemes: []string{"kafka"}, DefaultPort: 9092,
		Example: "kafka://app@b1.example.com:9093,b2.example.com:9093?tls=true&sasl=scram-sha-512 (private CA: &ca=credential:NAME; --via an SSH server: kafka://broker1.internal:9092)"})
	register(Kind{Name: "rabbitmq", Family: "queue", Schemes: []string{"amqp", "amqps"}, DefaultPort: 5672,
		Example: "amqps://app@rabbit.example.com:5671/%2F?management=15671 (amqps = TLS; the path is the vhost; --via an SSH server: amqp://app@rabbit.internal:5672/)"})
	register(Kind{Name: "nats", Family: "queue", Schemes: []string{"nats", "tls"}, DefaultPort: 4222,
		Example: "tls://app@nats1.example.com:4222,nats2.example.com:4222 (tls = TLS; a .creds file: ?creds=credential:NAME; --via an SSH server: nats://nats.internal:4222)"})
	register(Kind{Name: "sqs", Family: "queue", Schemes: []string{"sqs"}, DefaultPort: 443,
		Example: "sqs://eu-west-1 (Amazon SQS; the login is your AWS one: --option aws_profile=NAME, or keys: sqs://ACCESS_KEY_ID@eu-west-1 --credential NAME; an emulator: ?endpoint=http://localhost:4566)"})
	register(Kind{Name: "pubsub", Family: "queue", Schemes: []string{"pubsub"}, DefaultPort: 443,
		Example: "pubsub://my-project (Google Cloud Pub/Sub; the login is gcloud's application default one, or a service account key: --credential NAME; the emulator: ?endpoint=http://localhost:8085)"})
	register(Kind{Name: "k8s", Family: "cluster", Schemes: []string{"k8s", "kubernetes"}, DefaultPort: 6443,
		Example: "k8s://api.cluster.example:6443 (the kubeconfig goes to the vault: `komando import kubeconfig`)"})
	register(Kind{Name: "registry", Family: "registry", Schemes: []string{"registry", "oci"}, DefaultPort: 443,
		Example: "registry://myuser@ghcr.io (Docker Hub: registry://myuser@docker.io; private CA: ?ca=credential:NAME; self-signed: ?tls=skip-verify; no TLS: ?tls=false; wrong or missing DNS: ?resolve=IP)"})
	register(Kind{Name: "web", Family: "site", Schemes: []string{"https", "http"}, DefaultPort: webHTTPS,
		Example: "https://grafana.corp.example/d/overview (a page komando saves: no user name or password in it; the port is 443 for https and 80 for http; --via names the route to it)"})
	register(Kind{Name: "s3", Family: "storage", Schemes: []string{"s3"},
		Example: "s3://ACCESS_KEY_ID@my-bucket/backups?endpoint=https://minio.internal:9000&region=us-east-1 (wrong or missing DNS: &resolve=IP)"})
	register(Kind{Name: "ftps", Family: "storage", Schemes: []string{"ftps"}, DefaultPort: 21,
		Example: "ftps://deploy@files.example.com/public_html (FTP with TLS; ?tls=skip-verify for self-signed)"})
	register(Kind{Name: "ftp", Family: "storage", Schemes: []string{"ftp"}, DefaultPort: 21,
		Example: "ftp://deploy@files.example.com/www?insecure=1 (no encryption: prefer ftps or sftp)"})
	register(Kind{Name: "sftp", Family: "storage", Schemes: []string{"sftp"}, DefaultPort: 22,
		Example: "sftp://deploy@files.example.com/uploads (file access only, no shell)"})
	register(Kind{Name: "gcs", Family: "storage", Schemes: []string{"gs", "gcs"}, DefaultPort: 443,
		Example: "gs://my-bucket/backups (logs in like gcloud, or with a service account key: --credential NAME)"})
	register(Kind{Name: "azblob", Family: "storage", Schemes: []string{"azblob", "azure"}, DefaultPort: 443,
		Example: "azblob://ACCOUNT@my-container/backups (the account key or SAS token goes in --credential NAME)"})
	register(Kind{Name: "webdav", Family: "storage", Schemes: []string{"webdavs", "webdav"}, DefaultPort: 443,
		Example: "webdavs://alice@cloud.example.com/remote.php/dav/files/alice (Nextcloud; ?tls=skip-verify for self-signed; webdav:// needs ?insecure=1)"})
	register(Kind{Name: "smb", Family: "storage", Schemes: []string{"smb", "cifs"}, DefaultPort: 445,
		Example: "smb://alice@fileserver.corp.lan/team/reports?domain=CORP (a Windows, Samba or Azure Files share)"})
}

// Lookup returns the kind with this name.
func Lookup(name string) (Kind, bool) {
	k, ok := kinds[name]
	return k, ok
}

// Kinds lists the known kinds, sorted by name.
func Kinds() []Kind {
	res := make([]Kind, 0, len(kinds))
	for _, k := range kinds {
		res = append(res, k)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res
}

func kindNames() string {
	var n []string
	for _, k := range Kinds() {
		n = append(n, k.Name)
	}
	return strings.Join(n, ", ")
}

// Target is a parsed conn URL.
type Target struct {
	Kind     Kind   `json:"kind"`
	Address  string `json:"address,omitempty"`  // host:port for network kinds (s3, sqs, pubsub: the endpoint)
	Path     string `json:"path,omitempty"`     // file path for file kinds; gcs, azblob: the endpoint's path (an emulator)
	User     string `json:"user,omitempty"`     // s3, sqs: the access key ID (not secret)
	Database string `json:"database,omitempty"` // SQL database name, redis DB number, or rabbitmq vhost
	Bucket   string `json:"bucket,omitempty"`   // s3
	Prefix   string `json:"prefix,omitempty"`   // storage: keys are relative to this folder
	Region   string `json:"region,omitempty"`   // s3, sqs
	Secure   bool   `json:"secure,omitempty"`   // TLS (rediss, https endpoint)
	TLS      string `json:"tls,omitempty"`      // mysql, oracle, clickhouse: the tls= setting (true, skip-verify, preferred, false); ftps, registry, sqlserver: skip-verify (registry also false)
	CA       string `json:"ca,omitempty"`       // registry, postgres, mysql, redis, memcached, mongodb, kafka, rabbitmq, nats, sqlserver, oracle, clickhouse, snowflake, bigquery: credential:NAME holding the PEM CA certificate to trust
	Resolve  string `json:"resolve,omitempty"`  // registry, s3: IP:port to connect to in place of Address (?resolve=)

	Cluster      bool     `json:"cluster,omitempty"`       // redis: a Redis Cluster; Address is one node (?cluster=1)
	Sentinel     string   `json:"sentinel,omitempty"`      // redis: the master's name at the Sentinels (?sentinel=NAME)
	Sentinels    []string `json:"sentinels,omitempty"`     // redis: more Sentinels besides Address (?sentinels=h2:26379,h3:26379)
	SentinelAuth bool     `json:"sentinel_auth,omitempty"` // redis: the Sentinels want the conn's login too (?sentinel_auth=same)

	Brokers []string `json:"brokers,omitempty"` // kafka, nats: every server the URL lists; Address is the first
	SASL    string   `json:"sasl,omitempty"`    // kafka: plain, scram-sha-256 or scram-sha-512 (?sasl=)

	Management string `json:"management,omitempty"` // rabbitmq: host:port of the management HTTP API (?management=PORT)

	Creds  string `json:"creds,omitempty"`  // nats: credential:NAME holding the .creds file (user JWT and NKey seed) to log in with
	Domain string `json:"domain,omitempty"` // nats: the JetStream domain; smb: the Windows domain of the user (both ?domain=; smb also DOMAIN;user)

	Account string `json:"account,omitempty"` // sqs: the AWS account that owns the queues, when not the login's own (?account=)
	Project string `json:"project,omitempty"` // pubsub: the Google Cloud project
}

// DialAddress is where a connection goes: the ?resolve= address when the
// URL has one, otherwise Address. TLS and HTTP keep using Address's name.
func (t Target) DialAddress() string {
	if t.Resolve != "" {
		return t.Resolve
	}
	return t.Address
}

// Where is the address or path, for display.
func (t Target) Where() string {
	switch {
	case t.Kind.File:
		return t.Path
	case t.Bucket != "":
		return strings.TrimSuffix(t.Bucket+"/"+t.Prefix, "/") + " @ " + t.Address
	case t.Kind.Family == "storage":
		return t.Address + "/" + strings.TrimSuffix(t.Prefix, "/")
	}
	return t.Address
}

// urlParsers read the URLs of kinds with a shape of their own.
var urlParsers = map[string]func(*url.URL, Target) (Target, error){
	"s3": parseS3, "ftp": parseFiles, "ftps": parseFiles, "sftp": parseFiles, "gcs": parseGCS, "azblob": parseAzure,
	"webdav": parseWebDAV, "mongodb": parseMongo, "rabbitmq": parseAMQP, "sqs": parseSQS,
	"pubsub": parsePubsub, "smb": parseSMB, "web": parseWeb,
	"sqlserver":  parseSQLServer,
	"oracle":     parseOracle,
	"clickhouse": parseClickHouse,
	"snowflake":  parseSnowflake,
	"bigquery":   parseBigQuery,
}

// passwordParams are query parameters that would carry a password or key.
var passwordParams = []string{"password", "pass", "pwd", "sslpassword", "secret", "secret_key", "secretkey", "aws_secret_access_key"}

// goos is the system komando runs on; tests set it.
var goos = runtime.GOOS

// drivePath reports whether p starts with a Windows drive: C:\ or C:/.
func drivePath(p string) bool {
	return len(p) >= 3 && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// parseDrivePath reads a file conn whose URL names a Windows path after
// the scheme, sqlite://C:\data\app.db: a URL parser would read C: as a
// host (and refuse the backslashes), so the path is taken as it is.
func parseDrivePath(raw string) (Target, bool) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || !drivePath(rest) {
		return Target{}, false
	}
	rest, _, _ = strings.Cut(rest, "?") // as for sqlite:///path?x: no options; Windows names hold no ?
	for _, k := range kinds {
		for _, s := range k.Schemes {
			if k.File && strings.EqualFold(scheme, s) {
				return Target{Kind: k, Path: rest}, true
			}
		}
	}
	return Target{}, false
}

// Parse reads a conn URL such as postgres://app@db.internal:5432/app or
// sqlite:///var/lib/app.db. The kind comes from the scheme. URLs that carry
// a password are refused: passwords belong in the vault.
func Parse(raw string) (Target, error) {
	t, err := parse(raw)
	return t, hideSecret(err, raw)
}

func parse(raw string) (Target, error) {
	if t, ok := parseDrivePath(strings.TrimSpace(raw)); ok {
		return t, nil
	}
	first, brokers := splitHostList(firstMongoHost(strings.TrimSpace(raw)))
	u, err := url.Parse(first)
	if err != nil || u.Scheme == "" {
		// the text is not repeated: a URL that does not parse may hold a password
		return Target{}, out.Usage("komando cannot read the conn URL (for example postgres://app@10.0.0.5:5432/shop): check the scheme, the address and the port")
	}
	var k Kind
	found := false
	for _, c := range kinds {
		for _, s := range c.Schemes {
			if strings.EqualFold(u.Scheme, s) {
				k, found = c, true
			}
		}
	}
	if !found {
		return Target{}, out.Usage("unknown conn kind %q (known: %s)", u.Scheme, kindNames())
	}
	if k.Name == "web" && (u.User != nil || hasPasswordParam(u.Query()) || rawQueryHasPassword(u.RawQuery)) {
		// a page's refusal has its own code and a hint that fits it: no --credential here
		return Target{}, webURLInvalid("a site address holds no user name, and no password in it or its query")
	}
	if _, has := u.User.Password(); has || hasPasswordParam(u.Query()) || rawQueryHasPassword(u.RawQuery) {
		return Target{}, out.Errf(out.ExitUsage, "URL_HAS_PASSWORD",
			"remove the password from the URL, store it with `komando credential password add NAME`, then pass --credential NAME",
			"a conn URL holds no password")
	}
	t := Target{Kind: k}
	if parse := urlParsers[k.Name]; parse != nil {
		return parse(u, t)
	}
	switch k.Name {
	case "kafka":
		return parseKafka(u, t, brokers)
	case "nats":
		return parseNATS(u, t, brokers)
	}
	if k.File {
		t.Path = u.Opaque
		if t.Path == "" {
			t.Path = u.Path
		}
		if goos == "windows" && len(t.Path) > 1 && t.Path[0] == '/' && drivePath(t.Path[1:]) {
			t.Path = t.Path[1:] // sqlite:///C:/data/app.db is C:/data/app.db
		}
		if t.Path == "" {
			return Target{}, out.Usage("%s URL needs a file path, for example %s:///var/lib/app.db", k.Name, u.Scheme)
		}
		return t, nil
	}
	if u.Hostname() == "" {
		return Target{}, out.Usage("%s URL needs a host, for example %s://user@host:%d/db", k.Name, u.Scheme, k.DefaultPort)
	}
	port := k.DefaultPort
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return Target{}, out.Usage("the port %q in the conn URL is not a number from 1 to 65535", p)
		}
	}
	t.Address = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	t.User = u.User.Username()
	t.Database = strings.TrimPrefix(u.Path, "/")
	if k.Name == "mysql" {
		t.TLS = u.Query().Get("tls")
	}
	if k.Name == "registry" {
		if err := parseRegistryOptions(u.Query(), &t); err != nil {
			return Target{}, err
		}
		if t.Resolve, err = parseResolve(u.Query(), t.Address); err != nil {
			return Target{}, err
		}
	}
	if k.Name == "memcached" {
		t.Secure = strings.EqualFold(u.Scheme, "memcacheds")
		if t.Database != "" {
			return Target{}, out.Usage("memcached has no databases: drop %q from the URL", "/"+t.Database)
		}
	}
	if k.Name == "redis" {
		t.Secure = strings.EqualFold(u.Scheme, "rediss")
		if t.Database == "" {
			t.Database = "0"
		}
		if n, err := strconv.Atoi(t.Database); err != nil || n < 0 {
			return Target{}, out.Usage("the redis URL path is a database number, like redis://cache:6379/0")
		}
		if err := parseRedisTopology(u, &t); err != nil {
			return Target{}, err
		}
	}
	if err := parseCA(u.Query(), &t); err != nil {
		return Target{}, err
	}
	return t, nil
}

// parseRegistryOptions reads a registry URL's options. TLS is checked
// against the system's CAs unless the URL says otherwise:
//
//	?ca=credential:NAME    also trust the PEM CA certificate in the vault
//	?tls=skip-verify   HTTPS without checking the certificate
//	?tls=false         plain HTTP
//
// ?resolve=IP is read by parseResolve.
func parseRegistryOptions(q url.Values, t *Target) error {
	for key := range q {
		if key != "tls" && key != "ca" && key != "resolve" {
			return out.Usage("unknown registry URL option %q (known: tls, ca, resolve)", key)
		}
	}
	t.TLS, t.CA = q.Get("tls"), q.Get("ca")
	switch t.TLS {
	case "", "false", "skip-verify":
	default:
		return out.Errf(out.ExitUsage, "USAGE",
			"leave tls out to check the certificate; for a private CA add ?ca=credential:NAME; ?tls=skip-verify turns the check off; ?tls=false is plain HTTP",
			"the registry tls option takes skip-verify or false, not %q", t.TLS)
	}
	if t.CA == "" {
		if q.Has("ca") {
			return out.Usage("the registry ca option takes a secret reference, as in ?ca=credential:NAME")
		}
		return nil
	}
	name, ok := strings.CutPrefix(t.CA, "credential:")
	if !ok || name == "" {
		return out.Errf(out.ExitUsage, "USAGE",
			"store the CA certificate with `komando credential token add NAME < ca.crt`, then use ?ca=credential:NAME",
			"the registry ca option takes credential:NAME, not %q", t.CA)
	}
	if t.TLS != "" {
		return out.Usage("registry ca= and tls=%s do not go together: with ca= the certificate is checked against that CA", t.TLS)
	}
	return nil
}

// parseResolve reads ?resolve=IP or ?resolve=IP:PORT (IPv6 in brackets:
// [2001:db8::1]:443), the address to connect to in place of the one DNS
// gives for the URL's host, like curl --resolve. The port defaults to the
// one in address. Only the connection goes there: TLS and the HTTP Host
// header keep the name, so the certificate is still checked against it.
// It returns "" when the URL has no resolve option.
func parseResolve(q url.Values, address string) (string, error) {
	if !q.Has("resolve") {
		return "", nil
	}
	v := strings.TrimSpace(q.Get("resolve"))
	host := v
	_, port, _ := net.SplitHostPort(address)
	if h, p, err := net.SplitHostPort(v); err == nil {
		host, port = h, p // "IP:" with no port is refused below
	} else if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		host = v[1 : len(v)-1]
	}
	ip, err := netip.ParseAddr(host)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n > 65535 {
		return "", out.Errf(out.ExitUsage, "USAGE",
			"give the IP address to connect to, for example ?resolve=203.0.113.10 or ?resolve=203.0.113.10:8443 (IPv6: ?resolve=[2001:db8::1]:443); TLS keeps using the name in the URL",
			"the resolve option takes an IP address or IP:PORT, not %q", v)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// parseFiles reads ftps://, ftp:// and sftp:// URLs. The path is the folder
// keys are relative to. Plain FTP sends the password unencrypted, so it
// needs ?insecure=1 to show that this is a deliberate choice.
func parseFiles(u *url.URL, t Target) (Target, error) {
	k := t.Kind
	if u.Hostname() == "" {
		return Target{}, out.Usage("%s URL needs a host, for example %s", k.Name, k.Example)
	}
	if u.User.Username() == "" {
		return Target{}, out.Usage("%s URL needs a user name, for example %s://deploy@host/folder", k.Name, u.Scheme)
	}
	port := k.DefaultPort
	if p := u.Port(); p != "" {
		var err error
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return Target{}, out.Usage("the port %q in the conn URL is not a number from 1 to 65535", p)
		}
	}
	t.Address = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	t.User = u.User.Username()
	t.Prefix = cleanFolder(u.Path)
	q := u.Query()
	for key := range q {
		switch {
		case key == "tls" && k.Name == "ftps", key == "insecure" && k.Name == "ftp":
		default:
			known := map[string]string{"ftps": "known: tls", "ftp": "known: insecure"}[k.Name]
			if known == "" {
				known = "it takes none"
			}
			return Target{}, out.Usage("the %s URL has an option komando does not know: %q (%s)", k.Name, key, known)
		}
	}
	switch k.Name {
	case "ftp":
		if q.Get("insecure") != "1" {
			return Target{}, out.Errf(out.ExitUsage, "INSECURE_PROTOCOL",
				"use ftps:// (FTP with TLS) or sftp:// if the server supports it; otherwise add ?insecure=1 to accept that the password and files travel unencrypted",
				"plain FTP sends the password unencrypted")
		}
	case "ftps":
		t.Secure = true
		t.TLS = q.Get("tls")
		if t.TLS != "" && t.TLS != "skip-verify" {
			return Target{}, out.Usage("the ftps tls option takes only skip-verify (leave it out to check the certificate)")
		}
	case "sftp":
		t.Secure = true
	}
	return t, nil
}

// parseS3 reads s3://ACCESS_KEY_ID@bucket/prefix?endpoint=URL&region=R
// (&ca=credential:NAME for an endpoint whose certificate comes from a private
// CA). The
// endpoint defaults to AWS; any S3-compatible service (MinIO, R2, Wasabi,
// Spaces) works with its own endpoint.
func parseS3(u *url.URL, t Target) (Target, error) {
	t.Bucket = u.Host
	if t.Bucket == "" || strings.Contains(t.Bucket, ":") {
		return Target{}, out.Usage("s3 URL needs a bucket: s3://ACCESS_KEY_ID@bucket/prefix?endpoint=https://...")
	}
	t.User = u.User.Username()
	t.Prefix = strings.Trim(u.Path, "/")
	if t.Prefix != "" {
		t.Prefix += "/"
	}
	q := u.Query()
	t.Region = q.Get("region")
	endpoint := q.Get("endpoint")
	if endpoint == "" {
		endpoint = "https://s3.amazonaws.com"
		if t.Region != "" {
			endpoint = "https://s3." + t.Region + ".amazonaws.com"
		}
	}
	e, err := url.Parse(endpoint)
	if err != nil || e.Host == "" || (e.Scheme != "https" && e.Scheme != "http") {
		return Target{}, out.Usage("the s3 endpoint is a URL like https://minio.internal:9000")
	}
	t.Secure = e.Scheme == "https"
	port := e.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[t.Secure]
	}
	t.Address = net.JoinHostPort(e.Hostname(), port)
	for k := range q {
		if k != "endpoint" && k != "region" && k != "resolve" && k != "ca" && k != "insecure" {
			return Target{}, out.Usage("unknown s3 URL option %q (known: endpoint, region, resolve, ca, insecure)", k)
		}
	}
	if t.Resolve, err = parseResolve(q, t.Address); err != nil {
		return Target{}, err
	}
	if err := parseCA(q, &t); err != nil {
		return Target{}, err
	}
	return t, nil
}

// Need checks that t belongs to family (a command name: db, cache,
// storage), with a hint naming the right command.
func (t Target) Need(family string) error {
	if t.Kind.Family == family {
		return nil
	}
	return out.Errf(out.ExitUsage, "WRONG_KIND", fmt.Sprintf("use `komando %s` for %s conns", t.Kind.Family, t.Kind.Name),
		"`komando %s` does not work with %s conns", family, t.Kind.Name)
}

func hasPasswordParam(q url.Values) bool {
	for k := range q {
		for _, p := range passwordParams {
			if strings.EqualFold(k, p) {
				return true
			}
		}
	}
	return false
}

// rawQueryHasPassword reads the raw query for a password key the way a
// driver may: a pair cut at ; as well as at &, which url.Query drops.
func rawQueryHasPassword(raw string) bool {
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(k); err == nil {
			for _, p := range passwordParams {
				if strings.EqualFold(k, p) {
					return true
				}
			}
		}
	}
	return false
}

// Describe is a short human label, e.g. "postgres app@db.internal:5432/app".
func (t Target) Describe() string {
	if t.Bucket != "" {
		return t.Kind.Name + " " + t.Where()
	}
	if t.Kind.File {
		return fmt.Sprintf("%s %s", t.Kind.Name, t.Path)
	}
	s := t.Address
	if t.User != "" {
		s = t.User + "@" + s
	}
	switch {
	case t.Kind.Name == "sqs":
		s = t.Region + " at " + s
	case t.Kind.Name == "pubsub":
		s = "project " + t.Project + " at " + s
	case t.Kind.Name == "rabbitmq":
		s += " vhost " + t.Database
	case t.Database != "":
		s += "/" + t.Database
	}
	if n := len(t.Brokers) - 1; n > 0 {
		noun := map[bool]string{true: "server", false: "broker"}[t.Kind.Name == "nats"]
		s += fmt.Sprintf(" (+%d %s%s)", n, noun, map[bool]string{true: "s"}[n > 1])
	}
	return t.Kind.Name + " " + s
}
