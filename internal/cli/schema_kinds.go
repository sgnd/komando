package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/driver"
)

// The kinds each provider's add takes (TYPE PROVIDER add), with the flags
// that go with each. The table feeds the add_kinds list of `komando schema
// TYPE PROVIDER add`, from which an app builds its add forms and reads the
// URL schemes. A VPN has no such list: its kind is a word of the path (`vpn
// wireguard add`), and the options of that path are the leaf's.

// connKindTitles are the names people know the kinds of entry by.
var connKindTitles = map[string]string{
	"postgres": "PostgreSQL", "mysql": "MySQL or MariaDB", "sqlserver": "SQL Server", "oracle": "Oracle Database",
	"clickhouse": "ClickHouse", "snowflake": "Snowflake", "bigquery": "Google BigQuery", "sqlite": "SQLite", "mongodb": "MongoDB",
	"redis": "Redis or Valkey", "memcached": "Memcached",
	"kafka": "Apache Kafka", "rabbitmq": "RabbitMQ", "nats": "NATS JetStream", "sqs": "Amazon SQS", "pubsub": "Google Cloud Pub/Sub",
	"k8s": "Kubernetes", "registry": "Container registry",
	"s3": "S3 or S3-compatible storage", "ftps": "FTPS", "ftp": "FTP", "sftp": "SFTP", "gcs": "Google Cloud Storage",
	"azblob": "Azure Blob Storage", "webdav": "WebDAV", "smb": "SMB share", "web": "Web page",
}

// connKindNeeds are the flags the add of kind k needs: a Kubernetes cluster
// logs in with a whole kubeconfig, which only --credential gives.
func connKindNeeds(k driver.Kind) []string {
	if k.Family == "cluster" && k.Name == "k8s" {
		return []string{"credential"}
	}
	return []string{}
}

// connKindSchema is one kind in `komando schema TYPE PROVIDER add`.
type connKindSchema struct {
	ID          string     `json:"id"`
	DisplayName string     `json:"display_name"`
	Family      string     `json:"family"`
	URLSchemes  []string   `json:"url_schemes"`
	URLExample  string     `json:"url_example"`
	URLNote     string     `json:"url_note,omitempty"`
	DefaultPort int        `json:"default_port,omitempty"`
	File        bool       `json:"file"`
	Required    []string   `json:"required"`
	OneOf       [][]string `json:"one_of"`
	Optional    []string   `json:"optional"`
}

// connKindSchemas are the kinds c, the add of typ's provider, takes, with
// c's own flags (ftp takes ftp and ftps).
func connKindSchemas(c *cobra.Command, typ, provider string) []connKindSchema {
	var res []connKindSchema
	for _, k := range driver.Kinds() {
		if typeWord(k.Family) != typ || providerWord(k) != provider {
			continue
		}
		need := connKindNeeds(k)
		var opt []string
		ownFlags(c).VisitAll(func(f *pflag.Flag) {
			switch {
			case f.Hidden, f.Name == "help", slices.Contains(need, f.Name):
			case f.Name == "via" && k.File: // a file on this computer
			case f.Name == "ask-password" && slices.Contains(need, "credential"): // a kubeconfig is not typed
			default:
				opt = append(opt, f.Name)
			}
		})
		example, note, _ := strings.Cut(k.Example, " (")
		res = append(res, connKindSchema{ID: k.Name, DisplayName: connKindTitles[k.Name], Family: k.Family, URLSchemes: k.Schemes,
			URLExample: example, URLNote: strings.TrimSuffix(note, ")"), DefaultPort: k.DefaultPort, File: k.File,
			Required: need, OneOf: [][]string{}, Optional: opt})
	}
	return res
}

// addKindsOf is the add_kinds list of c in `komando schema`, or nil for
// a command that adds no kind.
func addKindsOf(c *cobra.Command) any {
	p := strings.Split(cmdID(c), ".")
	if len(p) != 3 || p[2] != "add" || connAddKinds[familyOfType(p[0])].what == "" {
		return nil
	}
	if res := connKindSchemas(c, p[0], p[1]); len(res) > 0 {
		return res
	}
	return nil
}
