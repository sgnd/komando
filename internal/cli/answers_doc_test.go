package cli

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/queuex"
)

// docs/features/answers.md lists the JSON fields of the answers that the
// Mac app and scripts read: the queue commands and backup and restore. The
// tables between its markers are made from the Go types (their json names
// and the comments of their fields), so a field that is added, renamed or
// removed changes the page, and this test fails until the page is written
// again:
//
//	KOMANDO_ANSWERS_UPDATE=1 go test ./internal/cli -run '^TestAnswersPage$'

const (
	answersPage  = "../../docs/features/answers.md"
	answersBegin = "<!-- answers:begin (made from the Go types by TestAnswersPage) -->"
	answersEnd   = "<!-- answers:end -->"
)

type answerDoc struct {
	command string // the command line the heading shows
	typ     reflect.Type
}

var answerDocs = []answerDoc{
	{"komando queue KIND info CONN", reflect.TypeOf(queueInfo{})},
	{"komando queue KIND topic list CONN", reflect.TypeOf(queueTopics{})},
	{"komando queue KIND topic show CONN TOPIC", reflect.TypeOf(queueTopic{})},
	{"komando queue KIND message list CONN TOPIC", reflect.TypeOf(queuePeek{})},
	{"komando queue KIND consumer list CONN", reflect.TypeOf(queueGroups{})},
	{"komando queue KIND consumer show CONN GROUP", reflect.TypeOf(queueLag{})},
	{"komando queue KIND message create CONN TOPIC", reflect.TypeOf(queueSent{})},
	{"komando queue KIND topic create CONN TOPIC", reflect.TypeOf(queueCreated{})},
	{"komando queue KIND topic delete CONN TOPIC...", reflect.TypeOf(queueDeleted{})},
	{"komando queue KIND message delete CONN TOPIC", reflect.TypeOf(queuePurged{})},
	{"komando database KIND backup CONN, and database KIND restore CONN", reflect.TypeOf(transferData{})},
}

// commonNotes word the fields that every answer has, where the type has no comment.
var commonNotes = map[string]string{
	"conn":      "the conn's name",
	"dry_run":   "true on a dry run: nothing was sent or changed",
	"count":     "how many items the list holds",
	"truncated": "true when the list stopped at --limit and there is more",
	"engine":    "kafka, rabbitmq, nats, sqs or pubsub",
	"bytes":     "size in bytes",
	"name":      "the name",
	"topic":     "the topic, queue or stream",
	"messages":  "the number of messages, or the messages read",
}

type answerRow struct {
	path, provider, kind, note string
}

// fieldNotes reads the comment of every struct field of the packages in dirs:
// "Type.Field" to the text after it or above it.
func fieldNotes(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	notes := map[string]string{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					return true
				}
				for _, fld := range st.Fields.List {
					text := ""
					switch {
					case fld.Comment != nil:
						text = fld.Comment.Text()
					case fld.Doc != nil:
						text = fld.Doc.Text()
					}
					text = strings.Join(strings.Fields(text), " ")
					for _, name := range fld.Names {
						notes[ts.Name.Name+"."+name.Name] = text
					}
				}
				return true
			})
		}
	}
	return notes
}

func jsonKind(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "text"
	case reflect.Bool:
		return "yes or no"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice, reflect.Array:
		return "list"
	case reflect.Struct:
		if t.PkgPath() == "time" {
			return "text"
		}
		return "object"
	}
	return "object"
}

// providerOf names the engine an embedded part belongs to: KafkaTopic is
// kafka, RabbitQueue rabbitmq, NatsStream nats, SqsQueue sqs, PubsubTopic pubsub.
func providerOf(typeName string) string {
	for prefix, name := range map[string]string{"Kafka": "kafka", "Rabbit": "rabbitmq", "Nats": "nats", "Sqs": "sqs", "Pubsub": "pubsub"} {
		if strings.HasPrefix(typeName, prefix) {
			return name
		}
	}
	return ""
}

func answerRows(t *testing.T, root reflect.Type, notes map[string]string) []answerRow {
	t.Helper()
	rows := map[string]answerRow{}
	var walk func(t reflect.Type, prefix, provider string, depth int)
	walk = func(typ reflect.Type, prefix, provider string, depth int) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || typ.PkgPath() == "time" || depth > 6 {
			return
		}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			name, _, _ := strings.Cut(tag, ",")
			if tag == "-" {
				continue
			}
			if f.Anonymous && name == "" {
				p := provider
				ft := f.Type
				for ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if q := providerOf(ft.Name()); q != "" {
					p = q
				}
				walk(f.Type, prefix, p, depth)
				continue
			}
			if !f.IsExported() || name == "" {
				continue
			}
			path := name
			if prefix != "" {
				path = prefix + "." + name
			}
			if prev, ok := rows[path]; ok && prev.provider != provider {
				provider = "" // the same field in several engines: all of them
			}
			kind := jsonKind(f.Type)
			if strings.Contains(tag, "omitempty") {
				kind += ", optional"
			}
			rows[path] = answerRow{path: path, provider: provider, kind: kind, note: notes[typ.Name()+"."+f.Name]}
			elem := f.Type
			for elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Slice || elem.Kind() == reflect.Array {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct && elem.PkgPath() != "time" {
				sub := path
				if f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Array {
					sub += "[]"
				}
				walk(f.Type, sub, provider, depth+1)
			}
		}
	}
	walk(root, "", "", 0)
	out := make([]answerRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func answersText(t *testing.T) string {
	t.Helper()
	notes := fieldNotes(t, ".", "../queuex")
	var b strings.Builder
	for _, d := range answerDocs {
		fmt.Fprintf(&b, "### `%s`\n\n", d.command)
		b.WriteString("| Field | Type | For | Meaning |\n|---|---|---|---|\n")
		for _, r := range answerRows(t, d.typ, notes) {
			who := r.provider
			if who == "" {
				who = "every engine"
			}
			note := strings.ReplaceAll(r.note, "|", "/")
			if note == "" {
				note = commonNotes[r.path[strings.LastIndexAny(r.path, ".]")+1:]]
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", r.path, r.kind, who, note)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestAnswersPage(t *testing.T) {
	page, err := os.ReadFile(filepath.FromSlash(answersPage))
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	i, j := strings.Index(s, answersBegin), strings.Index(s, answersEnd)
	if i < 0 || j < i {
		t.Fatalf("%s has no %q ... %q block", answersPage, answersBegin, answersEnd)
	}
	want := answersBegin + "\n\n" + answersText(t) + answersEnd
	if os.Getenv("KOMANDO_ANSWERS_UPDATE") != "" {
		if err := os.WriteFile(filepath.FromSlash(answersPage), []byte(s[:i]+want+s[j+len(answersEnd):]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got := s[i : j+len(answersEnd)]; got != want {
		t.Errorf("%s is out of date: an answer field was added, renamed or removed, or a comment of one changed; write it again with KOMANDO_ANSWERS_UPDATE=1 go test ./internal/cli -run '^TestAnswersPage$' and read the diff", answersPage)
	}
}

var _ = queuex.Info{}

// pageSection is the text of the "## heading" section of the page.
func pageSection(t *testing.T, page, heading string) string {
	t.Helper()
	i := strings.Index(page, "\n## "+heading+"\n")
	if i < 0 {
		t.Fatalf("%s has no section %q", answersPage, heading)
	}
	rest := page[i+4:]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// The answers that are not made from a type (a map, or a field of meta) are
// pinned by their recorded shapes (testdata/shapes.json): the page names every
// field a recorded answer has, so a field the command adds must be written
// about before the shape file can be updated.
func TestAnswersPageNamesTheRecordedFields(t *testing.T) {
	pageBytes, err := os.ReadFile(filepath.FromSlash(answersPage))
	if err != nil {
		t.Fatal(err)
	}
	page := string(pageBytes)
	raw, err := os.ReadFile(filepath.Join("testdata", "shapes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var shapes map[string]struct {
		Data map[string]any `json:"data"`
		Meta map[string]any `json:"meta"`
	}
	if err := json.Unmarshal(raw, &shapes); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ key, section string }{
		{"database postgres backup pg --to shape-backup.sql.gz --dry-run", "Backup and restore"},
		{"database postgres restore pg --from shape-restore.sql --dry-run", "Backup and restore"},
		{"database postgres user add pg shape_user --credential pg-pass --dry-run", "`komando database KIND user add` and `komando database KIND user edit`"},
		{"database postgres user edit pg shape_user --credential pg-pass --dry-run", "`komando database KIND user add` and `komando database KIND user edit`"},
	} {
		sh, ok := shapes[c.key]
		if !ok {
			t.Errorf("shapes.json has no %q", c.key)
			continue
		}
		text := pageSection(t, page, c.section)
		if c.section == "Backup and restore" {
			text += generatedSection(page, "komando database KIND backup CONN")
		}
		for field := range sh.Data {
			if !strings.Contains(text, "`"+field+"`") {
				t.Errorf("%s: the page does not name the data field %q (section %q)", c.key, field, c.section)
			}
		}
		dry := pageSection(t, page, "A dry run's answer")
		for field := range sh.Meta {
			switch field {
			case "contract", "version", "duration_ms":
				continue // every answer has them (Read a result)
			}
			if !strings.Contains(dry, "`meta."+field+"`") {
				t.Errorf("%s: the page does not name meta.%s in \"A dry run's answer\"", c.key, field)
			}
		}
	}
}

// generatedSection is the generated table whose heading starts with heading.
func generatedSection(page, heading string) string {
	i := strings.Index(page, "### `"+heading)
	if i < 0 {
		return ""
	}
	rest := page[i:]
	if j := strings.Index(rest[4:], "\n### "); j >= 0 {
		rest = rest[:j+4]
	}
	return rest
}
