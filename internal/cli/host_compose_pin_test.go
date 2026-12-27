package cli

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// C121: docker runs the compose or stack file komando rated, not what the
// server's file holds a moment later.
func TestComposeFilesRatedReturnsWhatWasRated(t *testing.T) {
	files := map[string]string{
		"/a/compose.yml":          "services:\n  web:\n    image: nginx\n",
		"/a/compose.override.yml": "services:\n  web:\n    ports: [\"80:80\"]\n",
		"/s/stack.yml":            "services:\n  api:\n    image: api\n",
	}
	read := func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
	why, got := composeFilesRated(read, [][]string{composeDefaultNames("/a")})
	want := []ratedFile{{"/a/compose.yml", []byte(files["/a/compose.yml"])}, {"/a/compose.override.yml", []byte(files["/a/compose.override.yml"])}}
	if why != "" || !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults: %q %v", why, got)
	}
	why, got = composeFilesRated(read, [][]string{{"/s/stack.yml"}})
	if why != "" || len(got) != 1 || got[0].path != "/s/stack.yml" {
		t.Fatalf("stack: %q %v", why, got)
	}
}

// The first rated file goes on standard input; each further one is a copy
// komando wrote to a folder of its own on the server. Docker reads no
// file a writer of the server's folder can change after the rating.
func TestPinnedDockerLine(t *testing.T) {
	q := func(s string) string { return quoteAll(strings.Fields(s)) }
	env := "env -u COMPOSE_FILE -u COMPOSE_PATH_SEPARATOR docker "
	one := []ratedFile{{"/srv/app/stack.yml", []byte("A")}}
	two := []ratedFile{{"/a/compose.yml", []byte("x")}, {"/a/compose.override.yml", []byte("y")}}
	cases := []struct {
		args   string
		files  []ratedFile
		copies []string
		line   string
		stdin  string
	}{
		{"stack deploy -c /srv/app/stack.yml app", one, nil, "cd '/srv/app' && " + env + q("stack deploy -c - app"), "A"},
		{"stack deploy --compose-file=/srv/app/stack.yml --prune app", one, nil, "cd '/srv/app' && " + env + q("stack deploy -c - --prune app"), "A"},
		{"stack deploy -c /s/a.yml -c /s/b.yml app", []ratedFile{{"/s/a.yml", []byte("A")}, {"/s/b.yml", []byte("B")}}, []string{"/h/.k/1"}, "cd '/s' && " + env + q("stack deploy -c - -c /h/.k/1 app"), "A"},
		{"compose up -d", []ratedFile{{"compose.yaml", []byte("B")}}, nil, env + q("compose --project-directory . -f - up -d"), "B"},
		{"compose --project-directory /p -p x up -d", []ratedFile{{"/p/compose.yml", []byte("C")}}, nil, env + q("compose -p x --project-directory /p -f - up -d"), "C"},
		{"compose -f /q/c.yml --env-file e up", []ratedFile{{"/q/c.yml", []byte("D")}}, nil, env + q("compose --env-file e --project-directory /q -f - up"), "D"},
		{"compose --project-directory /a up", two, []string{"/h/.k/1"}, env + q("compose --project-directory /a -f - -f /h/.k/1 up"), "x"},
		{"ps", nil, nil, "docker " + q("ps"), ""},
	}
	for _, c := range cases {
		line, stdin := pinnedDockerLine(strings.Fields(c.args), c.files, c.copies)
		if line != c.line || string(stdin) != c.stdin {
			t.Errorf("%s:\n got %q %q\nwant %q %q", c.args, line, stdin, c.line, c.stdin)
		}
	}
}

// The pinned line passes the guard: its compose files were rated before
// it was built, and "-" is the rated bytes, not input komando cannot
// check. Any other line with -f - still counts as one komando cannot check.
func TestGuardPassesThePinnedComposeLine(t *testing.T) {
	t.Cleanup(func() { tcl.pinnedCompose = "" })
	st := &store.State{Hosts: map[string]*store.Host{"mgr": {Name: "mgr", Address: "127.0.0.1", Port: 1}}}
	hosts := []*store.Host{st.Hosts["mgr"]}
	line := ""
	// the plain working paths: one stack file, one compose file, a compose file and its override
	for _, c := range []struct {
		args   string
		files  []ratedFile
		copies []string
	}{
		{"stack deploy -c /srv/app/stack.yml app", []ratedFile{{"/srv/app/stack.yml", []byte("A")}}, nil},
		{"compose up -d", []ratedFile{{"compose.yml", []byte("B")}}, nil},
		{"compose up -d", []ratedFile{{"compose.yml", []byte("B")}, {"compose.override.yml", []byte("C")}}, []string{"/home/u/.komando-compose-1/1"}},
	} {
		line, _ = pinnedDockerLine(strings.Fields(c.args), c.files, c.copies)
		tcl.pinnedCompose = line
		if err := Guard(tcl, st, hosts, line, true); err != nil {
			t.Errorf("%s (%d files): the pinned line is stopped: %v", c.args, len(c.files), err)
		}
	}
	if why := execComposeReason(tcl, st, hosts, line+" "); why == "" {
		t.Error("a line other than the pinned one reads -c - as checked")
	}
}
