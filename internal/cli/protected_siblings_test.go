package cli

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// addProtectedPostgres adds n postgres entries on one server, each with
// its own protected mark: pg1 ... pgN, one database each.
func addProtectedPostgres(t *testing.T, n int) []string {
	t.Helper()
	var names []string
	for i := 1; i <= n; i++ {
		name := "pg" + strconv.Itoa(i)
		mustRun(t, "database", "postgres", "add", name, fmt.Sprintf("postgres://app@10.0.0.7:5432/db%d", i), "--protected")
		names = append(names, name)
	}
	return names
}

// ownMarks is the protected mark each named conn has in the store.
func ownMarks(t *testing.T, names ...string) map[string]bool {
	t.Helper()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	closeStoreAtEnd(t)
	m := map[string]bool{}
	for _, n := range names {
		m[n] = st.Conns[n].Protected
	}
	return m
}

// An edit that turns protection off takes the entry's own mark off, also
// when other entries of the same resource are protected: before, it copied
// a sibling's mark back, answered "nothing to change", and every sibling
// did the same, so no entry of a shared server could be unprotected. The
// entry stays protected through the siblings, and the edit says so and
// names the one command that clears them all. Two entries, then seven;
// --protected=false and --unset protected alike.
func TestEditUnprotectsEntryOfSharedResource(t *testing.T) {
	for _, n := range []int{2, 7} {
		for _, off := range [][]string{{"--protected=false"}, {"--unset", "protected"}} {
			t.Run(fmt.Sprintf("%d %s", n, strings.Join(off, " ")), func(t *testing.T) {
				invHome(t)
				noAgent(t)
				names := addProtectedPostgres(t, n)
				d := mustRun(t, append([]string{"database", "postgres", "edit", "pg1", "--yes"}, off...)...)
				if d["changed"] != true || d["protected"] == true {
					t.Fatalf("edit pg1: changed %v, protected %v, want true and false: %v", d["changed"], d["protected"], d)
				}
				w := fmt.Sprint(d["warnings"])
				still := "pg1 is still protected through pg2"
				all := "komando database postgres edit " + strings.Join(names, " ") + " --protected=false"
				if !strings.Contains(w, still) || !strings.Contains(w, all) {
					t.Errorf("warnings %s, want %q and %q", w, still, all)
				}
				if strings.Contains(w, "so it is protected too") {
					t.Errorf("warnings %s still say the mark was copied", w)
				}
				// one by one, each edit counts: after the last one none is protected
				for _, name := range names[1:] {
					mustRun(t, append([]string{"database", "postgres", "edit", name, "--yes"}, off...)...)
				}
				for name, p := range ownMarks(t, names...) {
					if p {
						t.Errorf("%s is still marked protected after every entry's edit", name)
					}
				}
				st, err := loadState()
				if err != nil {
					t.Fatal(err)
				}
				if protectedConn(st, st.Conns["pg1"]) {
					t.Error("the guard still finds pg1 protected")
				}
			})
		}
	}
}

// The edit of an entry whose own mark is already off, while a sibling is
// protected, changes nothing and says why it is still protected.
func TestEditInheritedProtectionIsReported(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "database", "postgres", "add", "main", "postgres://app@10.0.0.7:5432/app", "--protected")
	mustRun(t, "database", "postgres", "add", "report", "postgres://app@10.0.0.7:5432/report", "--protected")
	mustRun(t, "database", "postgres", "edit", "report", "--protected=false", "--yes")
	d := mustRun(t, "database", "postgres", "edit", "report", "--protected=false", "--yes")
	if d["changed"] != false || d["protected"] == true {
		t.Errorf("second edit: changed %v, protected %v, want false and false", d["changed"], d["protected"])
	}
	if w := fmt.Sprint(d["warnings"]); !strings.Contains(w, "report is still protected through main") {
		t.Errorf("warnings %s do not name main", w)
	}
	// an edit that leaves protection alone keeps today's rule: it does not
	// copy the sibling's mark back onto an entry whose mark a person took off
	d = mustRun(t, "database", "postgres", "edit", "report", "--notes", "monthly")
	if d["protected"] == true {
		t.Errorf("--notes edit set the mark again: %v", d)
	}
}

// One edit of every entry of a resource clears them all, behind one yes,
// as strictly as one entry: an agent without the person's yes changes none.
func TestEditUnprotectsEverySiblingInOneChange(t *testing.T) {
	invHome(t)
	noAgent(t)
	names := addProtectedPostgres(t, 7)
	n := asAgent(t, false, true)
	args := append(append([]string{"database", "postgres", "edit"}, names...), "--protected=false")
	if e := wantCode(t, "PROTECTED_TARGET", append(args, "--yes")...); e.Exit != 6 {
		t.Errorf("exit %d, want 6", e.Exit)
	}
	for name, p := range ownMarks(t, names...) {
		if !p {
			t.Errorf("a denied edit took the mark off %s", name)
		}
	}
	if *n != 1 {
		t.Errorf("%d windows for one edit of seven entries, want 1", *n)
	}
	n = asAgent(t, true, true)
	d := mustRun(t, append(args, "--yes")...)
	if *n != 1 {
		t.Errorf("%d windows for one edit of seven entries, want 1", *n)
	}
	if got := fmt.Sprint(d["changed"]); got != fmt.Sprint(names) {
		t.Errorf("changed %s, want %v", got, names)
	}
	if w := fmt.Sprint(d["warnings"]); strings.Contains(w, "still protected") {
		t.Errorf("warnings %s: nothing is left protected", w)
	}
	for name, p := range ownMarks(t, names...) {
		if p {
			t.Errorf("%s is still protected after the edit of every sibling", name)
		}
	}
}

// Several entries in one edit take only the flags that are the same for
// every entry: where and how komando logs in stays one entry at a time.
func TestEditSeveralConnsRefusesLoginFlags(t *testing.T) {
	invHome(t)
	noAgent(t)
	addProtectedPostgres(t, 2)
	for _, f := range [][]string{{"--url", "postgres://app@10.0.0.8:5432/x"}, {"--via", "web1"}, {"--login", "ask"}, {"--option", "sslmode=disable"}, {"--unset", "via"}} {
		e := wantCode(t, "USAGE", append([]string{"database", "postgres", "edit", "pg1", "pg2", "--yes"}, f...)...)
		if !strings.Contains(e.Message, "one entry at a time") {
			t.Errorf("%v: message %q", f, e.Message)
		}
	}
	if d := mustRun(t, "database", "postgres", "edit", "pg1", "pg2", "--add-tag", "shared"); fmt.Sprint(d["changed"]) != "[pg1 pg2]" {
		t.Errorf("--add-tag on two: %v", d)
	}
}

// Servers follow the same rule: one server's edit takes its own mark off,
// and says which server it is still protected through.
func TestHostEditUnprotectsEntryOfSharedServer(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "a1", "u@10.0.0.7", "--protected")
	mustRun(t, "host", "ssh", "add", "a2", "v@10.0.0.7", "--protected")
	d := mustRun(t, "host", "ssh", "edit", "a1", "--protected=false", "--yes")
	if d["changed"] != true || d["protected"] == true {
		t.Fatalf("edit a1: %v", d)
	}
	w := fmt.Sprint(d["warnings"])
	if !strings.Contains(w, "a1 is still protected through a2, the same server") || !strings.Contains(w, "komando host ssh edit a1 a2 --protected=false") {
		t.Errorf("warnings %s", w)
	}
	mustRun(t, "host", "ssh", "edit", "a2", "--protected=false", "--yes")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	closeStoreAtEnd(t)
	if st.Hosts["a1"].Protected || st.Hosts["a2"].Protected || protectedHost(st, st.Hosts["a1"]) {
		t.Error("both edits ran, a server is still protected")
	}
}

// The warning names exactly what the guard counts: a twin written another
// way (localhost for 127.0.0.1) and a server behind a protected sftp conn,
// with an edit per kind; running what it names leaves nothing protected.
func TestStillProtectedNamesWhatTheGuardCounts(t *testing.T) {
	t.Run("same server by IP", func(t *testing.T) {
		invHome(t)
		noAgent(t)
		mustRun(t, "database", "postgres", "add", "db", "postgres://app@127.0.0.1:5432/app", "--protected")
		mustRun(t, "database", "postgres", "add", "db2", "postgres://app@localhost:5432/other", "--protected")
		w := fmt.Sprint(mustRun(t, "database", "postgres", "edit", "db2", "--protected=false", "--yes")["warnings"])
		if !strings.Contains(w, "db2 is still protected through db") || !strings.Contains(w, "`komando database postgres edit db2 db --protected=false`") {
			t.Fatalf("warnings %s", w)
		}
		mustRun(t, "database", "postgres", "edit", "db2", "db", "--protected=false", "--yes")
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		closeStoreAtEnd(t)
		if protectedConn(st, st.Conns["db"]) || protectedConn(st, st.Conns["db2"]) {
			t.Error("the named edit left an entry protected")
		}
	})
	t.Run("server and sftp conn", func(t *testing.T) {
		invHome(t)
		noAgent(t)
		mustRun(t, "host", "ssh", "add", "a1", "u@10.0.0.9", "--protected")
		mustRun(t, "storage", "sftp", "add", "files", "sftp://u@10.0.0.9/srv", "--protected")
		w := fmt.Sprint(mustRun(t, "host", "ssh", "edit", "a1", "--protected=false", "--yes")["warnings"])
		if !strings.Contains(w, "a1 is still protected through files") ||
			!strings.Contains(w, "`komando host ssh edit a1 --protected=false` and `komando storage sftp edit files --protected=false`") {
			t.Fatalf("server: warnings %s", w)
		}
		mustRun(t, "host", "ssh", "edit", "a1", "--protected", "--yes")
		w = fmt.Sprint(mustRun(t, "storage", "sftp", "edit", "files", "--protected=false", "--yes")["warnings"])
		if !strings.Contains(w, "files is still protected through a1") ||
			!strings.Contains(w, "`komando storage sftp edit files --protected=false` and `komando host ssh edit a1 --protected=false`") {
			t.Fatalf("sftp conn: warnings %s", w)
		}
		mustRun(t, "host", "ssh", "edit", "a1", "--protected=false", "--yes")
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		closeStoreAtEnd(t)
		if protectedHost(st, st.Hosts["a1"]) || protectedConn(st, st.Conns["files"]) {
			t.Error("both edits ran, something is still protected")
		}
	})
}

// An edit that moves an entry onto a protected server or resource gives it
// the mark, as add does for a new name.
func TestEditMovingOntoProtectedTakesTheMark(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "database", "postgres", "add", "pg1", "postgres://app@10.0.0.7:5432/app", "--protected")
	mustRun(t, "database", "postgres", "add", "pgx", "postgres://app@10.0.0.8:5432/app")
	d := mustRun(t, "database", "postgres", "edit", "pgx", "--url", "postgres://app@10.0.0.7:5432/x")
	if d["protected"] != true || !strings.Contains(fmt.Sprint(d["warnings"]), "as protected pg1") {
		t.Errorf("conn moved onto pg1's server: %v", d)
	}
	mustRun(t, "host", "ssh", "add", "a1", "u@10.0.0.7", "--protected")
	mustRun(t, "host", "ssh", "add", "a3", "u@10.0.0.8")
	d = mustRun(t, "host", "ssh", "edit", "a3", "--address", "10.0.0.7")
	if d["protected"] != true || !strings.Contains(fmt.Sprint(d["warnings"]), "as protected a1") {
		t.Errorf("server moved onto a1's address: %v", d)
	}
}

// An edit of several entries by selector: a group clears them all; a
// script without --yes, an unknown name, an entry of another kind or a
// failure on one entry changes none of them.
func TestEditSeveralConnsAllOrNothing(t *testing.T) {
	invHome(t)
	noAgent(t)
	names := addProtectedPostgres(t, 3)
	mustRun(t, append(append([]string{"database", "postgres", "edit"}, names...), "--add-group", "shared", "--yes")...)
	unchanged := func(why string) {
		t.Helper()
		for name, p := range ownMarks(t, names...) {
			if !p {
				t.Errorf("%s: %s lost its mark", why, name)
			}
		}
	}
	if e := wantCode(t, "PROTECTED_TARGET", "database", "postgres", "edit", "@shared", "--protected=false"); e.Exit != 6 {
		t.Errorf("script without --yes: exit %d", e.Exit)
	}
	unchanged("script without --yes")
	wantCode(t, "TARGET_NOT_FOUND", "database", "postgres", "edit", "pg1", "nope", "--protected=false", "--yes")
	unchanged("unknown name")
	err := store.Update(tcl.storeWrite(), func(s *store.State) error {
		s.Conns["pg2"].Via = "gone" // a step that is no longer in the list: checkConn refuses it
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, e := invRun(t, "database", "postgres", "edit", "pg1", "pg2", "--protected=false", "--yes"); e == nil || !strings.HasPrefix(e.Message, "pg2: ") {
		t.Errorf("failure on pg2: %+v", e)
	}
	unchanged("failure on the second entry")
	err = store.Update(tcl.storeWrite(), func(s *store.State) error {
		s.Conns["pg2"].Via = ""
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0", "--group", "shared")
	wantCode(t, "WRONG_KIND", "database", "postgres", "edit", "@shared", "--protected=false", "--yes")
	unchanged("selector with a cache")
	if e := wantCode(t, "USAGE", "database", "postgres", "edit", "@shared", "--via", "web1"); !strings.Contains(e.Hint, "komando database postgres edit NAME") {
		t.Errorf("usage hint %q does not name the command", e.Hint)
	}
	mustRun(t, "cache", "redis", "edit", "r1", "--rm-group", "shared")
	d := mustRun(t, "database", "postgres", "edit", "@shared", "--protected=false", "--yes")
	if fmt.Sprint(d["changed"]) != fmt.Sprint(names) {
		t.Errorf("@shared changed %v, want %v", d["changed"], names)
	}
	for name, p := range ownMarks(t, names...) {
		if p {
			t.Errorf("@shared left %s protected", name)
		}
	}
}
