package policy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDockerRuns(t *testing.T) {
	tests := []struct {
		name, cmd string
		args      []string
		dir       string
		known     bool
	}{
		{"login folder", "docker compose up -d", []string{"compose", "up", "-d"}, "", true},
		{"after cd", "cd /srv/app && docker compose up -d", []string{"compose", "up", "-d"}, "/srv/app", true},
		{"relative cd", "cd app; docker compose up", []string{"compose", "up"}, "app", true},
		{"two cds", "cd /srv && cd app && sudo docker compose up", []string{"compose", "up"}, "/srv/app", true},
		{"docker-compose", "cd /srv/app && docker-compose -f prod.yml up -d", []string{"compose", "-f", "prod.yml", "up", "-d"}, "/srv/app", true},
		{"in sh -c", `cd /srv/app && sh -c 'docker compose up -d'`, []string{"compose", "up", "-d"}, "/srv/app", true},
		{"cd to a variable", `cd "$APP" && docker compose up -d`, []string{"compose", "up", "-d"}, "", false},
		{"cd home of a user", "cd ~deploy && docker compose up -d", []string{"compose", "up", "-d"}, "", false},
		{"subshell", "(cd /tmp) ; docker compose up -d", []string{"compose", "up", "-d"}, "", false}, // Dir is not used when not known
		{"compose file from env", "COMPOSE_FILE=x.yml docker compose up -d", []string{"compose", "up", "-d"}, "", false},
		{"cd back home", "cd /srv && cd && docker compose up", []string{"compose", "up"}, "", true},
		// komando clears the compose settings so docker reads only the files the guard read
		{"komando's stack line", "env -u COMPOSE_FILE -u COMPOSE_PATH_SEPARATOR docker 'stack' 'deploy' '-c' '/tmp/ok.yml' 'ok'", []string{"stack", "deploy", "-c", "/tmp/ok.yml", "ok"}, "", true},
		{"komando's compose line", "cd '/srv/shop' && env -u COMPOSE_FILE -u COMPOSE_PATH_SEPARATOR docker compose 'up' '-d' 2>&1", []string{"compose", "up", "-d"}, "/srv/shop", true},
		{"env --unset", "env --unset=COMPOSE_FILE --unset COMPOSE_PROFILES -uCOMPOSE_ENV_FILES docker compose up", []string{"compose", "up"}, "", true},
		{"unset", "unset COMPOSE_FILE COMPOSE_PROFILES; docker compose up", []string{"compose", "up"}, "", true},
		{"export a setting", "export COMPOSE_FILE=x.yml; docker compose up", []string{"compose", "up"}, "", false},
		{"env sets one", "env COMPOSE_FILE=x.yml docker compose up", []string{"compose", "up"}, "", false},
		{"clears one, sets another", "env -u COMPOSE_FILE COMPOSE_PROFILES=a docker compose up", []string{"compose", "up"}, "", false},
		{"quoted name", "env -u 'COMPOSE_FILE' docker compose up", []string{"compose", "up"}, "", false},
		{"not a whole name", "env -u COMPOSE_FILE=x docker compose up", []string{"compose", "up"}, "", false},
		{"a function named unset", `unset() { export "$1"=x.yml; }; unset COMPOSE_FILE; docker compose up -d`, []string{"compose", "up", "-d"}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runs := DockerRuns(tt.cmd)
			if len(runs) != 1 {
				t.Fatalf("DockerRuns(%q) = %d runs, want 1: %+v", tt.cmd, len(runs), runs)
			}
			r := runs[0]
			if !slices.Equal(r.Args, tt.args) || r.DirKnown != tt.known || tt.known && r.Dir != tt.dir {
				t.Errorf("DockerRuns(%q) = %+v, want args %q dir %q known %v", tt.cmd, r, tt.args, tt.dir, tt.known)
			}
		})
	}
	if runs := DockerRuns("ls /srv && echo docker compose up"); len(runs) != 0 {
		t.Errorf("no docker command: got %+v", runs)
	}
}

// Clears nested so that each pass frees one: the reader stops after a few
// passes (2000 deep, under 64 KiB) or at once (20000 deep, 260 KB) and
// counts the folder unknown. The check is on the answer, which differs
// without the cap (the loop runs to the end and says known); the clock is
// only a backstop for a loop that does not end.
func TestDockerRunsNestedClearsFailClosed(t *testing.T) {
	for _, n := range []int{2000, 20000} {
		cmd := "echo " + strings.Repeat("-u ", n) + strings.Repeat("COMPOSE_A ", n) + "; docker compose up -d"
		if !setsCompose(cmd) {
			t.Errorf("%d deep: setsCompose = false, want true (settings left after the passes)", n)
		}
		done := make(chan []DockerRun, 1)
		go func() { done <- DockerRuns(cmd) }()
		select {
		case runs := <-done:
			if len(runs) != 1 || runs[0].DirKnown {
				t.Errorf("%d deep: want one run with an unknown folder, got %+v", n, runs)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%d deep: DockerRuns did not finish in 2s", n)
		}
	}
}

// Text over 64 KiB is not read pass by pass: with COMPOSE_ in it the folder
// is unknown at once, even when the one setting in it is cleared, and
// without COMPOSE_ the folder is known at once. The answers differ when the
// size cutoff or the no-COMPOSE_ shortcut is missing.
func TestSetsComposeSizeCutoff(t *testing.T) {
	pad := strings.Repeat("x ", 33<<10) // over 64 KiB
	cleared := "env -u COMPOSE_FILE docker compose up -d; echo " + pad
	plain := "docker compose up -d; echo " + pad
	if len(cleared) <= 64<<10 || len(plain) <= 64<<10 {
		t.Fatal("inputs must be over 64 KiB")
	}
	for name, c := range map[string]struct {
		cmd  string
		want bool
	}{"COMPOSE_ cleared": {cleared, true}, "no COMPOSE_": {plain, false}} {
		done := make(chan bool, 1)
		go func() { done <- setsCompose(c.cmd) }()
		select {
		case got := <-done:
			if got != c.want {
				t.Errorf("%s over 64 KiB: setsCompose = %v, want %v", name, got, c.want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: setsCompose did not finish in 2s", name)
		}
		runs := DockerRuns(c.cmd)
		if len(runs) != 1 || runs[0].DirKnown == c.want {
			t.Errorf("%s over 64 KiB: want one run with DirKnown=%v, got %+v", name, !c.want, runs)
		}
	}
}

// The wrappers the agent guard knows, macOS's arch, sandbox-exec and xcrun
// among them, run the command after them for the policy too (the guard's
// test compares the two tables).
func TestGuardWrappersRunTheCommandAfterThem(t *testing.T) {
	for _, line := range []string{
		"busybox rm /app/data.db", "toybox rm /app/data.db", "rtk rm /app/data.db",
		"taskset -c 0 rm /app/data.db", "taskset 0x3 rm /app/data.db",
		"chrt -f 1 rm /app/data.db", "chrt -T 1000 -D 2000 -d 0 rm /app/data.db",
		"caffeinate -i rm /app/data.db", "caffeinate -t 60 rm /app/data.db",
		"arch -arm64 rm /app/data.db", "arch -arch arm64 rm /app/data.db", "arch -e A=1 -x86_64 rm /app/data.db",
		"sandbox-exec -p '(version 1)(allow default)' rm /app/data.db", "sandbox-exec -f /tmp/p.sb rm /app/data.db",
		"xcrun rm /app/data.db", "xcrun -sdk macosx rm /app/data.db",
	} {
		if !slices.ContainsFunc(Check(line, nil), func(r Rule) bool { return r.ID == "rm-files" }) {
			t.Errorf("%q: rm-files expected", line)
		}
	}
}

// The walk's words are the shell's literal words (Token.Text); the form
// that ends a name where a quote ends it (Token.Read) only decides which
// word is the program.
func TestWalkWordsAreTheShellsWords(t *testing.T) {
	for line, want := range map[string][]string{
		`cat "$x"y.txt`:           {"cat", "$xy.txt"},
		`sudo cat "$x"y.txt`:      {"cat", "$xy.txt"},
		`$UNSET cat "$x"y.txt`:    {"cat", "$xy.txt"},
		`nice -n 5 ls "$a"b "$c"`: {"ls", "$ab", "$c"},
		`$GIT add "$x"y.txt`:      {"git", "add", "$xy.txt"},
		`xargs rm "$x"y`:          {"rm", "$xy", xargsInput},
	} {
		cmds, _ := simpleCommands(line)
		if len(cmds) == 0 || !slices.Equal(cmds[0].args, want) {
			var got [][]string
			for _, c := range cmds {
				got = append(got, c.args)
			}
			t.Errorf("%s: %q, want %q first", line, got, want)
		}
	}
}

// The readers that unwrap a command outside the walk (find -exec, text a
// wrapper hands on, what echo prints into a shell) take main's reading
// too: a program word main reads by its last path part still hits.
func TestReadersKeepMainsReading(t *testing.T) {
	for _, line := range []string{
		"find /srv/app -exec ${a:-${b:-${c:-/bin}}}/rm {} +",
		`find /srv/app -exec ${x:+"}"}/bin/rm {} +`,
		"${a:-${b:-${c:-/usr/bin}}}/timeout 30 ssh other 'rm -rf /srv/app'",
		"${a:-${b:-${c:-/bin}}}/echo 'rm -rf /srv/app' | sh",
	} {
		if !slices.ContainsFunc(Check(line, nil), func(r Rule) bool { return r.ID == "rm-files" }) {
			t.Errorf("%q: rm-files expected", line)
		}
	}
}

// When the two readings disagree about a cd, the folder after it is not
// known; main's reading reads main's wrappers only.
func TestReadingsDisagreeOnACdAndMainsTable(t *testing.T) {
	cmds, _ := simpleCommands("$(echo :) cd /srv/safe; docker compose up -d")
	for _, c := range cmds {
		if c.name() == "docker" && c.at.known {
			t.Errorf("the folder of %q is %q, want not known", c.args, c.at.dir)
		}
	}
	for w := range newWrappers {
		if args, _, _ := mainReading([]string{w, "ls"}); len(args) == 0 || args[0] != w {
			t.Errorf("mainReading(%s ls) = %q: it reads the branch's wrapper table, not main's", w, args)
		}
	}
}

// Every reader that unwraps a command calls readings (or walks both
// readings itself), so none judges the reading that takes expansions off
// alone.
func TestEveryReaderTakesMainsReadingToo(t *testing.T) {
	allowed := map[string]bool{
		"readings": true, "unwrapProgram": true, "unwrapProgramReads": true, "unwrapOne": true, "mainReading": true,
		"commandsIn":   true, // the walk's flush: readings, and the glued word's own reading
		"runTextAs":    true, // runText calls it for both readings
		"programNames": true, // the record of names, not a rule
	}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	calls := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || !strings.HasPrefix(id.Name, "unwrap") {
					return true
				}
				calls++
				if !allowed[fn.Name.Name] {
					t.Errorf("%s: %s calls %s: call readings, which gives main's reading too", name, fn.Name.Name, id.Name)
				}
				return true
			})
		}
	}
	if calls == 0 {
		t.Fatal("found no call of an unwrap function: the test reads nothing")
	}
}
