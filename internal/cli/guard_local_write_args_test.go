package cli

import (
	"fmt"
	"testing"
)

// The archive tar writes and the folder it extracts into: options bundled
// (xf), in clusters (-xf), long, with their values in turn, and a value
// glued into a cluster, which the guard does not read (-2).
func TestGuardLocalWriteTarArgs(t *testing.T) {
	for _, c := range []struct {
		rule        string
		args        []string
		files, dirs string
	}{
		{"x extracts into the working folder", []string{"xf", "a.tar"}, "[]", "[-1]"},
		{"-C names the folder", []string{"-xf", "a.tar", "-C", "/d"}, "[]", "[3]"},
		{"bundled letters take their values in turn", []string{"xfC", "a.tar", "/d"}, "[]", "[2]"},
		{"a folder value past the end", []string{"xfC", "a.tar"}, "[]", "[-1]"},
		{"a value glued in a cluster stops the letters", []string{"-xfC", "a.tar"}, "[]", "[-1]"},
		{"a glued archive is not read", []string{"-cfa.tar", "/x"}, "[-2]", "[]"},
		{"c writes the archive", []string{"cf", "a.tar", "x"}, "[1]", "[]"},
		{"f is the archive, C the folder", []string{"-c", "-f", "a.tar", "-C", "/d", "x"}, "[2]", "[]"},
		{"- is no archive file", []string{"cf", "-", "x"}, "[]", "[]"},
		{"a value is not read as options", []string{"-c", "--file", "-x"}, "[2]", "[]"},
		{"--file VALUE", []string{"-c", "--file", "a.tar"}, "[2]", "[]"},
		{"--file=VALUE", []string{"-c", "--file=a.tar"}, "[1]", "[]"},
		{"--directory VALUE", []string{"-x", "--directory", "/d"}, "[]", "[2]"},
		{"--create --file", []string{"--create", "--file", "a.tar"}, "[2]", "[]"},
	} {
		f, d := tarWrites(c.args)
		if got := fmt.Sprint(f, d); got != c.files+" "+c.dirs {
			t.Errorf("%s: tarWrites(%q) = %s, want %s %s", c.rule, c.args, got, c.files, c.dirs)
		}
	}
}

// What git writes outside .git: the -C folder or --work-tree of a command
// that changes files, --git-dir of any command that is not only a reader,
// the folder clone makes, the paths of worktree add, the files of config
// --file and bundle create.
func TestGuardLocalWriteGitArgs(t *testing.T) {
	for _, c := range []struct {
		rule        string
		args        []string
		files, dirs string
	}{
		{"-C of a command that changes files", []string{"-C", "/r", "checkout", "."}, "[]", "[-1]"},
		{"two -C give one folder", []string{"-C", "/a", "-C", "b", "checkout", "."}, "[]", "[-1]"},
		{"--git-dir of commit", []string{"--git-dir", "/g", "commit"}, "[]", "[1]"},
		{"--work-tree of commit", []string{"--work-tree", "/w", "commit"}, "[]", "[]"},
		{"--work-tree of checkout", []string{"--work-tree", "/w", "checkout"}, "[]", "[1]"},
		{"clone URL makes a folder the line does not name", []string{"clone", "https://example.invalid/r"}, "[]", "[]"},
		{"clone URL DIR", []string{"clone", "https://example.invalid/r", "/d"}, "[]", "[2]"},
		{"clone's option values are no folder", []string{"clone", "-b", "main", "https://example.invalid/r", "/d"}, "[]", "[4]"},
		{"worktree add PATH COMMIT", []string{"worktree", "add", "/p", "main"}, "[]", "[2]"},
		{"worktree move OLD NEW", []string{"worktree", "move", "/a", "/b"}, "[]", "[2 3]"},
		{"config --file=PATH", []string{"config", "--file=/c", "a.b", "x"}, "[1]", "[]"},
		{"config -f PATH", []string{"config", "-f", "/c", "a.b", "x"}, "[2]", "[]"},
		{"bundle create FILE", []string{"bundle", "create", "/b", "main"}, "[2]", "[]"},
		{"bundle verify FILE writes nothing", []string{"bundle", "verify", "/b"}, "[]", "[]"},
	} {
		f, d := gitWrites(c.args)
		if got := fmt.Sprint(f, d); got != c.files+" "+c.dirs {
			t.Errorf("%s: gitWrites(%q) = %s, want %s %s", c.rule, c.args, got, c.files, c.dirs)
		}
	}
}

// The files perl -i and ruby -i edit: the arguments after the script, the
// value letters of each language skipping their value.
func TestGuardLocalWriteInPlaceArgs(t *testing.T) {
	for _, c := range []struct {
		rule, base string
		args       []string
		want       string
	}{
		{"perl -e SCRIPT FILES", "perl", []string{"-i", "-pe", "s/a/b/", "f1", "f2"}, "[3 4]"},
		{"perl -eSCRIPT glued", "perl", []string{"-i", "-eprint", "f"}, "[2]"},
		{"perl -M MODULE takes the next word", "perl", []string{"-i", "-M", "Mod", "s.pl", "f"}, "[4]"},
		{"perl -MMODULE glued", "perl", []string{"-i", "-MMod", "s.pl", "f"}, "[3]"},
		{"ruby -r LIB takes the next word", "ruby", []string{"-i", "-r", "lib", "s.rb", "f"}, "[4]"},
		{"no -i edits nothing", "perl", []string{"-pe", "x", "f"}, "[]"},
	} {
		if got := fmt.Sprint(inPlaceFiles(c.base, c.args)); got != c.want {
			t.Errorf("%s: inPlaceFiles(%s, %q) = %s, want %s", c.rule, c.base, c.args, got, c.want)
		}
	}
}

// cpio's folder: -D DIR, or the last operand of -p.
func TestGuardLocalWriteCpioArgs(t *testing.T) {
	for _, c := range []struct {
		rule string
		args []string
		want string
	}{
		{"-i -D DIR", []string{"-i", "-D", "/d"}, "[2]"},
		{"-D without a value", []string{"-i", "-D"}, "[-1]"},
		{"-p DIR", []string{"-p", "/d"}, "[1]"},
		{"-p alone", []string{"-p"}, "[-1]"},
		{"-p with an option last", []string{"-p", "-v"}, "[-1]"},
	} {
		_, d := partWrites("cpio", c.args)
		if got := fmt.Sprint(d); got != c.want {
			t.Errorf("%s: partWrites(cpio, %q) = %s, want %s", c.rule, c.args, got, c.want)
		}
	}
}
