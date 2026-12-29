package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// On Windows a path that starts at the root but names no drive is on the
// drive of the working folder, as the agent's file tools and Windows read
// it, and on home's drive when the working folder names none. Go reads such
// a path as relative, and the guard joined it to the working folder. Each
// spelling goes through msysDrive first, as guardPathOn does.
func TestRootedPathIsOnTheWorkingFolderDrive(t *testing.T) {
	const cwd, home = `D:\proj`, `C:\Users\me`
	for _, c := range []struct{ p, cwd, home, want string }{
		{"/tmp/x", cwd, home, "D:/tmp/x"},
		{`\x`, cwd, home, `D:\x`},
		{"/", cwd, home, "D:/"},
		{"/x", cwd, home, "X:/"}, // one letter: a drive in Git Bash
		{`\kh\state.json`, cwd, home, `D:\kh\state.json`},
		{"/Users/me/.komando/state.json", `C:\proj`, home, "C:/Users/me/.komando/state.json"},
		{"C:tmp", cwd, home, "C:tmp"},
		{`C:\x`, cwd, home, `C:\x`},
		{"D:/x", `C:\proj`, home, "D:/x"},
		{"/c/x", cwd, home, "C:/x"},
		{"/cygdrive/c/x", cwd, home, "C:/x"},
		{`\\server\share`, cwd, home, `\\server\share`},
		{"//host/x", cwd, home, "//host/x"},
		{`/\host`, cwd, home, `/\host`},
		{`\/host`, cwd, home, `\/host`},
		{`\\?\C:\x`, cwd, home, `\\?\C:\x`},
		{`\\.\pipe\x`, cwd, home, `\\.\pipe\x`},
		{"///x", cwd, home, "///x"},
		{"tmp/x", cwd, home, "tmp/x"},
		{"", cwd, home, ""},
		// the working folder names no drive: home's
		{"/tmp/x", "", home, "C:/tmp/x"},
		{"/tmp/x", lostDir, home, "C:/tmp/x"},
		{"/tmp/x", `\\server\share\proj`, home, "C:/tmp/x"},
		{"/tmp/x", `d:\proj`, home, "d:/tmp/x"},
		{"/tmp/x", `1:\proj`, home, "C:/tmp/x"},
		// neither names one
		{"/tmp/x", "", `\\server\share\me`, "/tmp/x"},
		{"/tmp", "/home/me/proj", "/home/me", "/tmp"},
	} {
		if got := onDrive(msysDrive(c.p), c.cwd, c.home); got != c.want {
			t.Errorf("onDrive(msysDrive(%q), %q, %q) = %q, want %q", c.p, c.cwd, c.home, got, c.want)
		}
	}
}

// A text handed to a shell (a pipe, a here-string) after a cd runs in the
// folder the cd led to: a relative name in it is read there, as for bash
// -c. The same lines in a project folder go through.
func TestGuardHookShellTextAfterCd(t *testing.T) {
	home := placeHome(t)
	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	checkLineSets(t, home, work, []string{
		"cd ~/.ssh && echo 'cat id_x' | sh",
		"cd ~/.ssh && printf 'cat id_x' | bash",
		"cd ~/.ssh; echo 'cat id_x' | sh",
		"cd ~/.ssh && echo 'cat id_x' | xargs -0 sh -c",
		"cd ~/.komando && echo 'cat x' | zsh",
		"cd ~/.ssh && sh <<< 'cat id_x'",
		"cd ~/.ssh && bash -c 'cat id_x'",
	}, []string{
		"cd sub && echo 'ls' | sh",
		"cd sub && printf 'cat notes.txt' | bash",
		"cd " + work + " && sh <<< 'cat notes.txt'",
		"echo 'echo hi' | sh",
	})
}

// zsh reads a ( ) group at the start of a word as a glob ((a|b)/x), where
// bash refuses the line: such a word after the program's word is refused
// as a glob group. A subshell, a process substitution, an array and a case
// pattern go through.
func TestGuardHookZshGroupWords(t *testing.T) {
	home := placeHome(t)
	checkLineSets(t, home, t.TempDir(), []string{
		"cat (x|" + filepath.Join(home, ".ssh") + ")/id_x",
		"cat (a|b)/../.ssh/id_x",
		"cd ~ && cat (a|b)/../.ssh/id_x",
		"cat ~/(a|b)/../.ssh/id_x",
		"head -n 1 (a|.ssh)/id_x",
		"cat x > (a|b)",
	}, []string{
		"(cd sub && ls)",
		"ls; (echo a; echo b)",
		"diff <(echo a) <(echo b)",
		"a=(x y); echo $a",
		"case x in (a|b) echo y;; esac",
		"if (true) then echo y; fi",
		"[[ ( -n x ) ]] && echo y",
		"echo $(echo a)",
		"f() { echo a; }; f",
		"f () { :; }; f",
	})
}
