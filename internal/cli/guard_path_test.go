package cli

import (
	"os"
	"path/filepath"
	"strings"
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

// A shell line that moves to another folder, or sets the variables a
// later write names, is followed: cd's options, CDPATH, a cd the guard
// cannot follow, assignments, export, name references and trap.
func TestGuardPathLines(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, d := range []string{".ssh", "proj"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	other := t.TempDir()
	t.Setenv("SAFE", "/tmp")
	t.Setenv("OLDPWD", "/tmp")
	t.Setenv("KOMANDO_HOME", filepath.Join(other, "kh"))
	many := func(f func(i int) string) string {
		var b []string
		for i := 0; i <= maxValues; i++ {
			b = append(b, f(i))
		}
		return strings.Join(b, "; ")
	}
	checkLines(t, home, home, []string{
		"cd -L ~/.claude && echo x > settings.json",   // cd's options are no folder
		"cd -- ~/.claude && echo x > settings.json",   // nor --
		"cd /tmp; cd; echo x > .claude/settings.json", // cd alone goes home
		"cd ~/.ss*; echo x > config",                  // a glob: the folder is not known
		`cd "$X"; cd sub; echo x > config`,            // a relative cd from a lost folder
		"CDPATH=$HOME; cd .ssh; echo x > config",      // CDPATH may send cd anywhere
		"CDPATH=$HOME; cd proj; echo x > config",      // CDPATH sends a plain name
		"CDPATH=$HOME; cd -P proj; echo x > config",   // after an option too
		`eval "$X"; echo x > "$SAFE"/config`,          // after eval no variable is known
		`echo x > "$OLDPWD"/config`,                   // the shell sets OLDPWD itself
		"D=$HOME/.ssh; echo x > ${D:?no}/out.txt",     // ${NAME:?WORD} is NAME
		many(func(i int) string { return "D=/tmp/a" + strings.Repeat("x", i) }) + "; echo x > $D/config", // past maxValues
		"A=/tmp; A+=x; echo x > $A/config",                         // NAME+= leaves NAME unknown
		"A=/tmp; A[0]=x; echo x > $A/config",                       // NAME[i]= as well
		"D=$(cat /tmp/f); echo x > $D/config",                      // a command output is not known
		"D=/tmp; declare -n R=D; R=$HOME/.ssh; echo x > $D/config", // a name reference
		"D=/tmp; local -n R=D; R=$HOME/.ssh; echo x > $D/config",   // local -n
		"export D=$HOME/.ssh; cd $D; echo x > out.txt",             // export sets D
		"export D; echo x > $D/config",                             // export NAME sets nothing
		"if true; then :; fi; echo x > $fi/config",                 // keywords set nothing
		"trap -- 'cat ~/.ssh/id_ed25519' EXIT",                     // trap's text after --
		"D=/tmp; trap -- 'D=$HOME/.ssh' INT; echo x > $D/config",   // a trap may run any time
	}, true)
	checkLines(t, home, home, []string{
		"cd /tmp && echo x > authorized_keys",
		"cd /tmp/*; echo x > out.txt",
		"CDPATH=$HOME; cd ./proj; echo x > config", // ./ is not looked up in CDPATH
		"cd proj; echo x > config",
		`echo x > "$SAFE"/config`,            // an environment value is known
		`echo x > "$KOMANDO_HOME"/../.ssh/x`, // KOMANDO_HOME from the environment
		"D=/tmp; echo x > ${D:?no}/config",
		many(func(int) string { return "D=/tmp" }) + "; echo x > $D/config", // one value, set many times
		"A=/tmp B=$(cat /tmp/f); echo x > $A/config",                        // only the last word ends at the output
		"D=/tmp; export X=1; echo x > $D/config",
		"export D=/tmp; echo x > $D/config",
		"D=/tmp; trap -- 'echo bye' EXIT; echo x > $D/config", // an EXIT trap runs after the line
		"D=/tmp; trap -p INT; echo x > $D/config",
		"D=/tmp; trap - INT; echo x > $D/config",
	}, false)
	t.Setenv("CDPATH", home)
	checkLines(t, home, home, []string{"cd proj; echo x > config"}, true)
}

// The script trap runs: after --, none for -p, -l or - SIGNAL, none
// without a signal.
func TestGuardPathTrapScript(t *testing.T) {
	for _, c := range []struct {
		rule string
		args []string
		want string
		any  bool
	}{
		{"trap -- SCRIPT EXIT", []string{"--", "x", "EXIT"}, "x", false},
		{"trap -- SCRIPT INT", []string{"--", "x", "INT"}, "x", true},
		{"trap SCRIPT INT", []string{"x", "INT"}, "x", true},
		{"trap -p INT", []string{"-p", "INT"}, "", false},
		{"trap - INT", []string{"-", "INT"}, "", false},
		{"trap SCRIPT alone", []string{"x"}, "", false},
		{"trap alone", nil, "", false},
		{"trap -- alone", []string{"--"}, "", false},
	} {
		if got, any := trapScript(c.args), trapRunsAnyTime(c.args); got != c.want || any != c.any {
			t.Errorf("%s: trapScript = %q, trapRunsAnyTime = %v, want %q %v", c.rule, got, any, c.want, c.any)
		}
	}
}

// The values a variable has where the line uses it: the line's own, the
// shell's numbers, KOMANDO_HOME and the environment; none the shell sets
// itself, and only numbers after code that can set any variable.
func TestGuardPathValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SAFE", "/tmp")
	t.Setenv("OLDPWD", "/tmp")
	t.Setenv(homeVar, "/kh")
	after := lineVars{anyVar: nil}
	for _, c := range []struct {
		rule, name string
		v          lineVars
		want       string
		known      bool
	}{
		{"an environment value", "SAFE", nil, "[/tmp]", true},
		{"a variable nobody set", "NOSUCH", nil, "[]", false},
		{"the shell sets OLDPWD", "OLDPWD", nil, "[]", false},
		{"no variable's name", "a.b", nil, "[]", false},
		{"KOMANDO_HOME from the environment", homeVar, nil, "[/kh]", true},
		{"${NAME:?WORD} is NAME", "SAFE:?x", nil, "[/tmp]", true},
		{"${#:?WORD} is not read", "#:?x", nil, "[]", false},
		{"after eval: an environment value", "SAFE", after, "[]", false},
		{"after eval: a shell number", "$", after, "[[0-9]*]", true},
	} {
		vals, known := c.v.values(tcl, c.name, home, home)
		if got := "[" + strings.Join(vals, " ") + "]"; got != c.want || known != c.known {
			t.Errorf("%s: values(%s) = %s %v, want %s %v", c.rule, c.name, got, known, c.want, c.known)
		}
	}
	t.Setenv(homeVar, "")
	if vals, _ := (lineVars{}).values(tcl, homeVar, home, home); len(vals) != 1 || vals[0] != filepath.Join(home, ".komando") {
		t.Errorf("KOMANDO_HOME not set: %q, want home/.komando", vals)
	}
}

// A word's values: a ${ the guard does not read to its } is unknown, and
// so is a word with more values than maxValues.
func TestGuardPathExpand(t *testing.T) {
	home := t.TempDir()
	wide := lineVars{"D": nil}
	for i := 0; i < maxValues; i++ {
		wide["D"] = append(wide["D"], "a b"+strings.Repeat("x", i))
	}
	for _, c := range []struct {
		rule, w string
		v       lineVars
		known   bool
	}{
		{"a closed ${NAME}", "${HOME}/x", nil, true},
		{"a ${ without its }", "${HOME/x", nil, false},
		{"more fields than maxValues", "$D", wide, false},
	} {
		if _, known := c.v.expand(tcl, c.w, home, home); known != c.known {
			t.Errorf("%s: expand(%q) known = %v, want %v", c.rule, c.w, known, c.known)
		}
		if _, ok := c.v.shapes(tcl, c.w, home, home); c.rule != "more fields than maxValues" && ok != c.known {
			t.Errorf("%s: shapes(%q) ok = %v, want %v", c.rule, c.w, ok, c.known)
		}
	}
}

// A variable set again to a value it has keeps it once; past maxValues
// values it is unknown.
func TestGuardPathSet(t *testing.T) {
	home := t.TempDir()
	v := lineVars{}
	for i := 0; i <= maxValues; i++ {
		v.set(tcl, "D", []string{"/tmp"}, true, true, home, home)
	}
	if strings.Join(v["D"], " ") != "/tmp" {
		t.Errorf("one value set again: %q", v["D"])
	}
	for i := 0; i < maxValues; i++ {
		v.set(tcl, "D", []string{"/tmp/" + strings.Repeat("x", i)}, true, true, home, home)
	}
	if v["D"] != nil {
		t.Errorf("past maxValues values: %d known, want unknown", len(v["D"]))
	}
}

// A path read as the system reads it: relative paths stay relative, a ..
// after a link goes up from where the link leads, and a path under the
// real path of a home behind a link is written from the home again.
func TestGuardPathKernel(t *testing.T) {
	unixOnly(t, "symbolic links")
	real := t.TempDir()
	real = realPath(real)
	os.MkdirAll(filepath.Join(real, "sub"), 0o755)
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(realPath(filepath.Dir(link)), "l")
	for _, c := range []struct{ rule, got, want string }{
		{"a relative path is cleaned", kernelPath("a/../b"), "b"},
		{"a .. after a link", kernelPath(link + "/sub/../x"), real + "/x"},
		{"no .. reads as written", lexOrKernel(link + "/x"), link + "/x"},
		{"a .. after a link reads as the system goes", lexOrKernel(link + "/sub/../../y"), filepath.Dir(real) + "/y"},
		{"a .. the link does not change", lexOrKernel(link + "/a/../b"), link + "/b"},
		{"a relative path", lexOrKernel("a/../b"), "b"},
		{"under the real home", underHome(real+"/.ssh", link), link + "/.ssh"},
		{"the real home", underHome(real, link), link},
		{"outside the home", underHome("/etc/x", link), "/etc/x"},
		{"a home without links", underHome(real+"/a/../b", real), real + "/a/../b"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.rule, c.got, c.want)
		}
	}
}

// A word that names a file: not a sentence, the value of --opt=VALUE, a
// path under $HOME.
func TestGuardPathLooksLikePath(t *testing.T) {
	for _, c := range []struct {
		rule, w string
		want    bool
	}{
		{"a sentence", "fix the /tmp bug", false},
		{"--opt=$HOME", "--file=$HOME", true},
		{"--opt=word", "--name=x", false},
		{"NAME=word with a dot before =", "x.y=z", true},
		{"a path", "/etc/x", true},
	} {
		if got := looksLikePath(c.w); got != c.want {
			t.Errorf("%s: looksLikePath(%q) = %v, want %v", c.rule, c.w, got, c.want)
		}
	}
}

// A name in a folder the guard cannot know that may be protected: a part
// of a protected folder's path in the home, a sensitive name, in another
// case where the file system folds it.
func TestGuardPathProtectedName(t *testing.T) {
	home := t.TempDir()
	saved := caseFoldFS
	t.Cleanup(func() { caseFoldFS = saved })
	for _, fold := range []bool{false, true} {
		caseFoldFS = fold
		for _, c := range []struct {
			rule, name string
			want       bool
		}{
			{"a part of a protected folder in the home", ".config", true},
			{"a sensitive name no sample has", "prod.env", true},
			{"a plain name", "out.txt", false},
			{"komando's file in another case", "STORE.DB", fold},
		} {
			if got := protectedName(tcl, c.name, home); got != c.want {
				t.Errorf("%s (fold %v): protectedName(%q) = %v, want %v", c.rule, fold, c.name, got, c.want)
			}
		}
	}
	if unknownWhy(tcl, "/tmp/x", home) != "" {
		t.Errorf("a known name has no unknown part")
	}
}
