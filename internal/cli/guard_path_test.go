package cli

import "testing"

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
