package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// configHome is a temp home with the folders the guard keeps, no
// KOMANDO_HOME, for the tests that call the readers of git config, gh
// config, cp and ln on their own.
func configHome(t *testing.T) string {
	t.Helper()
	home, _ := guardLineHome(t)
	t.Setenv("KOMANDO_HOME", "")
	for _, d := range []string{".ssh", ".komando"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// git config's options that take a value (--default, --type, --comment) own
// the next word: it is not the key. A value that looks like a plain key
// must not stand in for the key of the setting that follows.
func TestGuardGitConfigValuedOptionsOwnTheNextWord(t *testing.T) {
	home := configHome(t)
	checkLines(t, home, home, []string{
		"git config --global --default user.name core.editor vim",
		"git config --global --comment push.default core.pager less",
		"git config --global --type user.name alias.co '!sh'",
		"git config --global --type bool core.editor vi",
	}, true)
	checkLines(t, home, home, []string{
		"git config --global --type bool user.name x",
		"git config --global -t bool user.name x",
	}, false)
}

// A git config --file in a folder the guard keeps is refused as a write to
// that file, in every spelling of the option, and a file the guard cannot
// read before the line runs is refused as a setting that runs later.
func TestGuardGitConfigFileInKeptFolderIsRefusedAsAWrite(t *testing.T) {
	home := configHome(t)
	const keptWhy = "where an AI agent writes nothing"
	// the lines name the paths with /: a \ in a shell line is an escape, so
	// a Windows path with \ would reach the guard as other words
	for _, line := range []string{
		"git config -f " + filepath.ToSlash(filepath.Join(home, ".komando", "config")) + " user.name x",
		"git config --file " + filepath.ToSlash(filepath.Join(home, ".ssh", "config")) + " user.name x",
		"git config -f" + filepath.ToSlash(filepath.Join(home, ".ssh", "config")) + " user.name x",
		"git config --file=" + filepath.ToSlash(filepath.Join(home, ".ssh", "config")) + " user.name x",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, keptWhy) {
			t.Errorf("%s: want a refusal with %q, got deny=%v %q", line, keptWhy, d.Deny, d.Reason)
		}
	}
	checkLines(t, home, home, []string{"git config -f " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " a.b c"}, true)
	d := checkTool(tcl, "Bash", map[string]any{"command": `git config --file "$F" alias.x '!sh'`}, home, home)
	if !d.Deny || !strings.Contains(d.Reason, "may name a program") {
		t.Errorf("--file $F: want the setting-runs-later refusal, got deny=%v %q", d.Deny, d.Reason)
	}
	// the readers on their own, where no other reading of the line refuses first
	for _, opt := range []string{"-f", "--file", "--file="} {
		p := filepath.Join(home, ".ssh", "config")
		args := []string{"config", opt, p, "user.name", "x"}
		if opt == "--file=" {
			args = []string{"config", opt + p, "user.name", "x"}
		}
		if d := checkGitConfig(tcl, args, lineVars{}, home, home); !d.Deny || !strings.Contains(d.Reason, keptWhy) {
			t.Errorf("checkGitConfig %q: want a refusal with %q, got deny=%v %q", args, keptWhy, d.Deny, d.Reason)
		}
	}
	// a read of the same file, and a write to a file outside the kept folders, go on
	p := filepath.Join(home, ".ssh", "config")
	if d := checkGitConfig(tcl, []string{"config", "-f", p, "--get", "user.name"}, lineVars{}, home, home); d.Deny {
		t.Errorf("a read of %s: want it allowed, got %q", p, d.Reason)
	}
	checkLines(t, home, home, []string{"git config --file /tmp/gc alias.x '!sh'"}, false)
}

// git config lines that only read, or take a setting away, or are no
// config at all go on.
func TestGuardGitConfigReadsAndBareGitGoOn(t *testing.T) {
	home := configHome(t)
	checkLines(t, home, home, []string{
		"git config --global user.name",
		"git config --global core.pager",
		"git config --global --get user.name",
		"git config --global --unset core.pager",
		"git config --global --unset-all core.editor foo",
		"git config --global --get-regexp a b",
		"git",
		"git --version",
		"git -C x",
	}, false)
}

// A --file whose name stands for several values is refused when any one of
// them is a file in a kept folder.
func TestGuardGitConfigFileOfSeveralValues(t *testing.T) {
	home := configHome(t)
	kept := filepath.Join(home, ".komando", "state")
	vars := lineVars{"F": {"/tmp/a", kept}}
	if why := configFileWhy(tcl, "$F", vars, home, home); !strings.Contains(why, ".komando") {
		t.Errorf("configFileWhy($F = /tmp/a, %s) = %q, want the kept folder named", kept, why)
	}
	if why := configFileWhy(tcl, "/tmp/a", lineVars{}, home, home); why != "" {
		t.Errorf("configFileWhy(/tmp/a) = %q, want none", why)
	}
}

// Only a two-part key is plain: a third part (merge.ff.driver,
// diff.algorithm.textconv) may name a program.
func TestGuardGitConfigThreePartKeysAreNotPlain(t *testing.T) {
	for _, k := range []string{"merge.ff.driver", "diff.algorithm.textconv", "user.name.foo", "user.x.name", "commit.gpgsign.x"} {
		if gitPlainKey(k) {
			t.Errorf("gitPlainKey(%q) = true, want false", k)
		}
	}
	// a key with an empty part, or one part only, is no key
	for _, k := range []string{"user.", "color..x", "user", ".name"} {
		if gitPlainKey(k) {
			t.Errorf("gitPlainKey(%q) = true, want false", k)
		}
	}
	for _, k := range []string{"user.name", "color.ui"} {
		if !gitPlainKey(k) {
			t.Errorf("gitPlainKey(%q) = false, want true", k)
		}
	}
	home := configHome(t)
	checkLines(t, home, home, []string{
		"git config --global diff.algorithm.textconv 'sh -c x'",
		"git config --global merge.ff.driver 'sh x'",
		"git config --global user.name.foo x",
		"git config --global user. x",
		"git config --global color..x y",
	}, true)
	checkLines(t, home, home, []string{"git config --global user.name x"}, false)
}

// gh alias set --shell=VALUE makes a shell alias for every VALUE but false.
func TestGuardGhAliasShellValue(t *testing.T) {
	home := configHome(t)
	checkLines(t, home, home, []string{
		"gh alias set --shell=true co 'pr checkout'",
		"gh alias set --shell co 'pr checkout'",
	}, true)
	checkLines(t, home, home, []string{
		"gh alias set --shell=false co 'pr checkout'",
		"gh alias set --shell=FALSE co 'pr checkout'",
		"gh alias set co 'pr checkout'",
		"gh config set",
		"gh",
		"gh status",
		"gh version",
		"gh config",
	}, false)
}

// copyArgsOf reads the destination folder of cp -t DIR and
// --target-directory DIR, and takes the sources from the rest.
func TestGuardCopyArgsTargetDirectory(t *testing.T) {
	three := []bool{false, false, false}
	for _, c := range []struct {
		name string
		args []string
	}{
		{"--target-directory DIR", []string{"--target-directory", "/tmp/q", "a"}},
		{"--target-directory=DIR", []string{"--target-directory=/tmp/q", "a"}},
		{"-t DIR", []string{"-t", "/tmp/q", "a"}},
		{"-tDIR", []string{"-t/tmp/q", "a"}},
		{"-atDIR", []string{"-at/tmp/q", "a"}},
	} {
		ca := copyArgsOf("cp", c.args, three)
		if ca.dest != "/tmp/q" || !ca.intoDir || len(ca.ops) != 1 || ca.ops[0] != "a" {
			t.Errorf("%s: dest=%q intoDir=%v ops=%q, want /tmp/q, true, [a]", c.name, ca.dest, ca.intoDir, ca.ops)
		}
	}
	// the folder is a place whose content runs later: a copy into it is refused
	home := configHome(t)
	checkLines(t, home, home, []string{
		"cp --target-directory " + filepath.ToSlash(filepath.Join(home, ".config", "git")) + " x",
		"cp --target-directory=" + filepath.ToSlash(filepath.Join(home, ".config", "git")) + " x",
	}, true)
	// the option at the end of the line has no value to take
	for _, args := range [][]string{{"--target-directory"}, {"-t"}} {
		if ca := copyArgsOf("cp", args, three); ca.dest != "" || len(ca.ops) != 0 {
			t.Errorf("%q: dest=%q ops=%q, want none", args, ca.dest, ca.ops)
		}
	}
}

// With one operand and no destination (install -d NAME) the operand is the
// thing written, not a source that is read, so a file in a place whose
// content runs later is refused.
func TestGuardInstallWithOneOperandWritesIt(t *testing.T) {
	home := configHome(t)
	for _, line := range []string{"install -d " + filepath.ToSlash(filepath.Join(home, ".zshrc"))} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, "what it holds runs later") {
			t.Errorf("%s: want the runs-later refusal, got deny=%v %q", line, d.Deny, d.Reason)
		}
	}
	checkLines(t, home, home, []string{"install -d /tmp/q"}, false)
}

// A link made in a folder the guard keeps is refused: in the destination
// folder when there is one, in the folder the line runs in when there is
// not.
func TestGuardLinkIntoKeptFolder(t *testing.T) {
	home := configHome(t)
	outside := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	// ln -s /tmp/x DIR/: the link is DIR/x, the line's own folder is elsewhere
	if d := checkLinkPaths(tcl, "ln", []string{"-s", "/tmp/x", ssh + "/"}, []string{"/tmp/x"}, ssh+"/", false, lineVars{}, home, outside); !d.Deny {
		t.Errorf("ln -s /tmp/x %s/: want a refusal", ssh)
	}
	// ln -s /tmp/x with one operand: the link is x in the folder the line runs in
	if d := checkLinkPaths(tcl, "ln", []string{"-s", "/tmp/x"}, []string{"/tmp/x"}, "", false, lineVars{}, home, ssh); !d.Deny {
		t.Errorf("ln -s /tmp/x in %s: want a refusal", ssh)
	}
	// both in a folder outside the kept ones go on
	if d := checkLinkPaths(tcl, "ln", []string{"-s", "/tmp/x", outside + "/"}, []string{"/tmp/x"}, outside+"/", false, lineVars{}, home, outside); d.Deny {
		t.Errorf("ln -s /tmp/x %s/: want it allowed, got %q", outside, d.Reason)
	}
}

// Copying FROM a file in a place whose content runs later is a read of it,
// not a write: only the destination is checked. A destination in such a
// place is still refused.
func TestGuardCopyFromRunLaterPlaceIsARead(t *testing.T) {
	home := configHome(t)
	out := t.TempDir()
	zshrc := filepath.Join(home, ".zshrc")
	// the lines name the paths with /: a \ in a shell line is an escape
	zshrcWord, outWord := filepath.ToSlash(zshrc), filepath.ToSlash(out)
	checkLines(t, home, home, []string{
		"cp " + zshrcWord + " " + outWord + "/",
		"cp " + zshrcWord + " " + outWord + "/copy",
	}, false)
	checkLines(t, home, home, []string{"cp " + outWord + "/copy " + zshrcWord}, true)
	// runLaterSources on its own: a writer with no destination reads nothing
	if got := runLaterSources(tcl, []string{"cp"}, []string{zshrc, out + "/"}, []bool{false, false}, lineVars{}, home, home); !got[0] {
		t.Errorf("runLaterSources(cp %s %s/) = %v, want the source read", zshrc, out, got)
	}
	if got := runLaterSources(tcl, []string{"cp"}, []string{zshrc}, []bool{false}, lineVars{}, home, home); len(got) != 0 {
		t.Errorf("runLaterSources(cp %s) = %v, want none", zshrc, got)
	}
}

// A link with no destination named is made in the folder the line runs in,
// also when that folder does not exist: the guard reads the place from the
// path, not from the disk.
func TestGuardLinkInMissingKeptFolder(t *testing.T) {
	home := configHome(t)
	missing := filepath.Join(home, ".ssh", "not-made-yet")
	if d := checkLinkPaths(tcl, "ln", []string{"-s", "/tmp/x"}, []string{"/tmp/x"}, "", false, lineVars{}, home, missing); !d.Deny {
		t.Errorf("ln -s /tmp/x in %s (not there): want a refusal", missing)
	}
}

// configFileWhy: a --file whose value the guard cannot read before the line
// runs stands for a setting that runs later; a plain file outside the kept
// folders is no reason.
func TestGuardConfigFileWhyUnknownValue(t *testing.T) {
	home := configHome(t)
	for _, f := range []string{"$NOPE", "/tmp/a" + unknownOutput, "${NOPE:-x}"} {
		if why := configFileWhy(tcl, f, lineVars{}, home, home); !strings.HasPrefix(why, runLaterMark) {
			t.Errorf("configFileWhy(%q) = %q, want the setting-runs-later mark", f, why)
		}
	}
}
