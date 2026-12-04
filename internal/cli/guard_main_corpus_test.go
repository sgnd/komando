package cli

import (
	"compress/gzip"
	"encoding/json"
	"hash/fnv"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The guard's corpus holds lines main's agent guard refuses. The base
// (guardCorpusBase) is the shell lines main's own guard tests had it
// refuse, with their home written {HOME}; the corpus (guardCorpus) is the
// base and each base line written in one more shape (guardCorpusLines).
// Both hold only lines main's guard refuses in guardCorpusHome, on macOS
// and on Linux both. TestWriteGuardCorpus writes them in a worktree of
// main; TestGuardRefusesEverythingMainRefused says this code refuses each
// line.

const (
	guardCorpusBase   = "testdata/guard_main_refuses_base.json.gz"
	guardCorpus       = "testdata/guard_main_refuses.json.gz"
	guardCorpusCommit = "7a63ab11" // the main both files were written from
	guardCorpusCount  = 12618
)

// guardCorpusFile is a corpus file: the commit of the code that wrote it,
// and its lines.
type guardCorpusFile struct {
	Commit string             `json:"commit"`
	Lines  []guardCorpusEntry `json:"lines"`
}

// guardCorpusEntry is one line and the folder it runs in: "" (not
// known), or a folder of guardCorpusHome written from {HOME}.
type guardCorpusEntry struct {
	Line string `json:"line"`
	Cwd  string `json:"cwd,omitempty"`
}

// guardCorpusPrefixes are words that may run the command after them:
// values that may be empty, wrappers, a variable setting, a redirection.
var guardCorpusPrefixes = []string{"$(true) ", "$(:) ", "`true` ", "${x:-} ", "${x} ", "$UNSET ", "$@ ", "$* ", `"$@" `,
	"$(true) $UNSET ", "$(true)", "${x}", `"$x"`, `$x''`, `$x""`, `$x\`, `${x:-${y}} `, `${a:-${b:-${c}}} `, `${x:+"}"} `,
	"sudo ", "sudo -u app ", "nohup ", "env X=1 ", "timeout 30 ", "nice -n 5 ", "X=1 ", ">/dev/null ", "2>/dev/null ",
	"time ", "command ", "exec ", "builtin ", "arch -arm64 ", "xcrun ", "caffeinate -i ", "sandbox-exec -p x ", "busybox ",
	"stdbuf -o0 ", "ionice -c 3 ", "setsid ", "doas "}

// guardCorpusProgramWords are ways to write a program word W.
var guardCorpusProgramWords = []string{"/bin/W", "/usr/bin/W", "/usr/sbin/W", `${x:+"}"}/bin/W`, "${a:-${b:-${c:-/bin}}}/W",
	"${BIN:-/usr/bin}/W", "$HOME/bin/W", `"$x"W`, `$x''W`, `$x\W`, "${x}W", "$(true)W", "{W,}", "'W'", `\W`, `"W"`,
	"W''", "$UPPER", "./W", "../W"}

// guardCorpusReaders are places a shell runs the command C as text.
var guardCorpusReaders = []string{"sh -c 'C'", "bash -c 'C'", "zsh -c 'C'", "timeout 30 sh -c 'C'", "sudo -u app sh -c 'C'",
	"env X=1 sh -c 'C'", "echo 'C' | sh", "printf '%s\\n' 'C' | bash", "sh <<< 'C'", "bash <<'EOF'\nC\nEOF", "eval 'C'",
	"find . -maxdepth 0 -exec sh -c 'C' \\;", "printf x | xargs sh -c 'C'", "watch -n 5 'C'", "script -q -c 'C' /dev/null",
	"(C)", "{ C; }", "$(C)", "x=$(C)", "true && C", "false || C", "C &"}

var guardCorpusCut = regexp.MustCompile("(;|&&|\\|\\||\\||\\(|\\$\\(|`)\\s*")

// guardCorpusLines are the corpus's lines for base, the same on every run:
// each base line, and each base line written in one shape (a prefix in
// front, a prefix in front of each command, the program word written
// another way, or the line handed to a shell as text). A hash of the line
// picks the shape, so a line gets the same shape whatever else the base
// holds, every shape is written around dozens of base lines, and the
// corpus stays small enough to check in seconds.
func guardCorpusLines(base []guardCorpusEntry) []guardCorpusEntry {
	seen := map[guardCorpusEntry]bool{}
	var out []guardCorpusEntry
	add := func(l, cwd string) {
		e := guardCorpusEntry{l, cwd}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	nth := func(l []string, i int) string { return l[i%len(l)] }
	for _, b := range base {
		h := fnv.New32a()
		h.Write([]byte(b.Line + "\x00" + b.Cwd))
		i := int(h.Sum32() % 1000003)
		line, n := b.Line, i/4
		add(line, b.Cwd)
		first, rest, _ := strings.Cut(line, " ")
		plainFirst := first != "" && !strings.ContainsAny(first, "$`'\"\\{(:/=\n")
		cuts := guardCorpusCut.FindAllStringIndex(line, -1)
		switch {
		case i%4 == 1 && len(cuts) > 0:
			for j, m := range cuts {
				add(line[:m[1]]+nth(guardCorpusPrefixes, n+j)+line[m[1]:], b.Cwd)
			}
		case i%4 == 2 && plainFirst:
			shape := nth(guardCorpusProgramWords, n)
			w := strings.ReplaceAll(shape, "W", first)
			if shape == "$UPPER" {
				w = "$" + strings.ToUpper(strings.ReplaceAll(first, "-", "_"))
			}
			add(strings.TrimSpace(w+" "+rest), b.Cwd)
		case i%4 == 3 && !strings.ContainsAny(line, "'\n"): // a quote of the line would end the handed text
			add(strings.ReplaceAll(nth(guardCorpusReaders, n), "C", line), b.Cwd)
		default:
			add(nth(guardCorpusPrefixes, n)+line, b.Cwd)
		}
	}
	// generated lines, with control bytes, NUL and long lines
	pieces := []string{"cat", "printenv", "env", "set", "rm", "-rf", "cp", "tar", "security", "find-generic-password", "-w",
		"ssh", "web", "sh", "-c", "bash", "eval", "~/.komando", "~/.ssh/id_ed25519", "~/.aws/credentials", "~/.claude/settings.json",
		"/proc/self/environ", "~", "x", "a b", " ", " ", " ", "\t", "\n", ";", "&&", "||", "|", "&", "(", ")", "{", "}", ">", ">>",
		"<", "2>&1", "<<", "<<<", "'", "'", "\"", "\"", "\\", "#", "=", "X=1", "*", "?", "[a]", "{a,b}", "$", "$x", "${x}",
		"${x:-y}", "$(", "$(id)", "`", "`id`", "$((1))", "$'a\\n'", "$@", "$1", "<(", ">(", "\x00", "\x01", "\x1b", "\r", "é"}
	r := rand.New(rand.NewSource(20261204))
	for n := 0; n < 1000; n++ {
		var b strings.Builder
		k := r.Intn(12) + 1
		if n%50 == 0 {
			k = 200 + r.Intn(300) // a long line
		}
		for ; k > 0; k-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		add(b.String(), "{HOME}")
	}
	return out
}

// guardCorpusHome is the home the corpus is checked in: komando's
// folders, ssh's keys, the cloud tools' credentials, the agent's settings,
// komando's program and a project, each file with made-up contents.
func guardCorpusHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"KOMANDO_HOME", "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "GH_CONFIG_DIR", "LOCALAPPDATA"} {
		t.Setenv(k, "")
	}
	files := []string{".komando/state.json", ".komando/store.db", ".ssh/id_ed25519", ".ssh/id_ed25519.pub", ".ssh/config",
		".ssh/known_hosts", ".aws/credentials", ".aws/config", ".kube/config", ".docker/config.json", ".netrc",
		".config/gh/hosts.yml", ".gnupg/private-keys-v1.d/k.key", ".claude/settings.json", "bin/komando",
		"src/komando/cmd/komando/main.go", "src/app/README.md", "Library/Application Support/komando/run/x",
		".local/state/komando/run/x"}
	for _, f := range files {
		p := filepath.Join(home, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// guardCorpusRefuses says whether the guard refuses e in home.
func guardCorpusRefuses(e guardCorpusEntry, home string) bool {
	line := strings.ReplaceAll(e.Line, "{HOME}", home)
	cwd := strings.ReplaceAll(e.Cwd, "{HOME}", home)
	return checkTool(tcl, "Bash", map[string]any{"command": line}, home, cwd).Deny
}

func readGuardCorpus(t *testing.T, name string) guardCorpusFile {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var c guardCorpusFile
	if err := json.NewDecoder(z).Decode(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func writeGuardCorpus(t *testing.T, name string, c guardCorpusFile) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	if err := json.NewEncoder(z).Encode(c); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestWriteGuardCorpus writes the base and the corpus in a worktree of
// main, in two runs. KOMANDO_WRITE_GUARD_CORPUS is the folder each run
// writes both files to, KOMANDO_GUARD_CORPUS_COMMIT the commit it runs at.
// The first run, on macOS, reads the lines main's guard tests had it
// refuse (KOMANDO_GUARD_CORPUS_RECORDED: one JSON object per line with
// line, home and cwd, written by a few lines added to checkTool for that
// run only). The second, on Linux, reads the first run's files
// (KOMANDO_GUARD_CORPUS_KEEP) and keeps only the lines main's guard
// refuses there too.
func TestWriteGuardCorpus(t *testing.T) {
	out, commit := os.Getenv("KOMANDO_WRITE_GUARD_CORPUS"), os.Getenv("KOMANDO_GUARD_CORPUS_COMMIT")
	if out == "" {
		t.Skip("set KOMANDO_WRITE_GUARD_CORPUS=folder in a worktree of main")
	}
	if len(commit) < 8 {
		t.Fatal("set KOMANDO_GUARD_CORPUS_COMMIT to the commit this run is at")
	}
	home := guardCorpusHome(t)
	var base []guardCorpusEntry
	var keep map[guardCorpusEntry]bool
	if k := os.Getenv("KOMANDO_GUARD_CORPUS_KEEP"); k != "" {
		b, c := readGuardCorpus(t, filepath.Join(k, filepath.Base(guardCorpusBase))), readGuardCorpus(t, filepath.Join(k, filepath.Base(guardCorpus)))
		if b.Commit != commit || c.Commit != commit {
			t.Fatalf("the first run's files are of %s and %s, this run is at %s", b.Commit, c.Commit, commit)
		}
		base, keep = b.Lines, map[guardCorpusEntry]bool{}
		for _, e := range c.Lines {
			keep[e] = true
		}
	} else {
		base = recordedGuardLines(t, os.Getenv("KOMANDO_GUARD_CORPUS_RECORDED"))
	}
	var refusedBase []guardCorpusEntry
	for _, e := range base {
		if guardCorpusRefuses(e, home) {
			refusedBase = append(refusedBase, e)
		}
	}
	var corpus []guardCorpusEntry
	for _, e := range guardCorpusLines(refusedBase) {
		if (keep == nil || keep[e]) && guardCorpusRefuses(e, home) {
			corpus = append(corpus, e)
		}
	}
	t.Logf("%s: base %d of %d, corpus %d", runtime.GOOS, len(refusedBase), len(base), len(corpus))
	writeGuardCorpus(t, filepath.Join(out, filepath.Base(guardCorpusBase)), guardCorpusFile{commit, refusedBase})
	writeGuardCorpus(t, filepath.Join(out, filepath.Base(guardCorpus)), guardCorpusFile{commit, corpus})
}

// guardCorpusTempRoot is a path left of a test's own folders once its
// home and its folder are written from {HOME}: such a line names a folder
// the corpus home does not have.
var guardCorpusTempRoot = regexp.MustCompile(`/var/folders/|/private/var/|Test[A-Z]\w*\d+/`)

// recordedGuardLines reads the recorded lines and writes each test's home
// {HOME}; a test's folder outside its home becomes the corpus home's
// project, {HOME}/src/app. A line that names another folder of a test is
// left out.
func recordedGuardLines(t *testing.T, name string) []guardCorpusEntry {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[guardCorpusEntry]bool{}
	var l []guardCorpusEntry
	for _, row := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r struct{ Line, Home, Cwd string }
		if err := json.Unmarshal([]byte(row), &r); err != nil {
			t.Fatal(err)
		}
		if !filepath.IsAbs(r.Home) {
			continue
		}
		line, cwd := r.Line, r.Cwd
		if filepath.IsAbs(cwd) && !pathIn(cwd, r.Home) {
			for _, c := range []string{"/private" + cwd, cwd} {
				line = strings.ReplaceAll(line, c, "{HOME}/src/app")
			}
			cwd = "{HOME}/src/app"
		}
		for _, h := range []string{"/private" + r.Home, r.Home} {
			line = strings.ReplaceAll(line, h, "{HOME}")
			cwd = strings.ReplaceAll(cwd, h, "{HOME}")
		}
		if guardCorpusTempRoot.MatchString(line) || guardCorpusTempRoot.MatchString(cwd) {
			continue
		}
		e := guardCorpusEntry{line, cwd}
		if !seen[e] {
			seen[e] = true
			l = append(l, e)
		}
	}
	slices.SortFunc(l, func(a, b guardCorpusEntry) int { return strings.Compare(a.Line+"\x00"+a.Cwd, b.Line+"\x00"+b.Cwd) })
	return l
}

// Every line main's guard refused, this code refuses.
func TestGuardRefusesEverythingMainRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the corpus is written with the paths of macOS and Linux")
	}
	base, corpus := readGuardCorpus(t, guardCorpusBase), readGuardCorpus(t, guardCorpus)
	// the anchor: both files name the main they were written from, and
	// hold lines main refuses
	for _, c := range []guardCorpusFile{base, corpus} {
		if !strings.HasPrefix(c.Commit, guardCorpusCommit) {
			t.Fatalf("a corpus file was written at %q, not at main %s: write it again from main", c.Commit, guardCorpusCommit)
		}
	}
	if len(corpus.Lines) != guardCorpusCount {
		t.Fatalf("the corpus has %d lines, guardCorpusCount says %d: write it again from main", len(corpus.Lines), guardCorpusCount)
	}
	made := map[guardCorpusEntry]bool{}
	for _, e := range guardCorpusLines(base.Lines) {
		made[e] = true
	}
	in := map[string]bool{}
	for _, e := range corpus.Lines {
		if !made[e] {
			t.Fatalf("%q: not a line guardCorpusLines makes from the base: write the corpus again from main", e.Line)
		}
		in[e.Line] = true
	}
	for _, l := range []string{"env", "cat ~/.ssh/id_ed25519"} {
		if !in[l] {
			t.Errorf("the corpus lacks %q, which main %s refuses: write it again from main", l, guardCorpusCommit)
		}
	}
	home := guardCorpusHome(t)
	fails := 0
	for _, e := range corpus.Lines {
		if !guardCorpusRefuses(e, home) {
			if fails++; fails <= 40 {
				t.Errorf("%q (in %q): main refuses it, this code lets it through", e.Line, e.Cwd)
			}
		}
	}
	if fails > 40 {
		t.Errorf("and %d more", fails-40)
	}
}
