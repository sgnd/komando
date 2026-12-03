package cli

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/kube"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
)

// A line a person approves shows the remote command whole, as it runs:
// nothing after -- is hidden, and a word with a tab or a line break is
// written as $'...', never run together.
func TestApprovalLineShowsTheRemoteCommandWhole(t *testing.T) {
	for _, c := range []struct {
		name       string
		got        string
		want, deny string
	}{
		{"a backslash before a quote", screenShown([]string{"host", "ssh", "exec", "web1", "--", `requirepass x\' ; rm -rf /data ; echo \'`}), `x\'`, "[hidden]"},
		{"a program in a helper setting", screenShown([]string{"host", "ssh", "exec", "web1", "--", "git", "-c", "credential.helper=!reboot", "credential", "fill"}), "credential.helper=!reboot", "[hidden]"},
		{"a password typed after --", screenShown([]string{"host", "ssh", "exec", "web1", "--", "mysql", "--password=s3cret"}), "--password=s3cret", "[hidden]"},
		{"tabs in a word", screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "rm\t-rf\t/data"}), "`rm\\t-rf\\t/data`", "rm-rf"},
		{"a line break after a comment", screenShown([]string{"host", "ssh", "exec", "web1", "--", "echo ok #\nrm -rf /data"}), `$'echo ok #\nrm -rf /data'`, "#rm"},
		{"the protected question", protectedLine([]string{"host", "ssh", "exec", "web1", "--", "mysql", "--password", "s3cret"}), "--password s3cret", "[hidden]"},
	} {
		if !strings.Contains(c.got, c.want) || strings.Contains(c.got, c.deny) {
			t.Errorf("%s: %q, want %q and no %q", c.name, c.got, c.want, c.deny)
		}
	}
}

// Only komando's own secrets are hidden on such a line: the values of its
// secret flags, read from the parsed flags, and the password of a URL
// argument, read with the URL parser.
func TestApprovalLineHidesKomandosOwnSecrets(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "ssh", "exec", "web1", "--env", "DB_PASS=s3cret", "--", "env"}, "--env 'DB_PASS=[hidden]' -- env", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "--env=DB_PASS=s3cret", "--", "env"}, "'--env=DB_PASS=[hidden]' -- env", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "-e", "DB_PASS=s3cret", "--", "env"}, "-e 'DB_PASS=[hidden]' -- env", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "--env", "DB_PASS=credential:db-pass", "--", "env"}, "DB_PASS=credential:db-pass", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "--", "env", "DB_PASS=s3cret"}, "-- env DB_PASS=s3cret", "[hidden]"},
		{[]string{"database", "postgres", "add", "db2", "postgres://app:s3cret@10.0.0.7/app"}, "postgres://app:[hidden]@10.0.0.7/app", "s3cret"},
		{[]string{"database", "postgres", "add", "db2", "postgres://app@10.0.0.7/app"}, "postgres://app@10.0.0.7/app", "[hidden]"},
		{[]string{"database", "postgres", "add", "db2", "not a url:s3cret@x"}, "not a url:s3cret@x", "[hidden]"},
	} {
		if got := screenShown(c.words); !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
}

// secretFlag is the one list of komando's own secret flags: a new flag
// whose name it matches is hidden on such a line with no other change.
func TestApprovalLineCoversANewSecretFlag(t *testing.T) {
	c := &cobra.Command{Use: "thing"}
	c.Flags().String("api-token", "", "")
	c.Flags().String("vault-password-ref", "", "")
	c.Flags().String("name", "", "")
	words := []string{"thing", "--api-token", "abc123", "--vault-password-ref", "db", "--name=web", "--", "--api-token", "x"}
	if err := c.ParseFlags(words[1:]); err != nil {
		t.Fatal(err)
	}
	got := hideOwnSecrets(c, words)
	want := []string{"thing", "--api-token", out.Hidden, "--vault-password-ref", "db", "--name=web", "--", "--api-token", "x"}
	if !slices.Equal(got, want) {
		t.Errorf("hideOwnSecrets = %q, want %q", got, want)
	}
}

// The protected question is compared in memory as shown, and stored
// masked to hide first: the stored text is never the shown one when the
// two differ, and holds no value the masking hides.
func TestProtectedQuestionIsStoredMasked(t *testing.T) {
	args := []string{"host", "ssh", "exec", "web1", "--", "mysql", "--password", "s3cret", "postgres://app:Pr0dPw-9157@db/app"}
	shown, stored := protectedQuestions(args, []string{"web1"}, "it", "")
	if !strings.Contains(shown, "--password s3cret") {
		t.Errorf("the question does not show the command: %q", shown)
	}
	if shown == stored || strings.Contains(stored, "s3cret") || strings.Contains(stored, "Pr0dPw") {
		t.Errorf("the stored question %q is the shown one or holds a value", stored)
	}
	cl := &call{out: &out.Printer{}}
	storeYesAs(cl, shown, stored)
	ttyYes(cl, shown)
	ttyYes(cl, "typed web1: blocked by policy: rm-files")
	if got := confirmedForAudit(cl); !slices.Equal(got, []string{stored, "typed web1: blocked by policy: rm-files"}) {
		t.Errorf("the audit stores %q", got)
	}
	if !slices.Contains(cl.ttyYes, shown) {
		t.Error("an earlier yes is not found by the shown question")
	}
	// komando's own secret flags, as its parser read them (read 9): a short
	// flag, a name no pattern knows, a value that starts with a dash
	for _, args := range [][]string{
		{"host", "ssh", "exec", "web1", "-e", "APPVAR=plainvalue77", "--", "uptime"},
		{"host", "ssh", "exec", "web1", "--env", "APPVAR=-plainvalue77", "--", "uptime"},
	} {
		if _, stored := protectedQuestions(args, []string{"web1"}, "it", ""); strings.Contains(stored, "plainvalue77") || !strings.Contains(stored, "APPVAR=") {
			t.Errorf("%q: stored as %q", args, stored)
		}
	}
}

// For generated words, a line a person approves reads back, by the shell's
// quoting, as exactly the real words: komando's line through commandLineOf
// and pickCommandLine, and a pod's command through argvLine.
func TestApprovalLineReadsBackAsTheWords(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 1101))
	pieces := []string{"a", "rm", "-rf", "/data", "=", ":", "-", "--password", "--password=", "PGPASSWORD=", "credential.helper=!x",
		" ", "\t", "\n", "\r", "\x01", "\x1b[2J", ";", "&", "|", "<", ">", "(", ")", "{", "}", "`", "$", "$(", "'", `"`, `\`, "#", "~", "*",
		"\u00e9", "\u200b", "\u2019", "\u202e", "KOMANDOWORD1Z", "credential:x", "postgres://u:p@h/d"}
	for range 3000 {
		gen := make([]string, 1+r.IntN(5))
		for i := range gen {
			var b strings.Builder
			for range r.IntN(6) {
				b.WriteString(pieces[r.IntN(len(pieces))])
			}
			gen[i] = b.String()
		}
		// komando's own flags before --, some with values: an --env value
		// is hidden unless its name decides what runs
		head, want := []string{"host", "ssh", "exec", "web1"}, []string{"host", "ssh", "exec", "web1"}
		for range r.IntN(4) {
			v := pieces[r.IntN(len(pieces))] + pieces[r.IntN(len(pieces))]
			switch k := []string{"DB_PASS", "BASH_ENV", "X"}[r.IntN(3)]; r.IntN(5) {
			case 0:
				head, want = append(head, "--env", k+"="+v), append(want, "--env", k+"="+map[bool]string{true: v, false: out.Hidden}[loadsCode(k) || strings.HasPrefix(v, "credential:")])
			case 1:
				head, want = append(head, "-e", k+"="+v), append(want, "-e", k+"="+map[bool]string{true: v, false: out.Hidden}[loadsCode(k) || strings.HasPrefix(v, "credential:")])
			case 2:
				head, want = append(head, "--sudo-user", v), append(want, "--sudo-user", v)
			case 3:
				head, want = append(head, "-C", v), append(want, "-C", v)
			default:
				head, want = append(head, "--sudo"), append(want, "--sudo")
			}
		}
		words := append(append(slices.Clone(head), "--"), gen...)
		shownWords := append(append(slices.Clone(want), "--"), gen...)
		for name, c := range map[string]struct {
			line string
			want []string
		}{
			"commandLineOf":   {approvalLine(words, commandLineOf), append([]string{"komando"}, shownWords...)},
			"pickCommandLine": {approvalLine(words, pickCommandLine), shownWords},
			"out.ArgvLine":    {remoteLineShown(gen, out.ArgvLine), gen},
		} {
			toks, bad := policy.Lex(c.line)
			var got []string
			for _, l := range toks {
				for _, tk := range l {
					got = append(got, tk.Text)
				}
			}
			if bad != "" || len(toks) != 1 || !slices.Equal(got, c.want) {
				t.Fatalf("%s: %q reads back as %q (%s), want %q", name, c.line, got, bad, c.want)
			}
		}
		// host exec's review shows the joined text the server gets
		text, _, _ := execRemoteText(tcl, "web1", gen)
		review := screenRemoteRun(append([]string{"host", "ssh", "exec", "web1", "--"}, gen...))
		if tildeWords(gen, false) != nil {
			if !strings.HasPrefix(review, "komando refuses this: ") {
				t.Fatalf("host exec review %q of a ~ word that exec refuses", review)
			}
			continue
		}
		note := reviewNote(wordsNote(gen, false), strings.Contains(text, "\n"))
		if !strings.HasSuffix(review, note) {
			t.Fatalf("host exec review %q does not end with the note %q", review, note)
		}
		review = strings.TrimSuffix(review, note)
		var back []string
		if lines := strings.Split(text, "\n"); len(lines) == 1 {
			back = []string{strings.TrimSuffix(strings.TrimPrefix(review, "This runs `"), "` on web1; komando cannot tell whether that changes something.")}
		} else {
			for k, l := range strings.Split(review, "\n")[1:] {
				back = append(back, strings.TrimPrefix(l, fmt.Sprintf("  %d│ ", k+1)))
			}
		}
		if unescaped := strings.Join(back, "\n"); unescapeControls(unescaped) != text {
			t.Fatalf("host exec review %q does not read back as %q", review, text)
		}
	}
}

// unescapeControls reads visibleControls' escapes back.
func unescapeControls(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '\\':
			b.WriteByte('\\')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i+1]]
			var r rune
			fmt.Sscanf(s[i+2:i+2+n], "%x", &r)
			b.WriteRune(r)
			i += 1 + n
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Every command line a person reads before a run is built by approvalLine
// or remoteLineShown. A line built for a person another way fails here:
// a print, a question or a review that holds a line builder or a join.
func TestApprovalLinesHaveOneBuilder(t *testing.T) {
	sink := regexp.MustCompile(`confirmYes\(|Fprint|Shown:|"This runs|"\$ komando|about to run|policyAsk\(`)
	builder := regexp.MustCompile(`\b(commandLine|commandLineOf|pickCommandLine|pickCommandLineHome|argvLine|remoteLine|windowLine)\(|strings\.Join\((words|args|w|filled|dry|c|line)\b|out\.Mask(Secrets|Words)\(`)
	allowed := map[string]string{
		"prompter_next.go": `"Next time:" is printed after the run`,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || allowed[f] != "" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if sink.MatchString(line) && builder.MatchString(line) && !strings.Contains(line, "approvalLine(") && !strings.Contains(line, "remoteLineShown(") {
				t.Errorf("%s:%d shows a command line for a person outside approvalLine: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// komando's flags are read as its parser reads them: the value of another
// flag is never taken for a secret flag or a URL, and a short group or an
// attached value is read like pflag reads it (read 6).
func TestApprovalLineReadsFlagsAsTheParserDoes(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "ssh", "exec", "web1", "--arg", "--env", "--script=./wipe.sh"}, "--script=./wipe.sh", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "-c", "http://x:;crontab$IFS-r;@h"}, ";crontab$IFS-r;", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "-se", "DB_PASS=s3cret", "--", "env"}, "DB_PASS=[hidden]", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "-eDB_PASS=s3cret", "--", "env"}, "DB_PASS=[hidden]", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "--env", "HOME", "--", "env"}, "--env HOME", "[hidden]"},
		{[]string{"host", "ssh", "add", "web2", "root@10.0.0.6", "--ask-password", "--with-keys", "deploy-key"}, "deploy-key", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "-e", "GIT_SSH_COMMAND=reboot", "--", "git", "fetch"}, "GIT_SSH_COMMAND=reboot", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "--", "echo", "KOMANDOWORD0Z", "a\tb"}, "KOMANDOWORD0Z", "a\tb"},
	} {
		if got := screenShown(c.words); !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
}

// host ssh exec runs the words joined as one text for the server's shell:
// the review shows that text, a line break as a new numbered line and any
// other control character as a visible escape, and says how many lines run.
func TestExecReviewShowsTheTextTheServerGets(t *testing.T) {
	got := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "echo ok #\nrm -rf /data"})
	for _, want := range []string{"2 lines", "│ echo ok #", "│ rm -rf /data"} {
		if !strings.Contains(got, want) {
			t.Errorf("review %q: no %q", got, want)
		}
	}
	if strings.Contains(got, "$'") {
		t.Errorf("review %q quotes the text, which the server never sees", got)
	}
	if got := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "rm\t-rf\t/data", "a b"}); !strings.Contains(got, "This runs `'rm\\t-rf\\t/data' 'a b'` on web1") {
		t.Errorf("review %q", got)
	}
}

// Every question a person says yes to is stored masked, and a login
// program's question names its variables, with a value only where it
// decides what runs.
func TestEveryConfirmedQuestionIsStoredMasked(t *testing.T) {
	cl := &call{out: &out.Printer{}}
	ttyYes(cl, "typed prod: blocked by policy: login with AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI-K7MDENG-9157")
	if got := strings.Join(confirmedForAudit(cl), " "); strings.Contains(got, "wJalrXUtnFEMI") {
		t.Errorf("the audit stores %q", got)
	}
	e := &kube.ExecAuth{Command: "aws", Args: []string{"eks", "get-token"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI-K7MDENG-9157"}, {"LD_PRELOAD", "/tmp/x.so"}}}
	if s := pluginShown(cl, e); strings.Contains(s, "wJalrXUtnFEMI") || !strings.Contains(s, "AWS_SECRET_ACCESS_KEY") || !strings.Contains(s, "LD_PRELOAD=/tmp/x.so") {
		t.Errorf("a login program shown to a person: %q", s)
	}
}

// The assumptions of the line builders, each tried (read 6's method):
// global flags before the command are read by the parser too; an unknown
// flag means the line is shown as typed; a URL with no host is no URL; a
// bidi or zero-width mark never shows raw; the review says when an --env
// value is shown because it decides what runs.
func TestApprovalLineAssumptions(t *testing.T) {
	invHome(t)
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"-o", "text", "host", "ssh", "exec", "web1", "--env", "DB_PASS=s3cret", "--", "env"}, "DB_PASS=[hidden]", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "--bogus", "--env", "DB_PASS=s3cret", "--", "env"}, "DB_PASS=s3cret", "[hidden]"},
		{[]string{"database", "postgres", "add", "db2", "postgres://app:s3cret@/app"}, "postgres://app:s3cret@/app", "[hidden]"},
		{[]string{"host", "ssh", "exec", "web1", "--", "echo", "a\u202eb", "c\u200bd"}, "$'a\\u202Eb' $'c\\u200Bd'", "\u202e"},
	} {
		if got := screenShown(c.words); !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	if got := screenTierIn(st, []string{"host", "ssh", "exec", "web1", "-e", "BASH_ENV=/tmp/x.sh", "--", "true"}); !strings.Contains(got, "The value of --env BASH_ENV is shown: it decides what runs.") {
		t.Errorf("review: %q", got)
	}
	if got := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "a\u202eb"}); strings.Contains(got, "\u202e") || !strings.Contains(got, "a\\u202Eb") {
		t.Errorf("host exec review shows a bidi mark raw: %q", got)
	}
}

// A stop's message is stored masked: a login program's arguments or a
// proxy URL's password in it never reach the audit log or syslog (read 7),
// and a value komando keeps secret is hidden exactly, in the message and
// in the answered questions, even where no pattern would see it.
func TestStopMessageIsStoredMasked(t *testing.T) {
	invHome(t)
	tcl.out.AddValue("plainword4471")
	t.Cleanup(tcl.out.ForgetAdded)
	audit(tcl, nil, "cluster.run", nil, "", false, map[string]any{"blocked": "SAFETY_SETTING",
		"message": "the kubeconfig of conn prod runs `kubelogin get-token --oidc-client-secret=abc123secret-9157 plainword4471` through proxy-url https://u:Pr0xyPw-9157@proxy:3128"})
	if text := auditText(t); strings.Contains(text, "abc123secret") || strings.Contains(text, "Pr0xyPw") || strings.Contains(text, "plainword4471") || !strings.Contains(text, "kubelogin get-token") {
		t.Errorf("the audit holds a secret of the message:\n%s", text)
	}
	cl := &call{out: &out.Printer{}, promptConfirmed: "add db2 postgres://app:Pr0dPw-9157@db/app plainword4471"}
	cl.out.AddValue("plainword4471")
	if got := strings.Join(confirmedForAudit(cl), " "); strings.Contains(got, "Pr0dPw") || strings.Contains(got, "plainword4471") || !strings.Contains(got, "add db2") {
		t.Errorf("the audit stores the menu's yes as %q", got)
	}
}

// What decides what runs is shown on a line a person reads
// (decidesWhatRuns): a login program's code-loading variable with its value
// and the note, PATH, HOME and the other names that pick code (read 7).
// Only the names that load or run code stop (loadsCode, read 8).
func TestValuesThatDecideWhatRunsAreShown(t *testing.T) {
	invHome(t)
	e := &kube.ExecAuth{Command: "aws", Args: []string{"eks", "get-token"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI-K7MDENG-9157"}, {"LD_PRELOAD", "/tmp/x.so"}, {"HOME", "/home/a"}}}
	if s := pluginShown(tcl, e); strings.Contains(s, "wJalrXUtnFEMI") || !strings.Contains(s, "LD_PRELOAD=/tmp/x.so") || !strings.Contains(s, "HOME=/home/a") || !strings.Contains(s, "the value of LD_PRELOAD, HOME is shown: it decides what runs") {
		t.Errorf("a login program shown to a person: %q", s)
	}
	for _, k := range []string{"PATH", "HOME", "SUDO_EDITOR", "SYSTEMD_EDITOR", "FCEDIT", "VIMINIT", "EXINIT", "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES", "GCONV_PATH", "DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER_PATH", "LUA_INIT", "LUA_PATH", "PERLLIB", "CLASSPATH", "TCLLIBPATH", "PHP_INI_SCAN_DIR", "PSModulePath", "GEM_PATH", "BUNDLE_GEMFILE"} {
		if !decidesWhatRuns(k) || loadsCode(k) {
			t.Errorf("%s picks what runs: shown (decidesWhatRuns), not stopped (loadsCode)", k)
		}
	}
	if !decidesWhatRuns("BASH_ENV") || !loadsCode("PS4") {
		t.Error("a name that runs code is shown and stops")
	}
	if got := screenShown([]string{"host", "ssh", "exec", "web1", "-e", "HOME=/tmp/h", "--", "true"}); !strings.Contains(got, "HOME=/tmp/h") {
		t.Errorf("--env HOME is hidden on the line: %q", got)
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	if got := screenTierIn(st, []string{"host", "ssh", "exec", "web1", "-e", "PGPASS=credential:pg", "--", "true"}); strings.Contains(got, "is shown: it decides") {
		t.Errorf("a credential reference gets the note: %q", got)
	}
}

// host exec's review reads back exactly: a typed backslash is written \\,
// a long run of blanks is visible, and when -- is a flag's value the
// review starts where the parser says the command starts (read 7).
func TestExecReviewReadsBackExactly(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "ssh", "exec", "web1", "--", `rm\t-rf`}, "`rm\\\\t-rf`", ""},
		{[]string{"host", "ssh", "exec", "web1", "--", "a\rb"}, "`a\\rb`", "\\x0d"},
		{[]string{"host", "ssh", "exec", "web1", "--", "echo" + strings.Repeat(" ", 40) + "hidden"}, `\x20`, strings.Repeat(" ", 40)},
		{[]string{"host", "ssh", "exec", "web1", "--", "a" + strings.Repeat(" ", maxSpaces) + "b"}, "`a" + strings.Repeat(" ", maxSpaces) + "b`", `\x20`},
		{[]string{"host", "ssh", "exec", "web1", "--", "a" + strings.Repeat(" ", maxSpaces+1) + "b"}, "`a" + strings.Repeat(`\x20`, maxSpaces+1) + "b`", strings.Repeat(" ", maxSpaces+1)},
		{[]string{"host", "ssh", "exec", "web1", "--stdin-file", "--", "--", "uptime"}, "This runs `uptime` on web1", "`-- uptime`"},
	} {
		if got := screenRemoteRun(c.words); !strings.Contains(got, c.want) || c.deny != "" && strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
	// no -- or a flag the parser refuses: no review, and the line a person
	// reads still shows the whole command
	for _, words := range [][]string{
		{"host", "ssh", "exec", "web1", "uptime"},
		{"host", "ssh", "exec", "web1", "--timeout", "soon", "--", "uptime"},
	} {
		if got := screenRemoteRun(words); got != "" {
			t.Errorf("%q: review %q, want none", words, got)
		}
		if got := screenShown(words); !strings.Contains(got, "uptime") {
			t.Errorf("%q: the line %q does not show the command", words, got)
		}
	}
}

// The parser's values decide what is hidden, in every form it reads.
func TestApprovalLineHidesOnlyWhatTheParserGave(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "ssh", "exec", "web1", "-e=DB_PASS=s3cret", "--", "env"}, "DB_PASS=[hidden]", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "-Z", "-e", "DB_PASS=s3cret", "--", "env"}, "DB_PASS=s3cret", "[hidden]"},
	} {
		if got := screenShown(c.words); !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
	c := &cobra.Command{Use: "thing"}
	c.Flags().Var(&upperValue{}, "api-token", "")
	words := []string{"thing", "--api-token", "abc"}
	if err := c.ParseFlags(words[1:]); err != nil {
		t.Fatal(err)
	}
	if got := hideOwnSecrets(c, words); got[2] != "abc" {
		t.Errorf("a value the parser changed (ABC) is hidden where the word is abc: %q", got)
	}
}

// upperValue is a flag value the parser keeps in another form than typed.
type upperValue struct{ v string }

func (u *upperValue) String() string     { return u.v }
func (u *upperValue) Set(s string) error { u.v = strings.ToUpper(s); return nil }
func (u *upperValue) Type() string       { return "string" }
