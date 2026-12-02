package cli

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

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
		{"tabs in a word", screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "rm\t-rf\t/data"}), `$'rm\t-rf\t/data'`, "rm-rf"},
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
	got := hideOwnSecrets(c, []string{"thing", "--api-token", "abc123", "--vault-password-ref", "db", "--name=web", "--", "--api-token", "x"})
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
	shown, stored := protectedQuestions(args, []string{"web1"}, "it")
	if !strings.Contains(shown, "--password s3cret") {
		t.Errorf("the question does not show the command: %q", shown)
	}
	if shown == stored || strings.Contains(stored, "s3cret") || strings.Contains(stored, "Pr0dPw") {
		t.Errorf("the stored question %q is the shown one or holds a value", stored)
	}
	cl := &call{}
	storeYesAs(cl, shown, stored)
	ttyYes(cl, shown)
	ttyYes(cl, "typed web1: blocked by policy: rm-files")
	if got := confirmedForAudit(cl); !slices.Equal(got, []string{stored, "typed web1: blocked by policy: rm-files"}) {
		t.Errorf("the audit stores %q", got)
	}
	if !slices.Contains(cl.ttyYes, shown) {
		t.Error("an earlier yes is not found by the shown question")
	}
}

// For generated words, a line a person approves reads back, by the shell's
// quoting, as exactly the real words: komando's line through commandLineOf
// and pickCommandLine, and a pod's command through argvLine.
func TestApprovalLineReadsBackAsTheWords(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 1101))
	pieces := []string{"a", "rm", "-rf", "/data", "=", ":", "-", "--password", "--password=", "PGPASSWORD=", "credential.helper=!x",
		" ", "\t", "\n", "\r", "\x01", "\x1b[2J", ";", "&", "|", "<", ">", "(", ")", "{", "}", "`", "$", "$(", "'", `"`, `\`, "#", "~", "*",
		"\u00e9", "\u200b", "\u2019", "credential:x", "postgres://u:p@h/d"}
	for range 3000 {
		gen := make([]string, 1+r.IntN(5))
		for i := range gen {
			var b strings.Builder
			for range r.IntN(6) {
				b.WriteString(pieces[r.IntN(len(pieces))])
			}
			gen[i] = b.String()
		}
		words := append([]string{"host", "ssh", "exec", "web1", "--"}, gen...)
		for name, c := range map[string]struct {
			line string
			want []string
		}{
			"commandLineOf":   {approvalLine(words, commandLineOf), append([]string{"komando"}, words...)},
			"pickCommandLine": {approvalLine(words, pickCommandLine), words},
			"argvLine":        {remoteLineShown(gen, argvLine), gen},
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
	}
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
