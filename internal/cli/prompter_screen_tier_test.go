package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// The review says one true thing about the line (F7): a query without
// --write only reads, credential password add says it asks for the value, and
// a change on a protected server names it and says komando asks to confirm.
func TestScreenTierSaysWhatIsTrue(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "prod1", "root@10.0.0.9", "--protected")
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		words []string
		want  string
		deny  string
	}{
		{"a query without --write", []string{"database", "postgres", "query", "app-db", "select 1"}, "This only reads: without --write", "This changes"},
		{"the password add", []string{"credential", "password", "add", "web1-pass"}, "it asks for the value next, hidden.", "This changes something."},
		{"a change on a protected server", []string{"host", "ssh", "exec", "prod1", "--", "touch", "/tmp/x"}, "prod1 is protected, so komando asks you to confirm before it changes it.", ""},
		{"a command run on a server that is not protected", []string{"host", "ssh", "exec", "web1", "--", "touch", "/tmp/x"}, "This runs `touch /tmp/x` on web1; komando cannot tell whether that changes something.", "protected"},
		{"a read komando cannot know to be one", []string{"host", "ssh", "exec", "web1", "--", "uptime"}, "This runs `uptime` on web1; komando cannot tell whether that changes something.", "This changes something"},
		{"a read on a protected server", []string{"host", "ssh", "list"}, "This only reads", "protected"},
		{"an add that asks the password", []string{"host", "ssh", "add", "web2", "root@10.0.0.6", "--ask-password"}, "Then it asks for the password, hidden, at this terminal.", ""},
		{"an add with the password as a flag value", []string{"database", "postgres", "add", "db2", "postgres://app@10.0.0.7/app", "--ask-password=true"}, "Then it asks for the password, hidden, at this terminal.", ""},
		{"a VPN add that asks its key", []string{"vpn", "ipsec", "add", "office", "vpn.example.com", "--ask-psk"}, "Then it asks for the pre-shared key, hidden, at this terminal.", ""},
		{"an edit with every answer left as it is", []string{"host", "ssh", "edit", "web1"}, "Nothing changes: every answer was left as it is.", "Changes web1"},
		{"an add with a saved password", []string{"host", "ssh", "add", "web3", "root@10.0.0.8", "--credential=web1-pass"}, "Saves web3", "asks for the password"},
	} {
		got := screenTierIn(st, c.words)
		if !strings.Contains(got, c.want) || c.deny != "" && strings.Contains(got, c.deny) {
			t.Errorf("%s: %q, want %q and no %q", c.name, got, c.want, c.deny)
		}
		if strings.Contains(got, "Run it again in a terminal") {
			t.Errorf("%s: %q tells a person at a terminal to run it again in one", c.name, got)
		}
	}
}

// The review shows a command for a pod or a cluster as the program gets
// its words, and masked as every line is: a script given to sh -c is one
// word, and a password inside a quoted word is hidden to the word's end.
func TestScreenRemoteRunShowsTheWordsAsTheyRun(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", "rm /app/x"}, "This runs `sh -c 'rm /app/x'` on prod", ""},
		{[]string{"cluster", "kubernetes", "raw", "prod", "--", "label", "pod", "pod-a", "note=a b"}, "This runs `label pod pod-a 'note=a b'` on prod", ""},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--", "mysql", "--password=pa ss"}, "`mysql '--password=[hidden]'`", "ss'"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", "PGPASSWORD=x; rm -rf /data"}, "PGPASSWORD=[hidden]; rm -rf /data", "x;"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", "PGPASSWORD='s3cret' psql"}, "[hidden]", "s3cret"},
		{[]string{"host", "ssh", "exec", "web1", "--", "mysql", "--password=pa ss"}, "`mysql --password=[hidden]`", " ss"},
	} {
		if got := screenRemoteRun(c.words); !strings.Contains(got, c.want) || c.deny != "" && strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
}

// The protected question and the menu's line mask each word before they
// quote it: a password is hidden, and the command a word holds stays.
func TestShownLinesMaskEachWord(t *testing.T) {
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "ssh", "exec", "web1", "--", "mysql", "--password=pa ss"}, "mysql '--password=[hidden]'", "ss'"},
		{[]string{"host", "ssh", "exec", "web1", "--", "PGPASSWORD=x; rm -rf /data"}, "PGPASSWORD=[hidden]; rm -rf /data", "x;"},
		{[]string{"host", "ssh", "exec", "web1", "--", "PGPASSWORD='s3cret' psql"}, "[hidden]", "s3cret"},
	} {
		for name, got := range map[string]string{"protected question": protectedLine(c.words), "menu line": screenShown(c.words)} {
			if !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
				t.Errorf("%s of %q: %q, want %q and no %q", name, c.words, got, c.want, c.deny)
			}
		}
	}
	_ = out.Hidden
}
