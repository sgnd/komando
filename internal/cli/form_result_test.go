package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/store"
)

// formRunFake runs an add form's lines through promptAddRun with the
// stand-in komando (fakeKomandoChild), as the menu's review runs them, and
// returns what the person read and where Enter goes back to: true for the
// form, false for the menu. failWord makes every line that starts with it
// fail; failProtect makes the protect step of an import fail.
func formRunFake(t *testing.T, sp formSpec, a formAnswers, cmds [][]string, failWord string, failProtect bool) (said string, toForm bool) {
	t.Helper()
	t.Setenv(fakeKomandoEnv, filepath.Join(t.TempDir(), "log"))
	if failWord != "" {
		t.Setenv(fakeKomandoFailWordEnv, failWord)
	}
	if failProtect {
		t.Setenv(fakeKomandoFailEnv, "1")
	}
	var stdout, stderr strings.Builder
	savedOut, savedErr, savedLeft := tcl.out.W, tcl.out.Err, tcl.screenLeft
	tcl.out.W, tcl.out.Err = &stdout, &stderr
	place := &interactive.Place{Form: &interactive.FormPlace{}}
	tcl.screenLeft = place
	defer func() { tcl.out.W, tcl.out.Err, tcl.screenLeft = savedOut, savedErr, savedLeft }()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	_ = promptAddRun(tcl, st, sp, a, cmds, true)
	return stdout.String() + stderr.String(), place.Form != nil
}

// An add form whose credential step ran and whose add then failed (the
// Tailscale auth key) says what it kept: the saved password, with how to
// use it again and how to take it out, and Enter goes back to the menu,
// not to a form that would replace the key. Before, it said "Nothing was
// saved" with the key in the vault.
func TestAddFormSaysWhatTheCredentialStepKept(t *testing.T) {
	invHome(t)
	cmds := [][]string{{"credential", "password", "add", "tn1-authkey"}, {"vpn", "tailscale", "add", "tn1", "--credential=tn1-authkey"}, {"vpn", "tailscale", "start", "tn1"}}
	said, toForm := formRunFake(t, tailscaleForm(tcl), formAnswers{}, cmds, "vpn", false)
	for _, want := range []string{"tn1 is not in your list.", "The password tn1-authkey is saved in komando's vault", "--credential tn1-authkey", "komando credential password remove tn1-authkey"} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, "Nothing was saved") {
		t.Errorf("it says nothing was saved although the key is:\n%s", said)
	}
	if toForm {
		t.Error("Enter goes back to the form, which would store the key again")
	}
}

// An import form whose import ran and whose protect step then failed says
// the import kept what it brought in, and Enter goes back to the menu, not
// to a form that would import again.
func TestImportFormSaysWhatTheImportKept(t *testing.T) {
	invHome(t)
	a := formAnswers{"protected": "yes"}
	said, toForm := formRunFake(t, kubeconfigForm(nil), a, [][]string{{"import", "kubeconfig", "/f"}}, "", true)
	if !strings.Contains(said, "What `komando import kubeconfig /f` brought in is kept") {
		t.Errorf("it does not say the import kept what it brought in:\n%s", said)
	}
	if toForm {
		t.Error("Enter goes back to the form, which would import again")
	}
}

// An add form that saved nothing still goes back to the form.
func TestAddFormThatKeptNothingGoesBackToTheForm(t *testing.T) {
	invHome(t)
	cmds := [][]string{{"host", "ssh", "add", "w1", "root@10.0.0.5"}, {"test", "w1"}}
	said, toForm := formRunFake(t, serverSSHForm(tcl), formAnswers{}, cmds, "host", false)
	if !strings.Contains(said, "Nothing was saved: w1 is not in your list.") || !toForm {
		t.Errorf("back to the form %v, said:\n%s", toForm, said)
	}
}

// The line printed as each command of a form runs is the review's line:
// masked as the review masks it, so no value the review hides is printed.
func TestFormRunLineIsTheReviewLine(t *testing.T) {
	invHome(t)
	c := []string{"host", "ssh", "add", "w1", "root@10.0.0.5", "--credential=web2-pass"}
	said, _ := formRunFake(t, serverSSHForm(tcl), formAnswers{}, [][]string{c}, "", false)
	if !strings.Contains(said, "$ komando "+screenShown(c)+"\n") {
		t.Errorf("the run line is not the review's %q:\n%s", screenShown(c), said)
	}
}

// The user check of formSavedPasswords for servers: a password a server
// logs in with as root is offered to another root login, never to deploy.
func TestFormSavedPasswordsChecksTheServerUser(t *testing.T) {
	invHome(t)
	saveSecrets(t, "web-pass")
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5", "--credential", "web-pass")
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if n := savedNames(formSavedPasswords(st, "root")); !slices.Contains(n, "web-pass") {
		t.Errorf("not offered to root: %v", n)
	}
	if n := savedNames(formSavedPasswords(st, "deploy")); slices.Contains(n, "web-pass") {
		t.Errorf("offered to deploy, which would change web1's user: %v", n)
	}
}

// The VPN branch of promptAddResult: a saved VPN is in the list.
func TestAddResultKnowsASavedVpn(t *testing.T) {
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "lab", "--proxy-address", "127.0.0.1:1080")
	var stderr strings.Builder
	saved := tcl.out.Err
	tcl.out.Err = &stderr
	defer func() { tcl.out.Err = saved }()
	add := []string{"vpn", "socks", "add", "lab"}
	if !promptAddResult(tcl, [][]string{add}, formRan{ok: [][]string{add}}) {
		t.Errorf("a saved VPN is not in the list:\n%s", stderr.String())
	}
	if !promptAddResult(tcl, [][]string{add, {"test", "lab"}}, formRan{code: 4, check: true, ok: [][]string{add}}) || strings.Contains(stderr.String(), "Nothing was saved") {
		t.Errorf("a saved VPN that did not answer:\n%s", stderr.String())
	}
}

// A saved token is no password: the forms offer a saved password, or a
// saved value an entry already logs in with as one, never a token nobody
// logs in with (an API token, a CA certificate).
func TestFormOffersNoTokenAsAPassword(t *testing.T) {
	invHome(t)
	saveSecrets(t, "pw")
	withStdin(t, "generated-token-123\n", func() { mustRun(t, "credential", "token", "add", "ci-token") })
	withStdin(t, "generated-token-456\n", func() { mustRun(t, "credential", "token", "add", "used-token") })
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5", "--credential", "used-token")
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	n := savedNames(formSavedPasswords(st, "root"))
	if !slices.Contains(n, "pw") || !slices.Contains(n, "used-token") || slices.Contains(n, "ci-token") {
		t.Errorf("offered %v: want pw and used-token (a server logs in with it), not ci-token", n)
	}
}

// Every yes or no of an edit starts on "Leave it as it is", as the pick
// lists do, with no default: Enter on it changes nothing, and the answered
// line never reads "No" for a value nobody chose.
func TestEditSwitchStartsOnLeaveItAsItIs(t *testing.T) {
	st := enterState()
	n := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
			if s.Name() != "edit" || !s.Runnable() || s.Hidden {
				continue
			}
			for _, q := range formCmdSpec(s).qs {
				name, ok := strings.CutPrefix(q.key, "flag:")
				f := s.Flags().Lookup(name)
				if !ok || f == nil || f.Value.Type() != "bool" || q.choices == nil {
					continue
				}
				n++
				a := formAnswers{"arg0": "web-2"}
				rows := q.choices(st, a)
				if d := formDefault(st, q, a); d != "" || len(rows) == 0 || rows[0].value != "" || rows[0].label != "Leave it as it is" {
					t.Errorf("%s --%s starts on %+v (default %q)", commandKey(s), name, rows, d)
				}
			}
		}
	}
	walk(newRoot(tcl))
	if n < 10 {
		t.Errorf("only %d yes or no questions in the edits", n)
	}
}
