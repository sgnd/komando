//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// F5: an add form from the menu prints each command once, as it runs: the
// add, then the test. Before, the add was printed twice and the test before
// it ran. The stand-in komando (the test binary, as in form_pertype_test.go)
// logs what it was given, so the log says what ran and in what order.
func TestScreenAddPTYPrintsEachCommandOnce(t *testing.T) {
	log := filepath.Join(t.TempDir(), "fake-komando.log")
	// the add form's login default is "My SSH key" with an agent (or a key in
	// ~/.ssh), else a typed password: pin the first, as the golden does
	p := screenPTYEnv(t, 80, []string{"KOMANDO_PTY_FAKE_LOG=" + log, "SSH_AUTH_SOCK=/komando-test-agent.sock"})
	p.waitFor(menuGroups[0].text)
	p.toPath("host", "ssh", "add")
	p.waitFor("Name, like web1:")
	p.press("web9")
	p.press("\r")
	p.waitFor("Address")
	p.press("root@127.0.0.1:1")
	p.press("\r")
	p.reviewOf(0)
	p.press("\r")
	p.waitFor("Enter back to the menu | Q quit")
	adds := p.onScreen(80, "$ komando host ssh add")
	tests := p.onScreen(80, "$ komando test")
	if len(adds) != 1 || len(tests) != 1 {
		t.Fatalf("the add is printed %d times and the test %d, want once each:\n%s", len(adds), len(tests), p.termNow(80).Picture())
	}
	ran, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if want := "host ssh add web9 root@127.0.0.1 --port=1 --protected\ntest web9\n"; string(ran) != want {
		t.Errorf("the stand-in komando was given:\n%swant:\n%s", ran, want)
	}
	p.press("q")
	if code := p.exit(); code != 0 {
		t.Errorf("exit %d", code)
	}
}
