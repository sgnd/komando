package cli

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/sgnd/komando/internal/engine"
)

// C160: on macOS an agent whose terminal has Accessibility permission can
// press "Allow once" through System Events, so komando opens no window
// there (C187 keeps this beside the device-owner check).
func TestMacAccessibilityNeedsCode(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_NO_DIALOG", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	saved, savedOS, savedAsk, savedAX := tcl.args, desktopOS, askOnScreen, axTrustOutput
	t.Cleanup(func() {
		tcl.args, desktopOS, askOnScreen, axTrustOutput = saved, savedOS, savedAsk, savedAX
		resetAccessibilityTrust()
		resetApproval()
	})
	tcl.args = []string{"komando", "host", "ssh", "remove", "web1", "--yes"}
	desktopOS = "darwin"
	clicked := 0
	askOnScreen = func(*call, string) (bool, bool) { clicked++; return true, true }

	cases := []struct {
		name     string
		out      string
		err      error
		needCode bool
	}{
		{"trusted", "true\n", nil, true},
		{"not trusted", "false\n", nil, false},
		{"error", "", errors.New("osascript failed"), true},
		{"garbage", "maybe\n", nil, true},
		{"timeout", "", context.DeadlineExceeded, true},
	}
	for _, c := range cases {
		axTrustOutput = func(context.Context) ([]byte, error) { return []byte(c.out), c.err }
		resetAccessibilityTrust()
		resetOwnerCheck()
		resetApproval()
		clicked = 0
		setTestCaller(tcl, engine.Caller{Kind: engine.Agent, Agent: "Claude Code"})
		tcl.personAllowsFor("--yes", "")
		if c.needCode {
			if tcl.sess.Allowed() || clicked != 0 || tcl.sess.Window().Why != "ax-trusted" {
				t.Errorf("%s: allowed %v, clicked %d, why %q", c.name, tcl.sess.Allowed(), clicked, tcl.sess.Window().Why)
			}
			if _, shown := askReveal(tcl, "the password of db1"); shown {
				t.Errorf("%s: the reveal window opened", c.name)
			}
		} else if !tcl.sess.Allowed() || clicked != 1 {
			t.Errorf("%s: allowed %v, clicked %d", c.name, tcl.sess.Allowed(), clicked)
		}
	}
}

func TestAccessibilityTrustCached(t *testing.T) {
	savedAX := axTrustOutput
	t.Cleanup(func() { axTrustOutput = savedAX; resetAccessibilityTrust() })
	runs := 0
	axTrustOutput = func(ctx context.Context) ([]byte, error) {
		runs++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no timeout")
		}
		return []byte("false"), nil
	}
	resetAccessibilityTrust()
	first, second := accessibilityTrusted(), accessibilityTrusted()
	if first || second || runs != 1 {
		t.Errorf("runs %d", runs)
	}
}

// The real macOS checks stop at once when their deadline has already passed:
// they return an error and no output, and never start osascript.
// accessibilityTrusted and ownerCheckAvailable rely on that error to end
// within their 3-second limit. On Unix the error is the context's. On
// Windows, exec resolves the path /usr/bin/osascript before it looks at the
// context, so the error is "not found" instead; the checks still compile and
// run there, so the test runs too and only accepts that other error. The
// test cannot see cmd.WaitDelay work: that needs a started child that holds
// the pipe open, and the command is fixed to osascript.
func TestMacChecksStopOnDoneContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, run := range map[string]func(context.Context) ([]byte, error){
		"accessibility": realAXTrust,
		"owner check":   realOwnerCheck,
	} {
		out, err := run(ctx)
		if err == nil || len(out) != 0 {
			t.Errorf("%s: got %q, %v; want no output and an error", name, out, err)
		}
		if runtime.GOOS != "windows" && !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got error %v; want context.Canceled", name, err)
		}
	}
}
