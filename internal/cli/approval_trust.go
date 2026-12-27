package cli

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// axTrustOutput runs the macOS Accessibility check; tests set another so
// they never run osascript. AXIsProcessTrusted never prompts. osascript
// inherits the TCC trust of the app that started komando (the terminal),
// which is what decides whether an agent there can click our window.
var axTrustOutput = func(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e",
		"ObjC.import('ApplicationServices'); $.AXIsProcessTrusted()")
	cmd.WaitDelay = time.Second // a child holding the pipe open cannot outlast the timeout
	return cmd.Output()
}

var axTrust struct {
	once    sync.Once
	trusted bool
}

// accessibilityTrusted reports whether programs started like komando may
// drive other apps' windows through System Events (GUI scripting), so an
// agent could click "Allow once". Any answer but "false" counts as
// trusted. The result is kept for the rest of the run.
func accessibilityTrusted() bool {
	axTrust.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		b, err := axTrustOutput(ctx)
		axTrust.trusted = err != nil || strings.TrimSpace(string(b)) != "false"
	})
	return axTrust.trusted
}

// resetAccessibilityTrust forgets the kept answer (tests).
func resetAccessibilityTrust() { axTrust.once = sync.Once{} }

// ownerCheckOutput asks LocalAuthentication whether the device-owner check
// (policy 2) can run; tests set another so they never run osascript.
// canEvaluatePolicy never prompts.
var ownerCheckOutput = func(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e",
		"ObjC.import('LocalAuthentication'); $.LAContext.alloc.init.canEvaluatePolicyError(2, null)")
	cmd.WaitDelay = time.Second
	return cmd.Output()
}

var ownerCheck struct {
	once      sync.Once
	available bool
}

// ownerCheckAvailable reports whether the macOS window can ask for Touch ID,
// an Apple Watch or the login password. Only the answer "true" counts; an
// error or anything else is unavailable. Kept for the rest of the run.
func ownerCheckAvailable() bool {
	ownerCheck.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		b, err := ownerCheckOutput(ctx)
		ownerCheck.available = err == nil && strings.TrimSpace(string(b)) == "true"
	})
	return ownerCheck.available
}

// resetOwnerCheck forgets the kept answer (tests).
func resetOwnerCheck() { ownerCheck.once = sync.Once{} }

// winScrolledToEnd: a scrolling text box whose scroll bar reads min, max,
// page and pos shows its last line (pos+page past max), or holds all its
// text. Until then the Windows window keeps "Allow once" off (C212).
// Without a page size it says no and winLastCharShown decides.
func winScrolledToEnd(min, max, page, pos int) bool {
	if max <= min {
		return true
	}
	return page > 0 && pos+page > max
}

// winLastCharShown: the last character of the box, y pixels from the top
// of its client area h pixels tall, is on screen inside the box.
func winLastCharShown(y, h int) bool {
	return y >= 0 && y < h
}

// winPersonScrolled: keyboard or mouse input came after the window showed
// (GetLastInputInfo against the tick it showed at), so the scroll to the
// end was a person's, not a message another program sent. Ticks wrap.
func winPersonScrolled(lastInput, shown uint32) bool {
	d := lastInput - shown
	return d > 0 && d < 1<<31
}

// winButtons says whether "Allow once" is on and whether it is the
// default button (Enter presses it). A box that scrolls keeps Allow off
// until seen; with a code field Allow is the default once it is on, so
// Enter after the code allows, as on macOS; otherwise Deny is.
func winButtons(scrolls, seen, withCode bool) (allowOn, allowDefault bool) {
	allowOn = !scrolls || seen
	return allowOn, allowOn && withCode
}
