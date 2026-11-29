package cli

import (
	"encoding/base32"
	"errors"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// RFC 6238 appendix B, SHA-1, 8 digits there; the last 6 digits are the
// 6-digit code.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want8 := range map[int64]string{59: "94287082", 1111111109: "07081804", 1234567890: "89005924", 2000000000: "69279037"} {
		if got := totp(secret, unix/30); got != want8[2:] {
			t.Errorf("t=%d: %s, want %s", unix, got, want8[2:])
		}
	}
	now := time.Unix(1234567890, 0)
	if !codeOK(secret, "005924", now) || !codeOK(secret, totp(secret, now.Unix()/30-1), now) || codeOK(secret, "000000", now) || codeOK(secret, "", now) {
		t.Error("codeOK")
	}
}

// With an approval code on (Linux, BSD, Windows), an agent's --yes needs the right code typed in
// the window; a click alone, or a wrong code, is not enough.
func TestApprovalNeedsTheCode(t *testing.T) {
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test-passphrase-long")
	secret := []byte("12345678901234567890")
	if err := vault.Set(store.Save(), approvalSecret, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(store.Save(), func(st *store.State) error { st.Settings.ApprovalCode = true; return nil }); err != nil {
		t.Fatal(err)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	savedA, savedC, savedOS := askOnScreen, askCodeOnScreen, desktopOS
	defer func() {
		askOnScreen, askCodeOnScreen, desktopOS = savedA, savedC, savedOS
		setGate(tcl, false, gateYes)
		resetApproval()
	}()
	desktopOS = "linux" // macOS asks for the device owner instead (approval_owner_test.go)
	askOnScreen = func(*call, string) (bool, bool) { t.Error("the plain window was used"); return true, true }
	for typed, want := range map[string]bool{"": false, "123456": false, "now": true} {
		resetApproval()
		code := typed
		if typed == "now" {
			code = totp(secret, time.Now().Unix()/30)
		}
		askCodeOnScreen = func(*call, string) (string, bool, bool) { return code, true, true }
		setGate(tcl, true, gateYes)
		if got := tcl.yesOK(); got != want {
			t.Errorf("code %q: allowed %v, want %v", typed, got, want)
		}
		if !want && tcl.sess.Window().Why != "wrong-code" {
			t.Errorf("code %q: why %q", typed, tcl.sess.Window().Why)
		}
	}
}

// A code works once: a second window in the same 30 s, the code of an
// earlier step (a phone clock behind), and a code older than the last one
// taken are refused; the next step's code works (C10).
func TestApprovalCodeOnce(t *testing.T) {
	setHome(t, t.TempDir())
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	step := now.Unix() / 30
	if ok, used := codeAccepted(secret, totp(secret, step), now); !ok || used {
		t.Fatalf("first use: %v %v", ok, used)
	}
	if ok, used := codeAccepted(secret, totp(secret, step), now.Add(10*time.Second)); ok || !used {
		t.Errorf("same code again: %v %v", ok, used)
	}
	if ok, used := codeAccepted(secret, totp(secret, step-1), now); ok || !used {
		t.Errorf("the step before (clock skew): %v %v", ok, used)
	}
	if ok, _ := codeAccepted(secret, "000000", now); ok {
		t.Error("a wrong code")
	}
	// a phone ahead: the next step's code is taken, then the current one is older
	if ok, _ := codeAccepted(secret, totp(secret, step+1), now); !ok {
		t.Error("the next step")
	}
	if ok, used := codeAccepted(secret, totp(secret, step), now.Add(30*time.Second)); ok || !used {
		t.Errorf("older than the last taken: %v %v", ok, used)
	}
	st, err := store.Load()
	if err != nil || st.Settings.ApprovalCodeStep != step+1 {
		t.Fatalf("stored step %d, %v", st.Settings.ApprovalCodeStep, err)
	}
}

// An older store copy put back by hand would forget the last step; the
// store refuses to open it (STORE_OLD_COPY), so no code is taken from it.
func TestApprovalCodeOnceOldCopy(t *testing.T) {
	setHome(t, t.TempDir())
	secret := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	step := now.Unix() / 30
	if ok, _ := codeAccepted(secret, totp(secret, step-1), now); !ok {
		t.Fatal("first")
	}
	store.Close()
	saved := store.GenerationKeeper
	t.Cleanup(func() { store.GenerationKeeper = saved; store.Close() })
	// the keychain remembers a newer change than the store has
	store.GenerationKeeper = store.GenerationKeep{
		Get: func() (uint64, bool, error) { return 1 << 40, true, nil },
		Set: func(uint64) error { return errors.New("read only") },
		Del: func() {},
	}
	if ok, used := codeAccepted(secret, totp(secret, step), now); ok || used {
		t.Errorf("the old copy took a code: %v %v", ok, used)
	}
}

// codeWindow turns the approval code on with stored as its secret in the
// vault ("" for none), on a Linux desktop, and plays the code window: the
// person types code and presses Allow when pressed.
func codeWindow(t *testing.T, stored string, code *string, pressed *bool) {
	t.Helper()
	setHome(t, t.TempDir())
	t.Setenv("KOMANDO_VAULT_PASS", "test-passphrase-long")
	if stored != "" {
		if err := vault.Set(store.Save(), approvalSecret, stored); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Update(store.Save(), func(st *store.State) error { st.Settings.ApprovalCode = true; return nil }); err != nil {
		t.Fatal(err)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	savedA, savedC, savedOS := askOnScreen, askCodeOnScreen, desktopOS
	t.Cleanup(func() {
		askOnScreen, askCodeOnScreen, desktopOS = savedA, savedC, savedOS
		setGate(tcl, false, gateYes)
		resetApproval()
	})
	desktopOS = "linux"
	askOnScreen = func(*call, string) (bool, bool) { t.Error("the plain window was used"); return true, true }
	askCodeOnScreen = func(*call, string) (string, bool, bool) { return *code, *pressed, true }
	setGate(tcl, true, gateYes)
}

// TestApprovalCode: with the approval code on, no window allows without
// the right code typed and Allow pressed. A secret that is missing or
// damaged leaves no code that works: not even the code of an empty key or
// of the part of the secret that still decodes.
func TestApprovalCode(t *testing.T) {
	secret := []byte("1234567890")
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	now := func() int64 { return time.Now().Unix() / 30 }

	t.Run("Deny with the right code", func(t *testing.T) {
		code, pressed := "", false
		codeWindow(t, b32, &code, &pressed)
		code = totp(secret, now())
		if tcl.yesOK() {
			t.Error("allowed without Allow")
		}
		if st, err := store.Load(); err != nil || st.Settings.ApprovalCodeStep != 0 {
			t.Errorf("the code was taken: step %d, %v", st.Settings.ApprovalCodeStep, err)
		}
		resetApproval()
		pressed = true
		if !tcl.yesOK() {
			t.Error("the right code and Allow")
		}
	})

	for _, c := range []struct {
		name, stored string
		key          []byte // the key whose code is typed
	}{
		{"no secret in the vault", "", []byte{}},
		{"a damaged secret", b32 + "!", secret},
		{"a damaged secret, empty key", b32 + "!", []byte{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, pressed := "", true
			codeWindow(t, c.stored, &code, &pressed)
			if s := approvalCodeSecret(); s == nil || len(s) != 0 {
				t.Fatalf("secret %x, want on and empty", s)
			}
			code = totp(c.key, now())
			if tcl.yesOK() {
				t.Errorf("allowed with the code of %x", c.key)
			}
			if w := tcl.sess.Window().Why; w != "wrong-code" {
				t.Errorf("why %q", w)
			}
		})
	}

	t.Run("off", func(t *testing.T) {
		setHome(t, t.TempDir())
		if s := approvalCodeSecret(); s != nil {
			t.Errorf("off: %x", s)
		}
	})

	t.Run("six digits", func(t *testing.T) {
		at := time.Unix(1234567890, 0)
		code := totp(secret, at.Unix()/30)
		for typed, want := range map[string]bool{code: true, " " + code[:3] + " " + code[3:] + " ": true, code[:5]: false, code + "0": false, "0" + code: false, "": false} {
			if _, ok := codeStep(secret, typed, at); ok != want {
				t.Errorf("%q: %v", typed, ok)
			}
		}
	})
}

// The code window opens only on a desktop it can show on: not with
// KOMANDO_NO_DIALOG or in an SSH session, not on Linux without DISPLAY or
// WAYLAND_DISPLAY, and not on a system with no code window (macOS asks
// for the device owner instead).
func TestApprovalCodeWindowScreen(t *testing.T) {
	saved, savedOS := findDialogTool, desktopOS
	t.Cleanup(func() { findDialogTool, desktopOS = saved, savedOS })
	looked := 0
	findDialogTool = func() (dialogTool, bool) { looked++; return dialogTool{}, false }
	for _, k := range []string{"KOMANDO_NO_DIALOG", "SSH_CONNECTION", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY"} {
		t.Setenv(k, "")
	}
	for _, c := range []struct {
		name, goos string
		env        map[string]string
		looks      bool
	}{
		{"X11", "linux", map[string]string{"DISPLAY": ":0"}, true},
		{"Wayland", "openbsd", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, true},
		{"no display", "linux", nil, false},
		{"KOMANDO_NO_DIALOG", "linux", map[string]string{"DISPLAY": ":0", "KOMANDO_NO_DIALOG": "1"}, false},
		{"SSH_CONNECTION", "linux", map[string]string{"DISPLAY": ":0", "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22"}, false},
		{"SSH_TTY", "freebsd", map[string]string{"DISPLAY": ":0", "SSH_TTY": "/dev/pts/1"}, false},
		{"macOS", "darwin", map[string]string{"DISPLAY": ":0"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			desktopOS = c.goos
			looked = 0
			code, allowed, shown := askCodeOnScreen(tcl, "text")
			if code != "" || allowed || shown || (looked == 1) != c.looks {
				t.Errorf("code %q, allowed %v, shown %v, looked for a tool %d times", code, allowed, shown, looked)
			}
		})
	}
}
