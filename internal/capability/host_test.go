package capability

import (
	"slices"
	"testing"
)

// TestSessionOptions pins the exec session: an agent comes
// back to a long exec with --attach ID, and stops or removes it there.
func TestSessionOptions(t *testing.T) {
	exec, ok := Find(Key{Type: "host", Provider: "ssh", Verb: "exec"})
	if !ok {
		t.Fatal("no host ssh exec")
	}
	want := map[string][]string{"attach": nil, "stop": {"attach"}, "signal": {"stop"}, "remove": {"attach"}}
	for name, needs := range want {
		o, ok := exec.Option(name)
		if !ok {
			t.Errorf("host ssh exec: no --%s", name)
			continue
		}
		if !slices.Equal(o.Needs, needs) {
			t.Errorf("host ssh exec --%s: needs %v, want %v", name, o.Needs, needs)
		}
	}
	if o, _ := exec.Option("remove"); !slices.Contains(o.Conflicts, "stop") {
		t.Error("host ssh exec --remove: must conflict with --stop")
	}
	shell, ok := Find(Key{Type: "host", Provider: "ssh", Verb: "shell"})
	if !ok {
		t.Fatal("no host ssh shell")
	}
	if o, ok := exec.Option("attach"); !ok || o.Pattern != sessionID {
		t.Errorf("%s --attach: pattern %q, want %q", exec.Key, o.Pattern, sessionID)
	}
	if o, ok := shell.Option("resume"); !ok || o.Kind != String || o.Pattern != sessionID {
		t.Errorf("%s --resume: want one session ID, got %+v", shell.Key, o)
	}
	if _, ok := shell.Option("attach"); ok {
		t.Errorf("%s: --attach is exec's; shell comes back with --resume", shell.Key)
	}
}

// TestSessionEnd: a person ends a kept two-factor or cloud session early
// with test --end, on one host or on all of them (logout stays a command
// of its own until cut plan C325).
func TestSessionEnd(t *testing.T) {
	for _, k := range []Key{{Type: "host", Provider: "ssh", Verb: "test"}, {Verb: "test"}} {
		l, ok := Find(k)
		if !ok {
			t.Fatalf("no %s", k)
		}
		if o, ok := l.Option("end"); !ok || o.Kind != Bool {
			t.Errorf("%s: no --end that ends the kept session", k)
		}
	}
	if len(carriers()["logout.aws"]) == 0 {
		t.Error("logout.aws: no leaf carries it; test --end does now")
	}
	// logout stays a command of its own until host ssh test logs in (cut plan C325)
	if len(carriers()["logout"]) > 0 {
		t.Error("logout is carried now: test it here again with logout.aws")
	}
}

// TestSudoCredential: today's --sudo-ref becomes --sudo-credential on the
// ssh host entry (sudo is ssh only), so a sudo password is not lost at the
// cut; as a credential option it goes through RefGuard and reservedSecret.
func TestSudoCredential(t *testing.T) {
	for _, verb := range []string{"add", "edit"} {
		k := Key{Type: "host", Provider: "ssh", Verb: verb}
		l, _ := Find(k)
		if o, ok := l.Option("sudo-credential"); !ok || o.Kind != Credential {
			t.Errorf("%s: no --sudo-credential naming a credential", k)
		}
	}
	winrm, _ := Find(Key{Type: "host", Provider: "winrm", Verb: "add"})
	if _, ok := winrm.Option("sudo-credential"); ok {
		t.Error("host winrm add: WinRM has no sudo")
	}
}
