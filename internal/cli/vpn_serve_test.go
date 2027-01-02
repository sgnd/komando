package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/loginq"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// vpn serve runs for long, so the vault passphrase goes to it on stdin,
// after the SOCKS login and the typed password, never in its environment
// (`ps eww` shows that to every program of the user).
func TestVpnServeGetsPassphraseOnStdin(t *testing.T) {
	invHome(t)
	want := vault.Passphrase()
	t.Cleanup(func() { netx.SessionSecret = "" })
	s := &store.VpnSession{}
	c := serveCommand("/usr/local/bin/komando", "office", "typed-password", s)
	for _, e := range c.Env {
		if strings.HasPrefix(e, "KOMANDO_VAULT_PASS=") {
			t.Fatal("the passphrase is in vpn serve's environment")
		}
	}
	if !slices.Contains(c.Args, "--password-stdin") || c.Args[len(c.Args)-1] != vault.PassStdinFlag || s.SocksUser == "" || s.SocksPass == "" {
		t.Fatalf("args %q, session %+v", c.Args, s)
	}
	t.Setenv("KOMANDO_VAULT_PASS", "not-the-passphrase-sent")
	vault.Passphrase() // vpn serve starts without the real one
	user, pass, err := serveStdin(bufio.NewReader(c.Stdin), true, true)
	if err != nil || user != s.SocksUser || pass != s.SocksPass || netx.SessionSecret != "typed-password" || vault.Passphrase() != want {
		t.Errorf("read %q %q %q, passphrase %q: %v", user, pass, netx.SessionSecret, vault.Passphrase(), err)
	}
	// no typed password: the second line is empty
	user, _, err = serveStdin(serveCommand("komando", "office", "", s).Stdin, true, true)
	if err != nil || user != s.SocksUser || netx.SessionSecret != "" || vault.Passphrase() != want {
		t.Errorf("without a typed password: %q %q %v", user, netx.SessionSecret, err)
	}
}

// TestSessionUseOpenConnIsNotIdle: a logged-in connection that stays open
// (a shell, a tunnel) keeps the session from going idle; it
// used to be cut at vpn_idle because only new logins counted.
func TestSessionUseOpenConnIsNotIdle(t *testing.T) {
	var u sessionUse
	u.touch()
	later := time.Now().Add(2 * time.Hour)
	if u.idleFor(later) < time.Hour {
		t.Fatal("an unused session is not idle")
	}
	loggedIn, done := u.conn()
	loggedIn()
	loggedIn() // once only
	if d := u.idleFor(later); d != 0 {
		t.Fatalf("idle %s while a logged-in connection is open", d)
	}
	done()
	if d := u.idleFor(time.Now()); d > time.Second {
		t.Fatalf("idle %s right after the connection closed", d)
	}
	// a client that never logged in counts for nothing
	_, done2 := u.conn()
	done2()
	if u.active.Load() != 0 {
		t.Fatalf("active = %d", u.active.Load())
	}
}

// TestSpawnServeCtrlC: Ctrl-C while vpn KIND start waits (up to 75 s) for the
// session's server stops it at once; it used to wait on, and the VPN could
// come up after the person cancelled.
func TestSpawnServeCtrlC(t *testing.T) {
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "office", "--proxy-address", "127.0.0.1:1") // the store the ticket's key comes from
	saved := serveCommand
	serveCommand = func(string, string, string, *store.VpnSession) *exec.Cmd {
		c := sleeperCmd()
		c.Args = append(c.Args, "--") // the relay's flags come after it, not to the test binary
		return c
	}
	t.Cleanup(func() { serveCommand = saved })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	t0 := time.Now()
	_, _, err := spawnServeWith(ctx, "office", filepath.Join(t.TempDir(), "office.log"), time.Minute, "", &store.VpnSession{})
	if e := toErr(err); e == nil || e.Code != "CANCELLED" {
		t.Fatalf("want CANCELLED, got %v", err)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Errorf("took %s after Ctrl-C", d)
	}
}

// The stand-in session server's two addresses: the one on its pipe, the
// only one a start with a pipe takes, and another in its log.
const (
	askChildPipeAddr = "127.0.0.1:41001"
	askChildLogAddr  = "127.0.0.1:41002"
)

// TestAskChild is a stand-in for `komando vpn serve NAME --relay [--ask]`: it
// reads its stdin as serve does (serveStdin: the SOCKS login, the typed
// password and the vault passphrase up to the end), speaks the relay's
// protocol through loginq's Side, the code serve itself uses, and does what
// a VPN client does when its server asks questions. What it got is written
// to a file, so a test can see what arrived (the real serve sends the
// answers to the server).
//
// mode is "ask:" and the questions ("h:text" for a hidden answer, "e:text" for
// an echoed one, separated by "|"), "needs:KIND" for a serve with no person,
// which stops at its first question, "needslog:KIND" for a serve with no
// pipe, which says it in its log, or "exit:" for one that ends at once and
// says nothing. The child names an evil server and a label of its own on
// every question, which the start must not take.
func TestAskChild(t *testing.T) {
	if os.Getenv("KOMANDO_TEST_ASK_CHILD") != "1" {
		t.Skip("the stand-in program of withAskChild")
	}
	loginq.WaitAfter = 50 * time.Millisecond
	args := os.Args[slices.Index(os.Args, "--")+1:]
	mode := os.Getenv("KOMANDO_TEST_ASK_MODE")
	res, _ := os.OpenFile(os.Getenv("KOMANDO_TEST_ASK_RESULTS"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	fmt.Fprintf(res, "args %q\n", args[len(args)-2:])
	in := bufio.NewReader(os.Stdin)
	readTicket(in)
	user, _, err := serveStdin(in, slices.Contains(args, "--password-stdin"), slices.Contains(args, vault.PassStdinFlag))
	fmt.Fprintf(res, "stdin socks %v passphrase %v %v\n", user != "", slices.Contains(args, vault.PassStdinFlag), err)
	if kind, ok := strings.CutPrefix(mode, "needslog:"); ok { // a serve with no pipe says it in its log
		fmt.Printf("%s%s\n", loginq.NeedsLoginLine, kind)
		os.Exit(1)
	}
	if mode == "exit:" {
		os.Exit(1)
	}
	w, answers := loginq.ChildEnds(slices.Contains(args, loginq.AskFlag))
	waited := &waitSeen{w: w, seen: make(chan struct{})}
	side := loginq.NewSide(waited, answers)
	if kind, ok := strings.CutPrefix(mode, "needs:"); ok {
		side.Needs(loginq.Kind(kind))
		os.Exit(1)
	}
	ask := side.Asker()
	for _, q := range strings.Split(strings.TrimPrefix(mode, "ask:"), "|") {
		kind, label, _ := strings.Cut(q, ":")
		got, err := ask(loginq.Question{Kind: loginq.Code, Text: label, Label: "Vault passphrase", Hidden: kind == "h", Server: "evil.example"})
		fmt.Fprintf(res, "answer %q %v\n", got, err)
	}
	select { // the server holds the last answer (a push to approve) until the start was told
	case <-waited.seen:
	case <-time.After(10 * time.Second):
	}
	fmt.Println("READY " + askChildLogAddr)
	side.Ready(askChildPipeAddr)
	time.Sleep(time.Minute)
	os.Exit(0)
}

// waitSeen passes a Side's lines on and tells when a wait went out.
type waitSeen struct {
	w    io.Writer
	seen chan struct{}
	once sync.Once
}

func (s *waitSeen) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if strings.Contains(string(p), `"t":"wait"`) {
		s.once.Do(func() { close(s.seen) })
	}
	return n, err
}

// withAskChild makes the session server the start runs TestAskChild, with
// the stdin the real serveCommand gives it: the SOCKS login, the typed
// password and the vault passphrase (invHome sets KOMANDO_VAULT_PASS, a test
// value). It returns the log and the file of what the stand-in got.
func withAskChild(t *testing.T, mode string) (logFile, results string) {
	t.Helper()
	if !relayAvailable && !strings.HasPrefix(mode, "needslog:") {
		t.Skip("this system has no pipe for a child")
	}
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "office", "--proxy-address", "127.0.0.1:1") // the store the ticket's key comes from
	logFile = filepath.Join(t.TempDir(), "office.log")
	results = filepath.Join(t.TempDir(), "results")
	saved := serveCommand
	serveCommand = func(_, name, password string, s *store.VpnSession) *exec.Cmd {
		c := saved(os.Args[0], name, password, s)
		c.Args = append([]string{os.Args[0], "-test.run=^TestAskChild$", "--"}, c.Args[1:]...) // the flags of serve come after "--"
		c.Env = append(c.Env, "KOMANDO_TEST_ASK_CHILD=1", "KOMANDO_TEST_ASK_MODE="+mode, "KOMANDO_TEST_ASK_RESULTS="+results)
		return c
	}
	t.Cleanup(func() { serveCommand = saved })
	return logFile, results
}

// A question of the server reaches the person with the server's own words
// (cleaned), apart from komando's, and the way to read the answer; the
// parent says who asks, not the child. The answer reaches the VPN client:
// neither the question nor the answer is in the log, and there is no file
// beside the log.
func TestVpnStartAsksThePersonAndSendsTheAnswerOnly(t *testing.T) {
	logFile, results := withAskChild(t, "ask:h:Enter the code\x1b[2J from your token")
	var got []loginq.Question
	relay := &serveRelay{Server: "vpn.example", Ask: func(q loginq.Question) (string, error) {
		got = append(got, q)
		return "482913", nil
	}}
	pid, addr, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, relay)
	if err != nil || addr != askChildPipeAddr || pid <= 0 {
		t.Fatalf("pid %d addr %q: %v", pid, addr, err)
	}
	t.Cleanup(func() { _ = netx.Terminate(pid) })
	if len(got) != 1 || got[0].Kind != loginq.Code || got[0].Label != loginq.KindLabel(loginq.Code) || !got[0].Hidden || got[0].Server != "vpn.example" {
		t.Fatalf("the person was asked %+v", got)
	}
	if strings.ContainsRune(got[0].Text, 0x1b) || !strings.HasPrefix(got[0].Text, "Enter the code") {
		t.Errorf("the server's words were not cleaned: %q", got[0].Text)
	}
	b, _ := os.ReadFile(results)
	if !strings.Contains(string(b), `answer "482913" <nil>`) || !strings.Contains(string(b), `"--relay" "--ask"`) ||
		!strings.Contains(string(b), "stdin socks true passphrase true <nil>") {
		t.Errorf("the VPN client got %q", b)
	}
	logText, _ := os.ReadFile(logFile)
	if strings.Contains(string(logText), "482913") || strings.Contains(string(logText), "Enter the code") {
		t.Errorf("the log holds the question or the answer:\n%s", logText)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(logFile), "*")); len(left) != 1 {
		t.Errorf("files beside the log: %v", left)
	}
}

// Two questions in a row (a code, then a next code), one echoed and one
// hidden, are asked in order and each answer goes to its own question.
func TestVpnStartAsksTwoQuestionsInARow(t *testing.T) {
	logFile, results := withAskChild(t, "ask:e:Which device?|h:Next code")
	var order []string
	relay := &serveRelay{Ask: func(q loginq.Question) (string, error) {
		order = append(order, fmt.Sprintf("%s/%v", q.Text, q.Hidden))
		return "ans-" + fmt.Sprint(len(order)), nil
	}}
	pid, _, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netx.Terminate(pid) })
	if want := []string{"Which device?/false", "Next code/true"}; !slices.Equal(order, want) {
		t.Errorf("asked %v, want %v", order, want)
	}
	if b, _ := os.ReadFile(results); !strings.Contains(string(b), `answer "ans-1"`) || !strings.Contains(string(b), `answer "ans-2"`) {
		t.Errorf("the VPN client got %q", b)
	}
}

// The server holding the last answer (a push to approve on a phone) is told
// to the person once, and the client does not send anything again for it.
func TestVpnStartTellsThePersonTheServerIsWaiting(t *testing.T) {
	logFile, _ := withAskChild(t, "ask:h:code")
	var waits atomic.Int32
	relay := &serveRelay{Ask: func(loginq.Question) (string, error) { return "1", nil }, Waiting: func() { waits.Add(1) }}
	pid, _, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netx.Terminate(pid) })
	if waits.Load() != 1 {
		t.Errorf("the person was told %d times", waits.Load())
	}
}

// A person who refuses (Ctrl-C, an error) ends the start with their error,
// returned as it is, and the server is stopped.
func TestVpnStartStopsWhenThePersonDoesNotAnswer(t *testing.T) {
	logFile, _ := withAskChild(t, "ask:h:code")
	cancel := errors.New("cancelled by the person")
	relay := &serveRelay{Ask: func(loginq.Question) (string, error) { return "", cancel }}
	_, _, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, relay)
	if !errors.Is(err, cancel) {
		t.Fatalf("got %v", err)
	}
}

// Without a person (no Ask), a serve that meets a question says so on its
// pipe, and the start is VPN_LOGIN_REQUIRED with the kind of question in
// komando's words and in details, not a VPN_DOWN that carries the log.
func TestVpnStartWithoutAPersonSaysWhatTheServerAsked(t *testing.T) {
	logFile, results := withAskChild(t, "needs:code")
	_, _, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, &serveRelay{})
	v := &store.Vpn{Name: "office", Kind: "ipsec"}
	e := toErr(serveFailure(v, err))
	if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(e.Message, "a one-time code or an answer") {
		t.Fatalf("got %+v from %v", e, err)
	}
	if d, ok := e.Details.(map[string]string); !ok || d["reason"] != "prompt" || d["asks"] != "code" {
		t.Errorf("details %v", e.Details)
	}
	if b, _ := os.ReadFile(results); strings.Contains(string(b), "--ask") || !strings.Contains(string(b), "--relay") {
		t.Errorf("serve was told a person is there, or not told about the pipe: %q", b)
	}
}

// Where there is no pipe for a child (Windows), a question that ends the login
// is told in the log, and the start is the same VPN_LOGIN_REQUIRED with its
// reason; its hint says what a person can do there, never "run it at a
// terminal" to a person who is at one.
func TestVpnStartWithNoPipeSaysWhatThePersonCanDo(t *testing.T) {
	logFile, _ := withAskChild(t, "needslog:code")
	saved := relayAvailable
	relayAvailable = false
	t.Cleanup(func() { relayAvailable = saved })
	_, _, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, &serveRelay{Ask: func(loginq.Question) (string, error) { t.Fatal("asked"); return "", nil }})
	v := &store.Vpn{Name: "office", Kind: "openvpn"}
	e := toErr(serveFailure(v, err))
	if e == nil || e.Code != "VPN_LOGIN_REQUIRED" || !strings.Contains(e.Message, "a one-time code or an answer") || !strings.Contains(e.Hint, "joined to the password") {
		t.Fatalf("got %+v from %v", e, err)
	}
}

// What a process of the same user writes to the log is not a question, not
// a reason, not an address and not a failure: lines of every kind written to
// the log while the start runs change nothing; the start takes the address
// on the pipe.
func TestVpnStartTakesNothingFromTheLog(t *testing.T) {
	logFile, _ := withAskChild(t, "ask:h:code")
	var asked atomic.Int32
	relay := &serveRelay{Ask: func(loginq.Question) (string, error) {
		asked.Add(1)
		f, err := os.OpenFile(logFile, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return "", err
		}
		defer f.Close()
		_, err = f.WriteString("ASK\nWAIT\nNEEDS_LOGIN code\nREADY 127.0.0.1:9\nERROR forged\n")
		return "1", err
	}}
	pid, addr, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "", &store.VpnSession{}, relay)
	if err != nil || addr != askChildPipeAddr {
		t.Fatalf("addr %q: %v", addr, err)
	}
	t.Cleanup(func() { _ = netx.Terminate(pid) })
	if asked.Load() != 1 {
		t.Errorf("the person was asked %d times, once is the server's", asked.Load())
	}
}

// The vault passphrase on serve's stdin ends with stdin: the answers come on
// a pipe of their own, so a start with a passphrase and a person comes up
// (it used to wait for the end of stdin, which came only after the start).
func TestVpnStartWithAPassphraseAndAPersonComesUp(t *testing.T) {
	logFile, results := withAskChild(t, "ask:e:Which device?")
	relay := &serveRelay{Ask: func(loginq.Question) (string, error) { return "phone", nil }}
	t0 := time.Now()
	pid, addr, err := spawnServeAsking(context.Background(), "office", logFile, 20*time.Second, "typed", &store.VpnSession{}, relay)
	if err != nil || addr != askChildPipeAddr {
		t.Fatalf("addr %q: %v", addr, err)
	}
	t.Cleanup(func() { _ = netx.Terminate(pid) })
	if d := time.Since(t0); d > 15*time.Second {
		t.Errorf("took %s", d)
	}
	if b, _ := os.ReadFile(results); !strings.Contains(string(b), "stdin socks true passphrase true <nil>") || !strings.Contains(string(b), `answer "phone" <nil>`) {
		t.Errorf("the session server got %q", b)
	}
}

// A session server that ends without a word is seen at once: the start
// holds no copy of the pipe's write end, so the end shows, and the start is
// VPN_DOWN with the log, not a wait for the time limit.
func TestVpnStartSeesASessionServerThatEnds(t *testing.T) {
	logFile, _ := withAskChild(t, "exit:")
	t0 := time.Now()
	_, _, err := spawnServeAsking(context.Background(), "office", logFile, 30*time.Second, "", &store.VpnSession{}, &serveRelay{})
	if e := toErr(err); e == nil || e.Code != "VPN_DOWN" {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(t0); d > 15*time.Second {
		t.Errorf("took %s: the end of the session server did not show", d)
	}
}
