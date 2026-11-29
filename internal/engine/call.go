package engine

import "io"

// Call is what one komando call runs with: the environment it sees and
// where it reads and writes. The CLI makes one from its process
// (os.LookupEnv, os.Stdin, os.Stdout ...). An app that runs a person's
// call and an agent's call at the same time makes one for each, so what
// one call reads, prints or is allowed never reaches the other.
type Call struct {
	// Program is the first word of the command line ("komando"), as the
	// audit log and the approval window show it.
	Program string
	// LookupEnv and Environ are the call's environment. The CLI passes
	// os.LookupEnv and os.Environ; nil is an empty environment, also for
	// the programs the call starts (a dump tool gets no PATH or HOME).
	// Some programs still get the process's environment, whatever the
	// call's: a kubeconfig's exec credential plugin (internal/kube), the
	// openconnect a VPN runs (internal/cli/vpn_session.go), and the ones
	// komando starts for itself (the approval window, the browser, a
	// credential helper, background komando processes).
	LookupEnv func(string) (string, bool)
	Environ   func() []string
	// Stdin, Stdout and Stderr are the call's input and output. Stdout
	// gets the JSON envelope (or the text); Stderr gets notes, warnings
	// and, in text mode, errors.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Terminal: a person can answer questions at the process's terminal
	// (stdin and stderr are one). An app's calls have no terminal. When
	// Terminal is true, Stderr must be safe for writes from several
	// goroutines at once: another call's goroutine may write a notice to
	// it (netx.LockBusy: a VPN is being connected elsewhere).
	Terminal bool
	// Ask opens the approval window for an agent's --yes,
	// --allow-dangerous or --reveal; nil opens komando's own window on
	// the screen.
	Ask func(text string) (allowed, shown bool)
	// AskPassword asks the person, in the app's window, to type the
	// password of a server whose login is "ask" (host add --login ask):
	// text says which server and why. given is false when the person
	// cancelled; shown is false when no window could be shown. The
	// password is used for this call only and never stored. nil: komando's
	// own window for an AI agent's call, and NEEDS_PERSON for any other
	// call without a terminal.
	AskPassword func(text string) (password string, given, shown bool)
	// Ancestors names the AI agent among the processes above this one, or
	// "": the proof an agent cannot take away by clearing its own
	// variables. The CLI passes ParentAgent; nil (an app's call) finds
	// none.
	Ancestors func() string
	// Account is the computer account the call runs as: the actor when the
	// environment names none (launchd, cron). The CLI passes OSUser; nil
	// names none.
	Account func() string
}

// Lookup is LookupEnv, or nothing found when the call has no environment.
func (c Call) Lookup(key string) (string, bool) {
	if c.LookupEnv == nil {
		return "", false
	}
	return c.LookupEnv(key)
}

// Getenv is the value of key in the call's environment, or "".
func (c Call) Getenv(key string) string {
	v, _ := c.Lookup(key)
	return v
}

// Env is the call's whole environment as KEY=value lines, for a program
// the call starts.
func (c Call) Env() []string {
	if c.Environ == nil {
		return nil
	}
	return c.Environ()
}

// Caller is who makes the call, read from its environment and, when the
// call has Ancestors, from the processes above it; Account names the actor
// when the environment does not.
func (c Call) Caller() Caller {
	cl := CallerFrom(c.Lookup, c.Terminal)
	if cl.Actor == "" && c.Account != nil {
		cl.Actor = c.Account()
	}
	if cl.Kind == Agent || c.Ancestors == nil {
		return cl
	}
	if a := c.Ancestors(); a != "" {
		cl.Kind, cl.Agent = Agent, a
	}
	return cl
}
