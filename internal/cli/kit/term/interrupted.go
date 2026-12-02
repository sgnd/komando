package term

import "github.com/sgnd/komando/internal/out"

// Interrupted is the CANCELLED stop ("interrupted") of a command or a
// question that Ctrl-C or a signal ended. Each call builds a new error, so
// a caller may change the one it gets.
func Interrupted() *out.Error {
	return (&out.Error{Code: "CANCELLED", Message: "interrupted", Exit: out.ExitError,
		Hint: "it stopped before the end (Ctrl-C or a signal); check what it left, then run it again"}).
		Say("Stopped (Ctrl-C) before the end; what already ran stays as it is", "check what it left, then run it again")
}

// InterruptedAtQuestion is Interrupted for Ctrl-C at a question komando
// asked (a password, a name, a yes): the same code, message and hint, and a
// stop line that says the one thing known there, that the answer was not
// used. "What already ran stays as it is" would leave a person wondering
// whether the step before the question saved anything.
func InterruptedAtQuestion() *out.Error {
	return Interrupted().Say("Stopped (Ctrl-C) at the question; the answer was not saved", "check what it left, then run it again")
}
