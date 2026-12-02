package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
)

// readHidden asks a person at the terminal for a value without showing it.
//
// Whatever was typed or pasted before the prompt came up (say, a password
// pasted right after pressing Enter on the command) was shown on the screen
// by the terminal in plain text, before komando could hide it, and would
// otherwise be read in silently as part of the value. It is thrown away and
// the person is told that the screen may show it.
//
// A paste of more than one line is refused: only its first line would be
// read, and the shell would run the other lines as commands once komando
// ends, showing the secret and saving it in the shell's history. The
// other lines are thrown away and nothing is used.
func readHidden(cl *call, label string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !cl.interrupted && kitterm.DropEarlyInput(fd) {
		fmt.Fprintln(cl.out.Err, "Note: what was typed before this question showed was not used.")
		sayLine(cl, "If it was the secret, clear the screen (it may be in the scrollback), then type it below.")
	}
	v, err := readAnswer(cl, label, true)
	if errors.Is(err, kitterm.ErrMoreLines) {
		return "", out.Errf(out.ExitUsage, "USAGE", "for a key or a file, use `komando credential token add NAME < FILE` or pipe it",
			"the value has more than one line, so nothing was stored")
	}
	if err != nil {
		return "", err
	}
	v = kitterm.StripPasteMarks(v)
	if strings.ContainsRune(v, 0x1b) {
		return "", escapedHidden()
	}
	return v, nil
}

// escapedHidden is Esc at a hidden question: the terminal hands Esc over
// as a character of the line, so a line that holds one is taken as Esc, a
// way out, as it is on the screen, and nothing is stored. A secret never
// holds Esc; before, the value was stored with it.
func escapedHidden() error {
	return (&out.Error{Code: "CANCELLED", Message: "Esc at the hidden question", Exit: out.ExitError,
		Hint: "nothing was stored; run it again when you have the value"}).
		Say("Stopped (Esc): nothing was stored", "run it again when you have the value")
}

// readAnswer prints label on stderr and reads one line from the terminal,
// without echo when hidden is set: term.ReadAnswer has the rules. It notes
// the question for the guard first, and is the only caller of
// term.ReadAnswer (TestReadAnswerOnlyThroughTheWrapper).
func readAnswer(cl *call, label string, hidden bool) (string, error) {
	noteAsk(cl, "terminal question")
	return kitterm.ReadAnswer(cl.stdin, cl.out.Err, &cl.interrupted, label, hidden)
}
