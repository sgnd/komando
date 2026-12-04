package execsession

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
)

// fakeLog serves ReadScript calls from a log that grows by one piece per
// read; ended says the run is over once every piece is out.
type fakeLog struct {
	pieces  []string
	log     string
	ended   bool
	exit    int  // the read script's own exit, when not 0
	most    int  // the most bytes one read gives, when not 0
	partial bool // the end carries the partial mark: the log may still grow
	froms   []int64
}

func (f *fakeLog) read(_ context.Context, script string) (string, int, error) {
	if f.exit != 0 {
		return "", f.exit, nil
	}
	i := strings.Index(script, "tail -c +")
	n, _ := strconv.ParseInt(strings.Fields(script[i+len("tail -c +"):])[0], 10, 64)
	from := n - 1
	f.froms = append(f.froms, from)
	if len(f.pieces) > 0 {
		f.log += f.pieces[0]
		f.pieces = f.pieces[1:]
	}
	head := "read-begin " + testID + "\n"
	if f.ended && len(f.pieces) == 0 {
		head += "exit 3\n"
		if f.partial {
			head += "partial\n"
		}
	}
	head += "size " + strconv.Itoa(len(f.log)) + "\nread-end " + testID + "\n"
	data := f.log[min(int(from), len(f.log)):]
	if f.most > 0 && len(data) > f.most {
		data = data[:f.most]
	}
	return head + data, 0, nil
}

func follow(from int64, wait time.Duration, agent bool, shown *strings.Builder) Follow {
	return Follow{Host: "web1", ID: testID, From: from, Wait: wait, Every: time.Millisecond,
		Lines: &Lines{Redact: hideTok, Agent: agent}, Show: func(s string) { shown.WriteString(s) }}
}

func TestFollowReadsToTheExit(t *testing.T) {
	f := &fakeLog{pieces: []string{"one\ntw", "o tok", "123\n", "last"}, ended: true}
	var shown strings.Builder
	res, err := follow(0, time.Second, false, &shown).Run(context.Background(), f.read)
	if err != nil || !res.Status.Ended() || res.Status.Exit != 3 {
		t.Fatalf("got %+v, %v", res, err)
	}
	if shown.String() != "one\ntwo [hidden]\nlast" || res.NextFrom != int64(len(f.log)) {
		t.Fatalf("shown %q, next_from %d", shown.String(), res.NextFrom)
	}
	// every read starts at a line start: the split token is read whole
	for _, from := range f.froms {
		if from != 0 && f.log[from-1] != '\n' {
			t.Fatalf("a read started inside a line at %d (%v)", from, f.froms)
		}
	}
}

// A run that ended is followed until its whole log is read, also when it
// is longer than one read.
// A run that ended while its output was still being written (partial)
// ends the follow, but its last line is held back like a running one: the
// offset to read on from stays at a line start, so a secret the writer had
// written only in part is never shown in two pieces that masking misses.
func TestFollowPartialHoldsTheOpenLine(t *testing.T) {
	f := &fakeLog{pieces: []string{"one\ntwo tok"}, ended: true, partial: true}
	var shown strings.Builder
	res, err := follow(0, time.Second, false, &shown).Run(context.Background(), f.read)
	if err != nil || !res.Status.Ended() || !res.Status.Partial {
		t.Fatalf("got %+v, %v", res, err)
	}
	if shown.String() != "one\n" || res.NextFrom != 4 {
		t.Fatalf("shown %q, next_from %d; want the whole lines only and the offset at a line start", shown.String(), res.NextFrom)
	}
	// the writer is done: the rest is read from the offset, the secret whole
	f.log, f.partial = "one\ntwo tok123\n", false
	shown.Reset()
	if _, err := follow(res.NextFrom, time.Second, false, &shown).Run(context.Background(), f.read); err != nil || shown.String() != "two [hidden]\n" {
		t.Fatalf("read on: %q, %v", shown.String(), err)
	}
}

func TestFollowReadsAnEndedLogToItsEnd(t *testing.T) {
	log := strings.Repeat("x\n", ReadMax/2) + "last\n"
	f := &fakeLog{pieces: []string{log}, ended: true, most: ReadMax}
	var shown strings.Builder
	res, err := follow(0, time.Second, false, &shown).Run(context.Background(), f.read)
	if err != nil || shown.String() != log || res.NextFrom != int64(len(log)) || len(f.froms) != 2 {
		t.Fatalf("shown %d bytes, next_from %d, reads %v, %v", shown.Len(), res.NextFrom, f.froms, err)
	}
}

func TestFollowFromAnOffset(t *testing.T) {
	f := &fakeLog{pieces: []string{"skip\nkeep\n"}, ended: true}
	var shown strings.Builder
	if _, err := follow(5, time.Second, false, &shown).Run(context.Background(), f.read); err != nil || shown.String() != "keep\n" {
		t.Fatalf("got %q, %v", shown.String(), err)
	}
}

func TestFollowWaitLimit(t *testing.T) {
	f := &fakeLog{pieces: []string{"a\nb"}}
	var shown strings.Builder
	res, err := follow(0, 30*time.Millisecond, false, &shown).Run(context.Background(), f.read)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "SESSION_WAIT_TIMEOUT" || oe.Exit != out.ExitTimeout {
		t.Fatalf("got %v", err)
	}
	if res.NextFrom != 2 || !strings.Contains(oe.Hint, "`komando host ssh exec web1 --attach "+testID+" --offset 2`") {
		t.Fatalf("next_from %d, hint %q", res.NextFrom, oe.Hint)
	}
}

func TestFollowWaitZeroReadsOnce(t *testing.T) {
	f := &fakeLog{pieces: []string{"a\n", "b\n"}}
	var shown strings.Builder
	_, err := follow(0, 0, false, &shown).Run(context.Background(), f.read)
	if len(f.froms) != 1 || shown.String() != "a\n" || err == nil {
		t.Fatalf("reads %v, shown %q, err %v", f.froms, shown.String(), err)
	}
}

// next_from stays at the start of a line an agent is not shown.
func TestFollowNextFromAtALineStart(t *testing.T) {
	long := strings.Repeat("z", LineMax+1)
	f := &fakeLog{pieces: []string{"ok\n" + long}}
	var shown strings.Builder
	res, _ := follow(0, 20*time.Millisecond, true, &shown).Run(context.Background(), f.read)
	if res.NextFrom != 3 || shown.String() != "ok\n"+hiddenLine {
		t.Fatalf("next_from %d, shown %q", res.NextFrom, shown.String())
	}
}

func TestFollowRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit int
		code string
	}{
		{"gone", ExitGone, "SESSION_FOLDER_MISSING"},
		{"unsafe", ExitUnsafe, "SESSION_FOLDER_DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var shown strings.Builder
			_, err := follow(0, time.Second, false, &shown).Run(context.Background(), (&fakeLog{exit: tc.exit}).read)
			var oe *out.Error
			if !errors.As(err, &oe) || oe.Code != tc.code {
				t.Fatalf("exit %d gave %v, want %s", tc.exit, err, tc.code)
			}
		})
	}
}

func TestTruncatedSaysAtLeast(t *testing.T) {
	if got := (Status{Truncated: 512}).TruncatedNote(); got != "at least 512 bytes past the log cap were dropped" {
		t.Fatalf("got %q", got)
	}
	if got := (Status{}).TruncatedNote(); got != "" {
		t.Fatalf("got %q with nothing dropped", got)
	}
}
