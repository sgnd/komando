package cli

import (
	"fmt"
	"time"
)

// backupStamp is the UTC time in a backup's name when PATH.bak is taken.
const backupStamp = "20060102T150405Z"

// backupName is the name a new backup of p gets: PATH.bak, or when that is
// taken (an earlier backup, or one a person made) PATH.bak.<UTC time>, then
// PATH.bak.<UTC time>-2 and so on. A backup is never overwritten.
func backupName(p string, now time.Time, taken func(string) bool) string {
	b := p + ".bak"
	if !taken(b) {
		return b
	}
	ts := b + "." + now.UTC().Format(backupStamp)
	b = ts
	for n := 2; taken(b); n++ {
		b = fmt.Sprintf("%s-%d", ts, n)
	}
	return b
}
