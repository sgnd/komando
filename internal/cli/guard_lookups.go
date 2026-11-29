package cli

import (
	"os"
	"slices"
	"sync"
)

// lookups keeps, while a guard check runs (beginLookups), what the check
// reads from the system: a path with its links followed (realPath), a
// file's identity (statOf) and the komando programs (guardPrograms). A
// check reads the same few paths again for every word of a line, and on
// Windows each read is slow: following links opens every part of the
// path, and the search for komando tries every PATH folder with every
// PATHEXT extension, so a long line took seconds there. A check only reads
// files, so within it each answer stays the same.
var lookups struct {
	mu    sync.Mutex
	users int
	memo  *lookupMemo
	// reads counts the reads that reached the system while checks ran;
	// last is that count when the last check ended (the tests read it)
	reads, last int
}

// lookupMemo is what the running checks read from the system.
type lookupMemo struct {
	real     map[string]string
	stat     map[string]os.FileInfo
	progs    []string
	progsSet bool
}

// beginLookups starts keeping lookups for a check; the function it returns
// ends that, and the last end drops what was kept.
func beginLookups() (end func()) {
	lookups.mu.Lock()
	if lookups.users == 0 {
		lookups.memo = &lookupMemo{real: map[string]string{}, stat: map[string]os.FileInfo{}}
		lookups.reads = 0
	}
	lookups.users++
	lookups.mu.Unlock()
	return func() {
		lookups.mu.Lock()
		if lookups.users--; lookups.users == 0 {
			lookups.memo, lookups.last = nil, lookups.reads
		}
		lookups.mu.Unlock()
	}
}

// keptLookup is the answer for key in the table of the running checks,
// read with read the first time (and every time when no check runs).
func keptLookup[V any](table func(*lookupMemo) map[string]V, key string, read func(string) V) V {
	lookups.mu.Lock()
	m := lookups.memo
	if m != nil {
		if v, ok := table(m)[key]; ok {
			lookups.mu.Unlock()
			return v
		}
	}
	lookups.mu.Unlock()
	v := read(key)
	if m != nil {
		lookups.mu.Lock()
		table(m)[key] = v
		lookups.mu.Unlock()
	}
	return v
}

// keptPrograms is guardPrograms' answer for the running checks, found with
// find the first time.
func keptPrograms(find func() []string) []string {
	lookups.mu.Lock()
	m := lookups.memo
	if m != nil && m.progsSet {
		l := m.progs
		lookups.mu.Unlock()
		return slices.Clip(l)
	}
	lookups.mu.Unlock()
	l := find()
	if m != nil {
		lookups.mu.Lock()
		m.progs, m.progsSet = l, true
		lookups.mu.Unlock()
	}
	return slices.Clip(l)
}

// countRead notes one read of the system (followLinks, statFile,
// findGuardPrograms).
func countRead() {
	lookups.mu.Lock()
	lookups.reads++
	lookups.mu.Unlock()
}
