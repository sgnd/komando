package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// lookups keeps, while a guard check runs (beginLookups), what the check
// reads from the system: where the existing part of a path ends and its
// links lead (linkEndOf), a file's identity (statOf) and the komando
// programs (guardPrograms). A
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
	ends     map[string]linkEnd
	stat     map[string]os.FileInfo
	progs    []string
	progsSet bool
}

// beginLookups starts keeping lookups for a check; the function it returns
// ends that, and the last end drops what was kept.
func beginLookups() (end func()) {
	lookups.mu.Lock()
	if lookups.users == 0 {
		lookups.memo = &lookupMemo{ends: map[string]linkEnd{}, stat: map[string]os.FileInfo{}}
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

// evalLinks is filepath.EvalSymlinks, counted as a read of the system.
func evalLinks(p string) (string, error) {
	countRead()
	return filepath.EvalSymlinks(p)
}

// linkEnd says where the existing part of a path ends: its first n bytes
// name a folder or file that exists, whose real path is real; the rest
// does not exist.
type linkEnd struct {
	real string
	n    int
}

// linkEndOf is the linkEnd of the clean absolute path p. It reads p, then
// walks up to the first folder whose end is known (or that exists, or the
// root) and back down: a folder below a missing one is missing without a
// read. A running check keeps the end of each folder it passed, keyed by
// the folder's part of p (no copy), so a line that names ever deeper paths
// reads each folder once, and a deep path costs memory in its length.
func linkEndOf(p string) linkEnd {
	lookups.mu.Lock()
	m := lookups.memo
	lookups.mu.Unlock()
	known := func(q string) (linkEnd, bool) {
		if m == nil {
			return linkEnd{}, false
		}
		lookups.mu.Lock()
		defer lookups.mu.Unlock()
		e, ok := m.ends[q]
		return e, ok
	}
	keep := func(q string, e linkEnd) {
		if m != nil {
			lookups.mu.Lock()
			m.ends[q] = e
			lookups.mu.Unlock()
		}
	}
	if e, ok := known(p); ok {
		return e
	}
	if real, err := evalLinks(p); err == nil {
		e := linkEnd{real, len(p)}
		keep(p, e)
		return e
	}
	// up: p is missing; find the deepest folder above it with a known end
	top := parentPath(p)
	e, ok := known(top)
	for !ok {
		if up := parentPath(top); up != top {
			top = up
			e, ok = known(top)
			continue
		}
		e, ok = linkEnd{top, len(top)}, true // the root
		if real, err := evalLinks(top); err == nil {
			e.real = real
		}
		keep(top, e)
	}
	// down: each folder from top to p, read only while the one above exists
	for i := len(top); i < len(p); {
		j := i
		if p[j] == filepath.Separator {
			j++
		}
		end := len(p)
		if k := strings.IndexByte(p[j:], filepath.Separator); k >= 0 {
			end = j + k
		}
		q := p[:end]
		if e.n == i && end < len(p) { // the folder above q exists; p itself was read above
			if real, err := evalLinks(q); err == nil {
				e = linkEnd{real, end}
			}
		}
		keep(q, e)
		i = end
	}
	return e
}

// parentPath is the folder of the clean absolute path p, a part of p (no
// copy), or p when p is the root.
func parentPath(p string) string {
	root := len(filepath.VolumeName(p)) + 1
	if len(p) <= root {
		return p
	}
	k := strings.LastIndexByte(p, filepath.Separator)
	if k < root {
		return p[:root]
	}
	return p[:k]
}
