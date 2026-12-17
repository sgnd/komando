package store

import "sync/atomic"

var openTries atomic.Int64

// OpenTries is how many times this process has tried to open a store (a
// cached one handed out again does not count): a test keeps a command that
// needs none (status --changed) at none.
func OpenTries() int64 { return openTries.Load() }
