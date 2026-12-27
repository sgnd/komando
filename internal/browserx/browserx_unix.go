//go:build !windows

package browserx

// windowsBrowserRoots: Find looks in Windows folders only on Windows.
func windowsBrowserRoots() []browserRoot { return nil }

// browserSafe: no Windows browser counts outside Windows.
func browserSafe(browserCandidate) bool { return false }
