//go:build !darwin && !linux

package netx

// listenersKnown: this system does not tell komando which process listens
// on a port, so SocksHeld skips its check.
const listenersKnown = false

func childPIDs(int) []int { return nil }

func listensOn(int, int) bool { return false }
