package engine

import (
	"os"
	"os/user"
	"runtime"
	"strconv"
)

// OSUser is the computer account komando runs as, from the system's user
// database, else its number; never from the environment (user.Current
// falls back to $USER on Unix). Windows has no uid: there user.Current
// reads the account from the process's own token.
func OSUser() string {
	if runtime.GOOS == "windows" {
		if u, err := user.Current(); err == nil {
			return u.Username
		}
		return "unknown"
	}
	uid := strconv.Itoa(os.Getuid())
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return "uid " + uid
}
