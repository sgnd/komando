//go:build !windows

package netx

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// AppChannelFD is the descriptor a desktop app passes its end of a
// socketpair on, for a sign-in it shows (--sign-in-to-app).
const AppChannelFD = 3

// passed are the descriptors the program that started komando passed open
// for an app channel: PrepareAppChannel saw them open before komando
// opened anything. AppChannel takes no other.
var passed = struct {
	sync.Mutex
	fds map[int]bool
}{fds: map[int]bool{}}

// PrepareAppChannel runs first in main. Only when args ask for an app
// channel (--sign-in-to-app before any --) it records whether fd was open
// at start, then sets close-on-exec on it: an inherited descriptor does
// not carry it, and Go's fork and exec hand every such descriptor to a
// child, so a session server, openconnect or a hook would hold the
// channel, could write to the app and would keep it from seeing komando
// end. Without the flag nothing is touched: a program that komando runs
// for the person (credential run -- gpg --passphrase-fd 3) still gets
// the fd 3 it was given.
func PrepareAppChannel(args []string, fd int) {
	if !AsksAppChannel(args) {
		return
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
		passed.Lock()
		passed.fds[fd] = true
		passed.Unlock()
	}
	syscall.CloseOnExec(fd)
}

// AsksAppChannel: args hold --sign-in-to-app (or =true and the other true
// spellings) before any --, where a program's own arguments start. The
// last copy of the flag decides, as it does for the command itself.
func AsksAppChannel(args []string) bool {
	on := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--sign-in-to-app" {
			on = true
		} else if v, ok := strings.CutPrefix(a, "--sign-in-to-app="); ok {
			b, err := strconv.ParseBool(v)
			on = err == nil && b
		}
	}
	return on
}

// ErrNotAppChannel is a descriptor that is not one end of a stream
// socketpair the program that started komando passed: not passed open at
// start, closed, a pipe, a file, a terminal or a datagram socket.
var ErrNotAppChannel = errors.New("not one end of a stream socketpair passed by the program that started komando")

// AppChannel takes fd as the app's channel: it must have been passed open
// (PrepareAppChannel) and be a stream socket. The connection is a pollable
// copy of it (so deadlines work), made close-on-exec; fd itself is closed.
func AppChannel(fd int) (net.Conn, error) {
	passed.Lock()
	ok := passed.fds[fd]
	delete(passed.fds, fd) // taken once
	passed.Unlock()
	if !ok {
		return nil, ErrNotAppChannel
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, ErrNotAppChannel
	}
	if t, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || t != unix.SOCK_STREAM {
		return nil, ErrNotAppChannel
	}
	f := os.NewFile(uintptr(fd), "sign-in-to-app")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, ErrNotAppChannel
	}
	return c, nil
}
