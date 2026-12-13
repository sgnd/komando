//go:build !windows

package netx

import (
	"errors"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// AppChannelFD is the descriptor a desktop app passes its end of a
// socketpair on, for a sign-in it shows (--sign-in-to-app).
const AppChannelFD = 3

// KeepFromChildren sets close-on-exec on fd (the app channel's descriptor)
// before anything can start a child. An inherited descriptor
// does not carry it, and Go's fork and exec hand every such descriptor to
// a child: a session server, openconnect or a hook would hold the channel,
// could write to the app and would keep it from seeing komando end. A
// descriptor that is not open is left as it is.
func KeepFromChildren(fd int) { syscall.CloseOnExec(fd) }

// ErrNotAppChannel is a descriptor that is not one end of a stream
// socketpair: closed, a pipe, a file, a terminal or a datagram socket.
var ErrNotAppChannel = errors.New("not one end of a stream socketpair")

// AppChannel takes fd as the app's channel: it must be a stream socket.
// The connection is a pollable copy of it (so deadlines work), made
// close-on-exec; fd itself is closed.
func AppChannel(fd int) (net.Conn, error) {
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
