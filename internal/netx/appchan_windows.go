package netx

import (
	"errors"
	"net"
)

// AppChannelFD is the descriptor a desktop app passes its end of a
// socketpair on; Windows has no app that does (--sign-in-to-app is
// refused there before this is reached).
const AppChannelFD = 3

// PrepareAppChannel does nothing on Windows: a handle is inherited only
// when it is listed for the child.
func PrepareAppChannel([]string, int) {}

// ErrNotAppChannel: no app channel on Windows.
var ErrNotAppChannel = errors.New("not one end of a stream socketpair passed by the program that started komando")

// AppChannel is not available on Windows.
func AppChannel(int) (net.Conn, error) { return nil, ErrNotAppChannel }
