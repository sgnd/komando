//go:build windows

package term

import (
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// screenSys is what a Windows screen keeps: the console in raw mode (the
// logic is in winconsole.go), what puts the output mode back, and the
// signals it watches.
type screenSys struct {
	con        *winConsole
	restoreOut func()
	sigs       chan os.Signal
	stop       chan struct{}
}

// outFile is the file the screen draws on: out when it is a file, else
// standard output (the caller has already found that it is a terminal).
// A file that is no console fails ConsoleVT, and the screen says
// ErrNoScreen.
func outFile(out io.Writer) *os.File {
	if f, ok := out.(*os.File); ok {
		return f
	}
	return os.Stdout
}

// open puts the console input in raw mode with escape sequences in, turns
// escape sequences on for the output and bracketed paste on, and watches
// the signals a Windows console sends: Ctrl-Break (os.Interrupt) and the
// close, logoff and shutdown events (SIGTERM). With raw mode on, Ctrl-C
// comes as a key. A console that cannot do this (older than Windows 10,
// not a console) says ErrNoScreen and leaves everything as it was.
func (s *Screen) open() error {
	if !VTOK {
		return ErrNoScreen
	}
	out := outFile(s.out)
	ok, restoreOut := ConsoleVT(int(out.Fd()))
	if !ok {
		return ErrNoScreen
	}
	con, err := openWinConsole(&realConsole{in: windows.Handle(s.in.Fd()), out: windows.Handle(out.Fd())})
	if err != nil {
		restoreOut()
		return err
	}
	s.sys = screenSys{con: con, restoreOut: restoreOut, sigs: make(chan os.Signal, 4), stop: make(chan struct{})}
	s.raw = true
	_, _ = io.WriteString(s.out, screenOn)
	signal.Notify(s.sys.sigs, os.Interrupt, syscall.SIGTERM)
	go s.sys.watch(s)
	return nil
}

// watch ends the screen on a signal: the console is put back first, then
// the process ends.
func (sys *screenSys) watch(s *Screen) {
	select {
	case <-sys.stop:
	case sig := <-sys.sigs:
		s.Restore()
		endOnSignal(sig)
	}
}

// restore puts the console back and stops watching signals. Called with
// s.mu held, once.
func (sys *screenSys) restore(s *Screen) {
	signal.Stop(sys.sigs)
	close(sys.stop)
	sys.con.restore()
	sys.restoreOut()
}

func (sys *screenSys) wait(s *Screen, d time.Duration) (ready, resized bool, err error) {
	return sys.con.wait(d)
}

func (sys *screenSys) read(s *Screen, buf []byte) (int, error) { return sys.con.read(buf) }

// Size is the window's width and height; 0, 0 when it cannot be read.
func (s *Screen) Size() (w, h int) { return s.sys.con.size() }

// Suspend does nothing: a Windows console has no Ctrl-Z job control.
func (s *Screen) Suspend() error { return nil }
