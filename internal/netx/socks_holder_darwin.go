package netx

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// listenersKnown: this system tells which process listens on a port.
const listenersKnown = true

// childPIDs are the processes whose parent is pid (kern.proc.all).
func childPIDs(pid int) []int {
	ps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}
	var out []int
	for _, p := range ps {
		if int(p.Eproc.Ppid) == pid && int(p.Proc.P_pid) != pid {
			out = append(out, int(p.Proc.P_pid))
		}
	}
	return out
}

// proc_info(2), as libproc's proc_pidinfo and proc_pidfdinfo call it
// (sys/proc_info.h).
const (
	sysProcInfo         = 336
	procInfoCallPidinfo = 2
	procInfoCallFdinfo  = 3
	procPidListFDs      = 1
	procPidFDSocketInfo = 3
	proxFDTypeSocket    = 2
	sockinfoTCP         = 2
	tcpStateListen      = 1
	// offsets in struct socket_fdinfo: proc_fileinfo (24 bytes), then
	// socket_info: soi_kind at 232, soi_proto at 240, whose tcp_sockinfo
	// starts with in_sockinfo (insi_lport at 4, 80 bytes) and then tcpsi_state
	offKind     = 24 + 232
	offLport    = 24 + 240 + 4
	offTCPState = 24 + 240 + 80
	fdinfoSize  = 1024 // at least sizeof(struct socket_fdinfo)
)

func procInfo(call, pid, flavor int, arg uint64, buf []byte) (int, bool) {
	n, _, e := syscall.Syscall6(sysProcInfo, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return int(n), e == 0
}

// listensOn: pid holds a listening TCP socket on port.
func listensOn(pid, port int) bool {
	fds := make([]byte, 8*1024) // struct proc_fdinfo {int32 fd; uint32 type}
	n, ok := procInfo(procInfoCallPidinfo, pid, procPidListFDs, 0, fds)
	if !ok || n <= 0 || n > len(fds) {
		return false
	}
	si := make([]byte, fdinfoSize)
	for i := 0; i+8 <= n; i += 8 {
		if binary.LittleEndian.Uint32(fds[i+4:]) != proxFDTypeSocket {
			continue
		}
		fd := int32(binary.LittleEndian.Uint32(fds[i:]))
		m, ok := procInfo(procInfoCallFdinfo, pid, procPidFDSocketInfo, uint64(fd), si)
		if !ok || m < offTCPState+4 {
			continue
		}
		if int32(binary.LittleEndian.Uint32(si[offKind:])) != sockinfoTCP ||
			int32(binary.LittleEndian.Uint32(si[offTCPState:])) != tcpStateListen {
			continue
		}
		// insi_lport holds the port in network order in its low 16 bits
		if lp := binary.BigEndian.Uint16(si[offLport : offLport+2]); int(lp) == port {
			return true
		}
	}
	return false
}
