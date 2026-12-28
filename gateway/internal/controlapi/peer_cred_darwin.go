//go:build darwin

package controlapi

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	darwinSOLLocal      = 0
	darwinLocalPeerCred = 0x001
	darwinLocalPeerPID  = 0x002
	darwinXucredVersion = 0
	darwinMaxGroups     = 16
)

type darwinXucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	_       [2]byte
	Groups  [darwinMaxGroups]uint32
}

type ownerPeerCredentials struct {
	Supported bool
	Valid     bool
	UID       uint32
	PID       int
	Groups    []uint32
}

func (c ownerPeerCredentials) hasGID(target uint32) bool {
	for _, g := range c.Groups {
		if g == target {
			return true
		}
	}
	return false
}

func readUnixPeerCredentials(conn net.Conn) (ownerPeerCredentials, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		// In-memory net.Pipe() connections used in unit tests are not kernel
		// AF_UNIX sockets; callers can inject custom peerCreds hooks when
		// testing unauthorized credentials over non-AF_UNIX transports.
		return ownerPeerCredentials{Supported: false}, nil
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return ownerPeerCredentials{}, err
	}
	var creds ownerPeerCredentials
	var optErr error
	if controlErr := rawConn.Control(func(fd uintptr) {
		var xu darwinXucred
		length := uint32(unsafe.Sizeof(xu))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(darwinSOLLocal),
			uintptr(darwinLocalPeerCred),
			uintptr(unsafe.Pointer(&xu)),
			uintptr(unsafe.Pointer(&length)),
			0,
		)
		if errno != 0 {
			optErr = errno
			return
		}
		if xu.Version != darwinXucredVersion || xu.NGroups < 0 {
			optErr = fmt.Errorf("invalid peer credential structure version=%d ngroups=%d", xu.Version, xu.NGroups)
			return
		}
		n := int(xu.NGroups)
		if n > darwinMaxGroups {
			n = darwinMaxGroups
		}
		groups := make([]uint32, n)
		copy(groups, xu.Groups[:n])
		pid, pidErr := syscall.GetsockoptInt(int(fd), darwinSOLLocal, darwinLocalPeerPID)
		if pidErr != nil {
			pid = 0
		}
		creds = ownerPeerCredentials{
			Supported: true,
			Valid:     true,
			UID:       xu.UID,
			PID:       pid,
			Groups:    groups,
		}
	}); controlErr != nil {
		return ownerPeerCredentials{}, controlErr
	}
	if optErr != nil {
		return ownerPeerCredentials{}, optErr
	}
	return creds, nil
}
