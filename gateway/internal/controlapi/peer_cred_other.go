//go:build !darwin

package controlapi

import "net"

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

func readUnixPeerCredentials(_ net.Conn) (ownerPeerCredentials, error) {
	return ownerPeerCredentials{Supported: false}, nil
}
