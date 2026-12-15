//go:build !linux

package control

import "net"

// peerUID can't tell who connected on this system.
func peerUID(net.Conn) int { return -1 }
