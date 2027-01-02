//go:build !linux

package daemon

import "net"

// peerUID reports that peer credentials are not available on this platform.
func peerUID(net.Conn) (uint32, bool, error) {
	return 0, false, nil
}
