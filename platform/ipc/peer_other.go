//go:build !linux && !darwin

package ipc

import (
	"errors"
	"net"
)

// ponytail: Windows has no peer credentials on a local socket here. The desktop service there uses a named pipe with an
// ACL (not written yet); until then every connection is refused, never allowed.
func peerOf(net.Conn) (Peer, error) {
	return Peer{}, errors.New("ipc: no peer authentication on this platform")
}
