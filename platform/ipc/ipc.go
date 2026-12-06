// Package ipc is how the app reaches the privileged service on a desktop: a local socket whose peer is authenticated by the
// kernel, serving the gRPC API of supervisor/api. The file mode of the socket is a second layer, never the only one.
package ipc

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/credentials"
)

// Peer is who is on the other end of a local socket, as the kernel reports it.
type Peer struct {
	UID    uint32
	Groups []uint32 // the peer's groups where the OS reports them (macOS); Linux gives the primary group only
	PID    int32    // 0 where the OS doesn't report it
}

// HasGroup reports whether the peer is in group gid.
func (p Peer) HasGroup(gid uint32) bool {
	for _, g := range p.Groups {
		if g == gid {
			return true
		}
	}
	return false
}

// Allow decides whether a peer may use the service.
type Allow func(Peer) bool

// AuthInfo is what a handler can read from the connection's credentials.
type AuthInfo struct{ Peer Peer }

// AuthType implements credentials.AuthInfo.
func (AuthInfo) AuthType() string { return "local-peer" }

// Credentials returns transport credentials for a server on a unix socket: a connection whose peer is not allowed is closed
// during the handshake, before any request is read. There is no encryption: the socket never leaves the machine.
func Credentials(allow Allow) credentials.TransportCredentials { return peerCreds{allow} }

var errNotLocal = errors.New("ipc: the connection is not a local socket")

type peerCreds struct{ allow Allow }

func (c peerCreds) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	p, err := peerOf(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if c.allow == nil || !c.allow(p) {
		conn.Close()
		return nil, nil, errors.New("ipc: peer not allowed")
	}
	return conn, AuthInfo{p}, nil
}

// ClientHandshake lets a Go client (a test, a CLI) use the same credentials type: it checks nothing, the server does.
func (peerCreds) ClientHandshake(_ context.Context, _ string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return conn, AuthInfo{}, nil
}

func (peerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "local-peer"}
}
func (c peerCreds) Clone() credentials.TransportCredentials { return c }
func (peerCreds) OverrideServerName(string) error           { return nil }

// RootOrConsoleUser is the policy of the desktop service: root, and on macOS the user logged in at the console. Not the whole admin
// group: an admin account's other processes could otherwise reconfigure the tunnel and the kill switch without a password (sudo asks
// for one). The socket's own mode (root:admin, 0660) still keeps every non-admin account out first.
func RootOrConsoleUser() Allow {
	return func(p Peer) bool {
		if p.UID == 0 {
			return true
		}
		console, ok := consoleUID()
		return ok && p.UID == console
	}
}
