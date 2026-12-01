// Package netbind binds sockets to the physical interface, so a probe measures the network and not the tunnel (or loops back
// into the tunnel) while the engine's tun is up. It implements supervisor.Network.
package netbind

import (
	"context"
	"net/netip"
	"syscall"
	"time"
)

// Network is the OS's answer; the zero value is ready.
type Network struct{}

// PhysicalInterface is the index the machine reaches the internet by, outside the tun.
func (Network) PhysicalInterface() (int, error) { return physicalInterface() }

// BindControl is a net.Dialer Control that binds a socket to the interface; nil binds nothing.
func (Network) BindControl(ifIndex int) func(network, address string, c syscall.RawConn) error {
	return bindControl(ifIndex)
}

// Ping sends one echo to ip, bound to the interface.
func (Network) Ping(ctx context.Context, ip netip.Addr, bound int) (time.Duration, error) {
	return pingOnce(ctx, ip, bound)
}
