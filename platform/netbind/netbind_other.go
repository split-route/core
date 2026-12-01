//go:build !darwin

package netbind

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"time"
)

// ponytail: only macOS binds sockets to the interface and pings. Elsewhere there is no interface (the supervisor then probes
// unbound) and no ping. Linux is next: SO_BINDTODEVICE with a netlink default-route lookup. Windows: IP_UNICAST_IF.

func physicalInterface() (int, error) { return 0, nil }

func bindControl(int) func(network, address string, c syscall.RawConn) error { return nil }

func pingOnce(context.Context, netip.Addr, int) (time.Duration, error) {
	return 0, errors.New("ping isn't supported on this system")
}
