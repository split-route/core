//go:build darwin || linux

package ipc

import (
	"net"
	"os"
	"os/user"
	"strconv"
)

// SockPath is the socket's path of the service called name on goos.
func SockPath(goos, name string) string {
	if goos == "darwin" {
		return "/var/run/" + name + ".sock"
	}
	return "/run/" + name + ".sock"
}

// Listen opens the control socket. On macOS members of the admin group may
// connect (they can sudo anyway); elsewhere only root.
func Listen(goos, name string) (net.Listener, error) {
	p := SockPath(goos, name)
	_ = os.Remove(p) // stale socket from a crash; watch holds the lock, so no other daemon owns it
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if goos == "darwin" {
		if g, err := user.LookupGroup("admin"); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil && os.Chown(p, 0, gid) == nil {
				mode = 0o660
			}
		}
	}
	if err := os.Chmod(p, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}
