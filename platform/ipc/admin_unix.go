//go:build darwin || linux

package ipc

import (
	"os/user"
	"runtime"
	"strconv"
)

func adminGID() (uint32, bool) {
	if runtime.GOOS != "darwin" {
		return 0, false
	}
	g, err := user.LookupGroup("admin")
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(g.Gid, 10, 32)
	return uint32(n), err == nil
}
