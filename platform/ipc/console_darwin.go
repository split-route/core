package ipc

import (
	"os"
	"syscall"
)

// consoleUID is the user logged in at the console: the owner of /dev/console. It changes with fast user switching, so it is read for
// every connection, never cached.
func consoleUID() (uint32, bool) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
