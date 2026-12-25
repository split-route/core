package core

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// interfaceKind asks the kernel what an interface is for (SIOCGIFFUNCTIONALTYPE). "" when it is none of config.NetworkTypes.
func interfaceKind(name string) string {
	const siocgIfFunctionalType = 0xc02069ad // _IOWR('i', 173, struct ifreq)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	var req struct {
		name [unix.IFNAMSIZ]byte
		kind uint32
		_    [12]byte
	}
	if len(name) >= len(req.name) {
		return ""
	}
	copy(req.name[:], name)
	//nolint:staticcheck // x/sys has no wrapper for this request
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), siocgIfFunctionalType, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return ""
	}
	switch req.kind { // net/if.h's IFRTYPE_FUNCTIONAL_*
	case 2:
		return "ethernet"
	case 3:
		return "wifi"
	case 5:
		return "cellular"
	}
	return ""
}
