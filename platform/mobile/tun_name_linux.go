package mobile

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// tunName is the interface name of the tunnel behind fd (TUNGETIFF).
func tunName(fd int32) (string, error) {
	var ifr [unix.IFNAMSIZ + 64]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNGETIFF), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		return "", fmt.Errorf("name of the tun device: %w", syscall.Errno(errno))
	}
	return unix.ByteSliceToString(ifr[:]), nil
}
