//go:build !linux && !windows

package mobile

import "errors"

func tunName(int32) (string, error) { return "", errors.New("mobile: the tunnel is Android's (Linux)") }
