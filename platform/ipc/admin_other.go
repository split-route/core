//go:build !darwin && !linux

package ipc

func adminGID() (uint32, bool) { return 0, false }
