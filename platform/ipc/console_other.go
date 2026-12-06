//go:build !darwin

package ipc

// consoleUID: only macOS has a console user the service trusts; elsewhere only root may connect.
func consoleUID() (uint32, bool) { return 0, false }
