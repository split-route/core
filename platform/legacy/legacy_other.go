//go:build !darwin && !linux

package legacy

// Install is the state directory of an earlier version: only macOS had any.
type Install struct{ StateDir, RunDir string }

func (*Install) Cleanup() {}
