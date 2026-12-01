//go:build !darwin && !linux

package legacy

import "github.com/split-route/core/supervisor/api"

// Install is the state directory of an earlier version: only macOS had any.
type Install struct{ StateDir, RunDir string }

func (*Install) Cleanup() {}

func (*Install) Export() (api.LegacyState, error) {
	return api.LegacyState{Tunnels: map[string]api.LegacyTunnel{}, Subscriptions: map[string]api.LegacySub{}}, nil
}
