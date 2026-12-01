//go:build darwin || linux

package legacy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/split-route/core/supervisor/api"
)

// Export hands the app what versions before 0.3 kept in root-only files
// (profiles, link options, subscription addresses), because the app owns them
// now. It reads; it deletes nothing, so a failed move can be run again.
func (a *Install) Export() (api.LegacyState, error) {
	st := api.LegacyState{Tunnels: map[string]api.LegacyTunnel{}, Subscriptions: map[string]api.LegacySub{}}
	dirs, _ := filepath.Glob(filepath.Join(a.tunnelsDir(), "*"))
	for _, d := range dirs {
		id := filepath.Base(d)
		if !isDigits(id) {
			continue // net-*.json undo lists
		}
		var t api.LegacyTunnel
		if b, err := os.ReadFile(filepath.Join(d, "profile.ovpn")); err == nil {
			t.Profile = string(b)
		}
		if b, err := os.ReadFile(filepath.Join(d, "options.json")); err == nil {
			t.Options = string(b)
		}
		if t.Profile != "" || t.Options != "" {
			st.Tunnels[id] = t
		}
	}
	dirs, _ = filepath.Glob(filepath.Join(a.StateDir, "subscriptions", "*"))
	for _, d := range dirs {
		id := filepath.Base(d)
		b, err := os.ReadFile(filepath.Join(d, "url"))
		if err != nil || !isDigits(id) {
			continue
		}
		s := api.LegacySub{URL: strings.TrimSpace(string(b))}
		if b, err := os.ReadFile(filepath.Join(d, "info.json")); err == nil {
			var u api.Usage
			if json.Unmarshal(b, &u) == nil {
				s.Usage = &u
			}
		}
		st.Subscriptions[id] = s
	}
	return st, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
