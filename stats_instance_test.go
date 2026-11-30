//go:build with_openvpn

package core

import (
	"testing"

	"github.com/split-route/core/config"
)

// Recording is opt-in: an engine started without it carries no tracker, turning it on restarts the engine (a tracker can only be
// attached as sing-box starts), and turning it off leaves the engine running with the tracker idle.
func TestInstanceStatsFollowTheConfig(t *testing.T) {
	cfg := baseConfig(t)
	cfg.WorkDir = shortDir(t)
	cfg.Inbound.Port = freePort(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office")}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if _, ok := e.Stats(); ok {
		t.Error("an engine that was not asked to record has stats")
	}
	if e.stats != nil {
		t.Error("a tracker is attached to an engine that does not record")
	}

	cfg.Stats = true
	if restarted, err := e.Reload(cfg); err != nil || !restarted {
		t.Fatalf("turning recording on: restarted %v, %v", restarted, err)
	}
	s, ok := e.Stats()
	if !ok || s.Since.IsZero() || s.DirectDown != 0 || s.ProxyUp != 0 {
		t.Errorf("after turning it on: %+v %v", s, ok)
	}

	cfg.Stats = false
	if restarted, err := e.Reload(cfg); err != nil || restarted {
		t.Fatalf("turning recording off: restarted %v, %v", restarted, err)
	}
	if _, ok := e.Stats(); ok {
		t.Error("stats are reported after recording was turned off")
	}
	cfg.Stats = true
	if restarted, err := e.Reload(cfg); err != nil || restarted {
		t.Errorf("turned on again while the tracker is still attached: restarted %v, %v", restarted, err)
	}
	if _, ok := e.Stats(); !ok {
		t.Error("no stats after turning recording on again")
	}
}
