//go:build with_openvpn

package core

import (
	"testing"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
)

// sing-box must accept the route rules a list with route-level fields makes: Validate and the builder don't know its schema.
// The control: the same engine refuses a rule with a protocol it doesn't know (checked in TestMatchValuesAreValidatedByConfig).
func TestInstanceStartsWithListsThatMatchTheTraffic(t *testing.T) {
	cfg := config.Config{
		Tunnels: []config.Tunnel{{ID: "a", Name: "A", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":9}`)}},
		WorkDir: shortDir(t),
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
		Lists: []config.List{
			{ID: "torrent", Name: "Torrent", Action: rules.Block, Match: &config.RouteMatch{Protocol: []string{"bittorrent"}}},
			{ID: "v6", Name: "V6", Action: rules.Direct, Match: &config.RouteMatch{IPVersion: 6, Invert: true}},
			{ID: "mixed", Name: "Mixed", Action: rules.Tunnel, Match: &config.RouteMatch{Protocol: []string{"tls", "quic"}, Client: []string{"chromium"}, IPVersion: 4, HasSet: true}},
			{ID: "both", Name: "Both", Action: rules.Block, Match: &config.RouteMatch{Protocol: []string{"stun"}, And: true, Invert: true, HasSet: true}},
		},
	}
	dir := ruleset.Dir(cfg.WorkDir)
	for _, id := range []string{"mixed", "both"} {
		if _, err := ruleset.Write(dir, id, rules.Direct, rules.Entries{Suffixes: []string{"example.com"}}); err != nil {
			t.Fatal(err)
		}
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatalf("the engine refused the rules: %v", err)
	}
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
}
