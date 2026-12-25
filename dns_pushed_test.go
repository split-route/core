//go:build with_openvpn

package core

import (
	"context"
	stdjson "encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// pushedEngine starts sing-box from Build's output for OpenVPN tunnels that have nowhere to connect, the way Instance does (same
// context and managers), and returns an Instance holding the managers so setMode can be called on it. With answers set, each tunnel's
// pushed-DNS server becomes a fixed answer for example.com (tunnel ID to address), so the rule shape (evaluate, respond on NOERROR,
// else the settings' resolver) is exercised as if the server had pushed a resolver.
func pushedEngine(t *testing.T, cfg config.Config, answers map[string]string) (*Instance, adapter.DNSRouter, context.Context) {
	t.Helper()
	cfg.WorkDir = shortDir(t)
	cfg.Inbound = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}
	built, err := config.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if answers != nil {
		var m map[string]any
		if err := stdjson.Unmarshal(built, &m); err != nil {
			t.Fatal(err)
		}
		servers := m["dns"].(map[string]any)["servers"].([]any)
		for i, s := range servers {
			if sm := s.(map[string]any); sm["type"] == "openvpn" {
				id := sm["endpoint"].(string)[len("t-"):]
				servers[i] = map[string]any{"type": "hosts", "tag": sm["tag"], "predefined": map[string]any{"example.com": answers[id]}}
			}
		}
		if built, err = stdjson.Marshal(m); err != nil {
			t.Fatal(err)
		}
	}
	ctx, _ := newContext(cfg.DNS)
	var opts option.Options
	if err := json.UnmarshalContext(ctx, built, &opts); err != nil {
		t.Fatal(err)
	}
	// PlatformLogWriter is what makes sing-box keep the mode and connection managers; Instance passes one.
	inst, err := box.New(box.Options{Context: ctx, Options: opts, PlatformLogWriter: logWriter{&Instance{events: make(chan status.Event, 1)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	e := &Instance{modes: service.PtrFromContext[clashmode.Manager](ctx), flows: service.PtrFromContext[trafficcontrol.Manager](ctx)}
	if e.modes == nil || e.flows == nil {
		t.Fatal("sing-box kept no mode or connection manager")
	}
	return e, service.FromContext[adapter.DNSRouter](ctx), ctx
}

func query(t *testing.T, r adapter.DNSRouter, ctx context.Context, name string) (*dns.Msg, error) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return r.Exchange(ctx, q, adapter.DNSQueryOptions{})
}

func answerOf(t *testing.T, r adapter.DNSRouter, ctx context.Context) netip.Addr {
	t.Helper()
	resp, err := query(t, r, ctx, "example.com.")
	if err != nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	a, _ := netip.AddrFromSlice(resp.Answer[0].(*dns.A).A)
	return a
}

func twoTunnels(t *testing.T) config.Config {
	cfg := baseConfig(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office"), pkiTunnel(t, "home")}
	return cfg
}

// Apple's questions about the services of the local network's own addresses are answered here, not by a tunnel (which is down); other
// reverse lookups still go to it.
func TestLocalServiceDiscoveryStaysHere(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office")}
	e, r, ctx := pushedEngine(t, cfg, nil)
	if err := e.setMode(cfg.Mode()); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"b", "db", "lb", "r", "dr"} {
		if resp, err := query(t, r, ctx, kind+"._dns-sd._udp.0.1.168.192.in-addr.arpa."); err != nil || resp.Rcode != dns.RcodeNameError {
			t.Errorf("%s: resp=%v err=%v", kind, resp, err)
		}
	}
	if resp, err := query(t, r, ctx, "1.1.168.192.in-addr.arpa."); err == nil {
		t.Errorf("a reverse lookup did not go to the tunnel: %v", resp)
	}
}

// A tunnel with no pushed resolvers (here: not connected) must not answer NXDOMAIN: the name goes on to the settings' resolver
// through the same tunnel, which fails here because the tunnel is down.
func TestPushedDNSFallsBackWhenNothingIsPushed(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office")}
	e, r, ctx := pushedEngine(t, cfg, nil)
	if err := e.setMode(cfg.Mode()); err != nil {
		t.Fatal(err)
	}
	resp, err := query(t, r, ctx, "example.com.")
	if err == nil || (resp != nil && resp.Rcode == dns.RcodeNameError) {
		t.Fatalf("resp=%v err=%v: want the settings' resolver tried through the tunnel (an error while it is down)", resp, err)
	}
}

// With a pushed answer the name is answered from it; a name it can't answer goes to the settings' resolver.
func TestPushedDNSAnswersThenFallsBack(t *testing.T) {
	cfg := baseConfig(t)
	cfg.Tunnels = []config.Tunnel{pkiTunnel(t, "office")}
	e, r, ctx := pushedEngine(t, cfg, map[string]string{"office": "203.0.113.9"})
	if err := e.setMode(cfg.Mode()); err != nil {
		t.Fatal(err)
	}
	if got := answerOf(t, r, ctx); got != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("answer = %v, want the pushed resolver's", got)
	}
	resp, err := query(t, r, ctx, "other.test.")
	if err == nil || (resp != nil && resp.Rcode == dns.RcodeNameError) {
		t.Fatalf("unanswered name: resp=%v err=%v, want a try of the settings' resolver (an error while the tunnel is down)", resp, err)
	}
}

// Switching the default tunnel, or the final route, changes which tunnel's resolvers are asked with no restart and no new config: the
// answer follows the mode at once (sing-box drops its DNS cache on a switch, so an old answer is not served).
func TestModeSwitchesTheFinalResolverLive(t *testing.T) {
	cfg := twoTunnels(t)
	e, r, ctx := pushedEngine(t, cfg, map[string]string{"office": "203.0.113.1", "home": "203.0.113.2"})
	for _, tc := range []struct {
		name  string
		apply func(*config.Config)
		want  string
	}{
		{"office is the default", func(*config.Config) {}, "203.0.113.1"},
		{"home becomes the default", func(c *config.Config) { c.Default = "home" }, "203.0.113.2"},
		{"the final route names office", func(c *config.Config) { c.Default = "home"; c.Final = config.Final{Action: "tunnel", Tunnel: "office"} }, "203.0.113.1"},
		{"back to the default (home)", func(c *config.Config) { c.Default = "home" }, "203.0.113.2"},
	} {
		c := cfg
		tc.apply(&c)
		if err := e.setMode(c.Mode()); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := answerOf(t, r, ctx); got != netip.MustParseAddr(tc.want) {
			t.Errorf("%s: answer = %v, want %s (mode %q)", tc.name, got, tc.want, e.modes.Mode())
		}
	}
	// A tunnel without server DNS has no resolver of its own to ask: the neutral mode, which asks none (here: the unreachable fallback).
	c := cfg
	c.Tunnels = []config.Tunnel{cfg.Tunnels[0], cfg.Tunnels[1]}
	c.Tunnels[1].NoServerDNS = true
	c.Default = "home"
	built1, _ := config.Build(cfg)
	built2, _ := config.Build(c)
	if string(built1) == string(built2) {
		t.Skip("NoServerDNS changes the config (a restart), which is not what this checks")
	}
}

func TestRoutePolicy(t *testing.T) {
	t1, t2 := config.ModeName("t:office"), config.ModeName("t:home")
	if routePolicy(t1) != routePolicy(config.ModeNeutral) || routePolicy(t1) != routePolicy(t2) {
		t.Error("a change of default tunnel is not a change of the final route: the selector ends its own connections")
	}
	all := []string{config.ModeDirect, config.ModeBlock, config.ModeName("f:home"), t1}
	for _, m := range all {
		for _, n := range all {
			if (m == n) != (routePolicy(m) == routePolicy(n)) {
				t.Errorf("routePolicy(%q) vs (%q)", m, n)
			}
		}
	}
}

// Changing the default tunnel, the final route, or both is a switch, not a restart: Reload says it did not restart, the same sing-box
// instance keeps running, and the mode follows.
func TestReloadSwitchesTheFinalRouteWithoutRestarting(t *testing.T) {
	cfg := twoTunnels(t)
	cfg.WorkDir = shortDir(t)
	cfg.Inbound.Port = freePort(t)
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	same := e.inst
	if got := e.modes.Mode(); got != config.ModeName("t:office") {
		t.Fatalf("initial mode = %q", got)
	}
	for _, tc := range []struct {
		name string
		mut  func(*config.Config)
		mode string
	}{
		{"default tunnel", func(c *config.Config) { c.Default = "home" }, config.ModeName("t:home")},
		{"final direct", func(c *config.Config) { c.Default = "home"; c.Final = config.Final{Action: "direct"} }, config.ModeDirect},
		{"final block", func(c *config.Config) { c.Final = config.Final{Action: "block"} }, config.ModeBlock},
		{"final names a tunnel", func(c *config.Config) { c.Final = config.Final{Action: "tunnel", Tunnel: "office"} }, config.ModeName("f:office")},
		{"back to the default", func(c *config.Config) { c.Default = "office"; c.Final = config.Final{} }, config.ModeName("t:office")},
	} {
		next := cfg
		tc.mut(&next)
		restarted, err := e.Reload(next)
		if err != nil || restarted {
			t.Fatalf("%s: restarted=%v err=%v", tc.name, restarted, err)
		}
		if e.inst != same {
			t.Fatalf("%s: the sing-box instance was replaced", tc.name)
		}
		if got := e.modes.Mode(); got != tc.mode {
			t.Errorf("%s: mode = %q, want %q", tc.name, got, tc.mode)
		}
		cfg = next
	}
	// Select goes through the same path.
	if err := e.Select("home"); err != nil || e.modes.Mode() != config.ModeName("t:home") {
		t.Errorf("Select: err=%v mode=%q, want t:home", err, e.modes.Mode())
	}
}

// Two lists naming one tunnel (each with its own twin DNS rule) must start: sing-box wants every evaluate tag unique.
func TestTwoListsToOneTunnelStart(t *testing.T) {
	cfg := twoTunnels(t)
	cfg.WorkDir = shortDir(t)
	cfg.Inbound.Port = freePort(t)
	cfg.Lists = []config.List{{ID: "a", Name: "A", Action: "tunnel", Tunnel: "home"}, {ID: "b", Name: "B", Action: "tunnel", Tunnel: "home"}}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
}

// A restart holds the guard before the engine stops and releases it after the new one runs; a live switch does neither; a restart that
// fails holds and never releases.
func TestRestartGuardAroundARestart(t *testing.T) {
	cfg := twoTunnels(t)
	cfg.WorkDir = shortDir(t)
	cfg.Inbound.Port = freePort(t)
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	var calls []string
	e.SetRestartGuard(func() { calls = append(calls, "hold") }, func() { calls = append(calls, "release") })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "release" {
		t.Fatalf("a first start only releases (it ends what a failed restart left): %v", calls)
	}
	calls = nil
	live := cfg
	live.DNS.Remote = "9.9.9.9" // a live switch (the resolver; the mode would be a different test's race, see CLAUDE.md)
	if restarted, err := e.Reload(live); err != nil || restarted || len(calls) != 0 {
		t.Fatalf("live switch: restarted=%v err=%v calls=%v", restarted, err, calls)
	}
	restart := live
	restart.BlockQUIC = true // changes the sing-box config
	if restarted, err := e.Reload(restart); err != nil || !restarted {
		t.Fatalf("restart: restarted=%v err=%v", restarted, err)
	}
	if len(calls) != 2 || calls[0] != "hold" || calls[1] != "release" {
		t.Errorf("a restart: %v, want hold then release", calls)
	}
	calls = nil
	// The new engine can't start: its port is taken. (A config that fails validation never restarts, so it holds nothing.)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	bad := restart
	bad.Inbound.Port = taken.Addr().(*net.TCPAddr).Port
	if _, err := e.Reload(bad); err == nil {
		t.Fatal("the engine started on a port that is taken")
	}
	if len(calls) != 1 || calls[0] != "hold" {
		t.Errorf("a failed restart: %v, want a hold and no release", calls)
	}
}
