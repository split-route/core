package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/split-route/core/rules"
)

func warpConfig(t *testing.T, after bool) Config {
	c := baseConfig(t)
	c.Tunnels = []Tunnel{
		{ID: "a", Name: "a", Protocol: "vless", Options: json.RawMessage(`{"type":"vless","server":"a.b","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true}}`)},
		{ID: "b", Name: "b", Protocol: "trojan", Via: "a", Options: json.RawMessage(`{"type":"trojan","server":"b.b","server_port":443,"password":"p","tls":{"enabled":true}}`)},
		{ID: "s", Name: "s", Protocol: "shadowsocks", Options: json.RawMessage(`{"type":"shadowsocks","server":"s.b","server_port":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"cloud.example.com"}}`)},
		{ID: "w", Name: "w", Protocol: "wireguard", Options: json.RawMessage(`{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"x","peers":[{"address":"w.b","port":1,"public_key":"y","allowed_ips":["0.0.0.0/0"]}]}`)},
	}
	c.Default = "a"
	c.Lists = []List{{ID: "any", Name: "any", Action: rules.Tunnel}, {ID: "named", Name: "named", Action: rules.Tunnel, Tunnel: "w"}}
	c.TLSFragment = true
	c.Warp = &Warp{After: after, Protocol: "masque", Options: json.RawMessage(`{"type":"masque-client","server":"162.159.198.2","server_port":443,"version":2,"tls":{"enabled":true}}`)}
	return c
}

func byTag(cfg map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, k := range []string{"outbounds", "endpoints"} {
		for _, o := range cfg[k].([]any) {
			m := o.(map[string]any)
			out[m["tag"].(string)] = m
		}
	}
	return out
}

// Before the servers: nothing that belongs to a server may leave without WARP under it.
func TestWarpBeforeIsUnderEveryServer(t *testing.T) {
	b, err := Build(warpConfig(t, false))
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	all := byTag(cfg)
	for tag, o := range all {
		if o["type"] == "direct" || o["type"] == PoolType || o["type"] == "selector" || o["type"] == PlainType || tag == WarpTag {
			continue
		}
		for hops := 0; tag != warpHopTag; hops++ {
			next, _ := all[tag]["detour"].(string)
			if next == "" || hops > 5 {
				t.Fatalf("%v reaches the network without WARP", o)
			}
			if next == warpHopTag && all[tag]["domain_resolver"] == nil {
				t.Errorf("%s asks WARP for its server's name", tag)
			}
			tag = next
		}
	}
	if hop := all[warpHopTag]["outbounds"].([]any); len(hop) != 1 || hop[0] != WarpTag { // a direct detour to WARP hangs sing-box
		t.Errorf("the hop = %v", hop)
	}
	w := all[WarpTag]
	if w["detour"] != plainTag || all[plainTag]["type"] != PlainType || w["tls"].(map[string]any)["fragment"] != true || w["system"] != false || w["on_demand"] != true {
		t.Errorf("warp = %v", w)
	}
	if cfg["route"].(map[string]any)["final"] != SelectorTag {
		t.Error("the default route must stay the servers'")
	}
}

// After the servers: what names no tunnel, and its DNS, must enter WARP; a server sees WARP alone.
func TestWarpAfterTakesTheDefaultRoute(t *testing.T) {
	c := warpConfig(t, true)
	// An OpenVPN server whose resolvers would otherwise be asked first.
	c.Tunnels = append(c.Tunnels, Tunnel{ID: "o", Name: "o", Protocol: "openvpn", Options: baseConfig(t).Tunnels[0].Options})
	c.Default = "o"
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	if d := byTag(cfg)[WarpTag]["detour"]; d != SelectorTag {
		t.Errorf("warp goes through %v", d)
	}
	route := cfg["route"].(map[string]any)
	if route["final"] != WarpTag {
		t.Errorf("final = %v", route["final"])
	}
	for _, r := range route["rules"].([]any) {
		if r.(map[string]any)["outbound"] == SelectorTag {
			t.Errorf("%v skips WARP", r)
		}
	}
	if !strings.Contains(string(b), `"outbound":"t-w"`) {
		t.Error("a list that names a server goes out through it")
	}
	dns := cfg["dns"].(map[string]any)
	for _, s := range dns["servers"].([]any) {
		if s.(map[string]any)["detour"] == SelectorTag {
			t.Errorf("%v skips WARP", s)
		}
	}
	for _, r := range dns["rules"].([]any) {
		m := r.(map[string]any)
		if m["clash_mode"] == c.Mode() && m["action"] == "evaluate" {
			t.Errorf("%v asks the server for the names WARP hides from it", m)
		}
	}
	c.Warp.Protocol = "vless"
	if _, err := Build(c); err == nil {
		t.Error("WARP over vless was accepted")
	}
}

// The engine starts in Config.Mode, and sing-box knows only the modes a rule names: whatever Mode returns, Build must name.
func TestBuildNamesEveryModeItStartsIn(t *testing.T) {
	ovpn := baseConfig(t).Tunnels[0].Options
	for _, warp := range []string{"off", "after", "before"} {
		c := warpConfig(t, warp == "after")
		if warp == "off" {
			c.Warp = nil
		}
		c.Tunnels = append(c.Tunnels,
			Tunnel{ID: "o", Name: "o", Protocol: "openvpn", Options: ovpn},
			Tunnel{ID: "own", Name: "own", Protocol: "openvpn", Options: ovpn, NoServerDNS: true},
			Tunnel{ID: "by", Name: "by", Protocol: "openvpn", Options: ovpn, Bypass: []string{"192.0.2.0/24"}})
		for _, tun := range c.Tunnels {
			for _, final := range []Final{{}, {Action: rules.Direct}, {Action: rules.Block}, {Action: rules.Tunnel, Tunnel: tun.ID}} {
				for _, pool := range []*Pool{nil, {Strategy: "round_robin", Members: []string{"a", "s"}}} {
					c.Default, c.Final, c.Pool = tun.ID, final, pool
					b, err := Build(c)
					if err != nil {
						t.Fatalf("WARP %s, %s, %+v, pool %v: %v", warp, tun.ID, final, pool != nil, err)
					}
					if !strings.Contains(string(b), `"clash_mode":"`+c.Mode()+`"`) {
						t.Errorf("WARP %s, %s, %+v, pool %v: no rule names %s", warp, tun.ID, final, pool != nil, strings.TrimRight(c.Mode(), "~"))
					}
				}
			}
		}
	}
}

// WARP (or any MASQUE server) that the network sees has its handshake split as the settings ask; one behind another server or WARP not.
func TestMASQUEServersHandshakeIsSplit(t *testing.T) {
	c := baseConfig(t)
	masque := func(version int) Tunnel {
		return Tunnel{ID: "m", Name: "m", Protocol: "masque", Options: json.RawMessage(fmt.Sprintf(`{"type":"masque-client","server":"162.159.198.2","server_port":443,"version":%d,"tls":{"enabled":true}}`, version))}
	}
	c.Default, c.TLSFragment = "m", true
	for _, tc := range []struct {
		version int
		warp    *Warp
		split   bool
	}{{2, nil, true}, {3, nil, false}, {2, warpConfig(t, false).Warp, false}} {
		c.Tunnels, c.Warp = []Tunnel{masque(tc.version)}, tc.warp
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		all := byTag(parse(t, b))
		m := all[TunnelTag("m")]
		if got := m["detour"] == plainTag && m["tls"].(map[string]any)["fragment"] == true; got != tc.split {
			t.Errorf("HTTP/%d, warp %v: %v", tc.version, tc.warp != nil, m)
		}
		if (tc.split || tc.warp != nil) != (all[plainTag] != nil) {
			t.Errorf("HTTP/%d, warp %v: %s = %v", tc.version, tc.warp != nil, plainTag, all[plainTag])
		}
	}
}
