package config

import (
	"encoding/json"
	"testing"

	"github.com/split-route/core/rules"
)

func builtDNSServers(t *testing.T, c Config) map[string]map[string]any {
	t.Helper()
	c.WorkDir = t.TempDir()
	c.Inbound = Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}
	c.Tunnels = []Tunnel{{ID: "a", Name: "A", Protocol: "trojan", Options: []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"x"}`)}}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, s := range cfg.DNS.Servers {
		out[s["tag"].(string)] = s
	}
	return out
}

func TestRemoteDNSServerFollowsTheConfiguredTypeAndAddress(t *testing.T) {
	for _, c := range []struct {
		typ, want, path string
	}{
		{"", "udp", ""}, {"udp", "udp", ""}, {"tcp", "tcp", ""}, {"tls", "tls", ""}, {"https", "https", "/dns-query"}, {"quic", "quic", ""},
	} {
		named := []List{{ID: "w", Name: "W", Action: rules.Tunnel, Tunnel: "a", Match: &RouteMatch{IPVersion: 4}}}
		servers := builtDNSServers(t, Config{DNS: DNS{Type: c.typ, Remote: "9.9.9.9"}, Lists: named})
		for tag, detour := range map[string]string{dnsSelectorTag: selectorTag, "dns-t-a": "t-a"} {
			s := servers[tag]
			if s == nil || s["type"] != c.want || s["server"] != "9.9.9.9" || s["detour"] != detour {
				t.Errorf("type %q, %s = %v", c.typ, tag, s)
				continue
			}
			if p, _ := s["path"].(string); p != c.path {
				t.Errorf("type %q, %s path = %q, want %q", c.typ, tag, p, c.path)
			}
		}
	}
	if s := builtDNSServers(t, Config{})[dnsSelectorTag]; s["type"] != "udp" || s["server"] != "1.1.1.1" {
		t.Errorf("the default is UDP to 1.1.1.1: %v", s)
	}
}

func TestDNSAndTunSettingsAreValidated(t *testing.T) {
	ok := func(c Config) error {
		c.WorkDir = t.TempDir()
		c.Tunnels = []Tunnel{{ID: "a", Name: "A", Protocol: "trojan", Options: []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"x"}`)}}
		return c.Validate()
	}
	for name, c := range map[string]Config{
		"unknown type":        {DNS: DNS{Type: "gopher"}},
		"upper-case":          {DNS: DNS{Type: "TLS"}},
		"a hostname":          {DNS: DNS{Remote: "dns.example.com"}},
		"a zone":              {DNS: DNS{Remote: "fe80::1%en0"}},
		"a port":              {DNS: DNS{Remote: "1.1.1.1:53"}},
		"a bootstrap zone":    {DNS: DNS{Bootstrap: "fe80::1%en0"}},
		"unknown stack":       {Inbound: Inbound{Stack: "lwip"}},
		"mtu too small":       {Inbound: Inbound{MTU: 576}},
		"mtu too large":       {Inbound: Inbound{MTU: 70000}},
		"stack in proxy mode": {Inbound: Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080, Stack: "gvisor"}},
	} {
		if err := ok(c); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	for name, c := range map[string]Config{
		"defaults": {}, "tls": {DNS: DNS{Type: "tls", Remote: "1.1.1.1"}}, "v6": {DNS: DNS{Type: "quic", Remote: "2606:4700:4700::1111"}},
		"stack": {Inbound: Inbound{Stack: "mixed", MTU: 1500}}, "edges": {Inbound: Inbound{MTU: 1280}}, "top": {Inbound: Inbound{MTU: MaxTunMTU}},
		"a corporate resolver": {DNS: DNS{Remote: "10.0.0.53", Type: "tls"}},
		"bootstrap":            {DNS: DNS{Bootstrap: "9.9.9.9"}}, "system bootstrap": {DNS: DNS{Bootstrap: BootstrapSystem}},
	} {
		if err := ok(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
