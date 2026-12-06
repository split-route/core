package config

import (
	"encoding/json"
	"reflect"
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

// The resolver the tunnels use is a live transport of the engine: the config says only which outbound carries it, and the address and
// protocol (DNS.Remote, DNS.Type) are not in it, so a change of either is a swap in the running engine and not a restart. What the
// engine builds from the settings is tested in package core (TestLiveDNS...).
func TestResolverIsLiveAndNotInTheConfig(t *testing.T) {
	named := []List{{ID: "w", Name: "W", Action: rules.Tunnel, Tunnel: "a", Match: &RouteMatch{IPVersion: 4}}}
	base := builtDNSServers(t, Config{Lists: named})
	for tag, detour := range map[string]string{dnsSelectorTag: SelectorTag, "dns-t-a": "t-a"} {
		s := base[tag]
		if s == nil || s["type"] != LiveDNSType || s["detour"] != detour || s["resolver"] != bootstrapTag || s["server"] != nil || s["server_port"] != nil || s["path"] != nil {
			t.Errorf("%s = %v", tag, s)
		}
	}
	for _, d := range []DNS{{Type: "tls", Remote: "9.9.9.9"}, {Type: "https", Remote: "8.8.8.8"}, {Type: "quic", Remote: "1.1.1.1"}, {Type: "tcp"},
		{Type: "https", Remote: "dns.example.com", Port: 8443, Path: "/query"}} {
		if got := builtDNSServers(t, Config{DNS: d, Lists: named}); !reflect.DeepEqual(got, base) {
			t.Errorf("%+v changed the config: %v", d, got)
		}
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
		"a name with a port":  {DNS: DNS{Remote: "dns.example.com:853"}},
		"an upper-case name":  {DNS: DNS{Remote: "DNS.example.com"}},
		"a bad address":       {DNS: DNS{Remote: "1.1.1.256"}},
		"a path on tls":       {DNS: DNS{Type: "tls", Remote: "1.1.1.1", Path: "/q"}},
		"a path with a query": {DNS: DNS{Type: "https", Remote: "1.1.1.1", Path: "/q?x=1"}},
		"a relative path":     {DNS: DNS{Type: "https", Remote: "1.1.1.1", Path: "q"}},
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
		"a name":               {DNS: DNS{Remote: "dns.example.com", Type: "tls"}},
		"a name, port, path":   {DNS: DNS{Remote: "doh.example.co.uk", Type: "https", Port: 8443, Path: "/dns-query/x_y"}},
		"bootstrap":            {DNS: DNS{Bootstrap: "9.9.9.9"}}, "system bootstrap": {DNS: DNS{Bootstrap: BootstrapSystem}},
	} {
		if err := ok(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFakeIPServerAndRules(t *testing.T) {
	build := func(inbound Inbound, rng string, on bool) map[string]any {
		c := Config{DNS: DNS{FakeIP: on, FakeIPRange: rng}, Inbound: inbound, WorkDir: t.TempDir()}
		c.Tunnels = []Tunnel{{ID: "a", Name: "A", Protocol: "trojan", Options: []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"x"}`)}}
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		return parse(t, b)
	}
	// Tun mode: the server is there with the range, A and AAAA only, and the map is kept across restarts.
	cfg := build(Inbound{}, "100.64.0.0/16", true)
	var srv map[string]any
	for _, d := range cfg["dns"].(map[string]any)["servers"].([]any) {
		if m := d.(map[string]any); m["type"] == "fakeip" {
			srv = m
		}
	}
	if srv == nil || srv["inet4_range"] != "100.64.0.0/16" {
		t.Fatalf("fakeip server = %v", srv)
	}
	for _, r := range cfg["dns"].(map[string]any)["rules"].([]any) {
		if m := r.(map[string]any); m["server"] == fakeTag && !reflect.DeepEqual(m["query_type"], []any{"A", "AAAA"}) {
			t.Fatalf("a fake rule answers other query types: %v", m)
		}
	}
	if cache := cfg["experimental"].(map[string]any)["cache_file"].(map[string]any); cache["store_fakeip"] != true {
		t.Fatalf("the fake addresses are not stored: %v", cache)
	}
	// Off (the default): no server, no rules, nothing stored, whatever the range says.
	for _, d := range build(Inbound{}, "100.64.0.0/16", false)["dns"].(map[string]any)["servers"].([]any) {
		if d.(map[string]any)["type"] == "fakeip" {
			t.Fatal("FakeIP off still built a fakeip server")
		}
	}
	// Proxy mode has no tun to bring the queries in: no fake addresses.
	for _, d := range build(Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}, "", true)["dns"].(map[string]any)["servers"].([]any) {
		if d.(map[string]any)["type"] == "fakeip" {
			t.Fatal("proxy mode got a fakeip server")
		}
	}
}

func TestValidFakeIPRange(t *testing.T) {
	for _, ok := range []string{"", "198.18.0.0/15", "198.18.0.0/16", "100.64.0.0/10", "11.0.0.0/8"} {
		if err := ValidFakeIPRange(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for name, bad := range map[string]string{
		"too small":     "198.18.0.0/24",
		"too large":     "0.0.0.0/4",
		"not canonical": "198.18.1.0/15",
		"host bits":     "198.18.0.1/15",
		"v6":            "fd00::/16",
		"private 10":    "10.0.0.0/8",
		"private 192":   "192.168.0.0/16",
		"overlaps 172":  "172.16.0.0/12",
		"loopback":      "127.0.0.0/8",
		"link local":    "169.254.0.0/16",
		"multicast":     "224.0.0.0/8",
		"prefix /7":     "8.0.0.0/7",
		"tun":           "172.19.0.0/16",
		"junk":          "banana",
	} {
		if ValidFakeIPRange(bad) == nil {
			t.Errorf("%s (%q) accepted", name, bad)
		}
	}
}

// With the system bootstrap there is no bootstrap server, so a resolver's name is looked up by the system's.
func TestResolverNameIsLookedUpByTheBootstrapResolver(t *testing.T) {
	got := builtDNSServers(t, Config{DNS: DNS{Bootstrap: BootstrapSystem}})
	if got[dnsSelectorTag]["resolver"] != "local" {
		t.Errorf("system bootstrap: %v", got[dnsSelectorTag])
	}
}

func TestProxyInboundOffTheLoopbackNeedsCredentials(t *testing.T) {
	ok := []Inbound{
		{Mode: "proxy", Listen: "127.0.0.1", Port: 1080},
		{Mode: "proxy", Listen: "0.0.0.0", Port: 1080, User: "u", Pass: "p"},
		{Mode: "proxy", Listen: "::", Port: 1080, User: "u", Pass: "p"},
	}
	for _, in := range ok {
		if err := in.validate(); err != nil {
			t.Errorf("%+v: %v", in, err)
		}
	}
	bad := []Inbound{
		{Mode: "proxy", Listen: "0.0.0.0", Port: 1080},
		{Mode: "proxy", Listen: "192.168.1.5", Port: 1080, User: "u"},
		{Mode: "proxy", Listen: "example.com", Port: 1080, User: "u", Pass: "p"},
	}
	for _, in := range bad {
		if err := in.validate(); err == nil {
			t.Errorf("%+v was accepted", in)
		}
	}
}
