package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNetworkRuleValues(t *testing.T) {
	for name, c := range map[string]struct {
		spec RuleSpec
		want string
	}{
		"type":     {RuleSpec{NetworkMatch: NetworkMatch{NetworkType: []string{"wifi"}}}, ""},
		"bad type": {RuleSpec{NetworkMatch: NetworkMatch{NetworkType: []string{"wlan"}}}, "network_type"},
		"ssid":     {RuleSpec{NetworkMatch: NetworkMatch{WiFiSSID: []string{" Café "}}}, ""},
		"long":     {RuleSpec{NetworkMatch: NetworkMatch{WiFiSSID: []string{strings.Repeat("x", 33)}}}, "wifi_ssid"},
		"mac":      {RuleSpec{NetworkMatch: NetworkMatch{GatewayMAC: []string{"1C-3B-F3-00-11-22"}}}, ""},
		"not mac":  {RuleSpec{NetworkMatch: NetworkMatch{GatewayMAC: []string{"192.168.1.1"}}}, "gateway_mac_address"},
	} {
		err := c.spec.Validate()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	m := RuleSpec{NetworkMatch: NetworkMatch{GatewayMAC: []string{"1C-3B-F3-00-11-22"}}}.RouteMatch()
	if m == nil || m.HasSet || m.GatewayMAC[0] != "1c:3b:f3:00:11:22" {
		t.Errorf("match = %+v", m)
	}
}

// A list's resolver follows its route: the same network conditions decide both, and one that also depends on what only a connection
// has picks no resolver of its own.
func TestDNSFollowsTheNetworkRule(t *testing.T) {
	home := NetworkMatch{WiFiSSID: []string{"home"}}
	wifi := NetworkMatch{NetworkType: []string{"wifi"}}
	set := map[string]any{"rule_set": []string{"d"}}
	onWifi := map[string]any{"rule_set": []string{"net.wifi"}}
	ssid := map[string]any{"wifi_ssid": []string{"home"}}
	logical := func(mode string, subs ...map[string]any) map[string]any {
		return map[string]any{"type": "logical", "mode": mode, "rules": subs}
	}
	for name, c := range map[string]struct {
		m    *RouteMatch
		tag  string
		want map[string]any
	}{
		"plain list":            {nil, "d", set},
		"network only":          {&RouteMatch{NetworkMatch: home}, "", ssid},
		"not on it":             {&RouteMatch{NetworkMatch: home, Invert: true}, "", map[string]any{"wifi_ssid": []string{"home"}, "invert": true}},
		"names there":           {&RouteMatch{NetworkMatch: home, And: true, HasSet: true}, "d", map[string]any{"rule_set": []string{"d"}, "wifi_ssid": []string{"home"}}},
		"names or there":        {&RouteMatch{NetworkMatch: home, HasSet: true}, "d", logical("or", set, ssid)},
		"names on wifi":         {&RouteMatch{NetworkMatch: wifi, And: true, HasSet: true}, "d", logical("and", set, onWifi)}, // two rule-sets in one rule would match either
		"all but names there":   {&RouteMatch{NetworkMatch: home, And: true, Invert: true, HasSet: true}, "d", nil},
		"protocol there":        {&RouteMatch{NetworkMatch: home, Protocol: []string{"ssh"}, And: true}, "", nil},
		"protocol or there":     {&RouteMatch{NetworkMatch: home, Protocol: []string{"ssh"}}, "", ssid},
		"protocol alone":        {&RouteMatch{Protocol: []string{"ssh"}}, "", nil},
		"names with a protocol": {&RouteMatch{Protocol: []string{"ssh"}, And: true, HasSet: true}, "d", set},
	} {
		if got := dnsMatch(c.m, c.tag); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestLocalNamesCacheAndUDPSettings(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"hosts":        {func(c *Config) { c.DNS.Hosts = []Host{{"nas", []string{"192.168.1.5", "fd00::5"}}} }, ""},
		"upper":        {func(c *Config) { c.DNS.Hosts = []Host{{"NAS", []string{"192.168.1.5"}}} }, "lower-case"},
		"twice":        {func(c *Config) { c.DNS.Hosts = []Host{{"a", []string{"1.1.1.1"}}, {"a", []string{"1.1.1.2"}}} }, "twice"},
		"no address":   {func(c *Config) { c.DNS.Hosts = []Host{{"a", nil}} }, "addresses"},
		"dhcp direct":  {func(c *Config) { c.DNS.Direct = []Resolver{{Type: "dhcp"}} }, ""},
		"dhcp tunnel":  {func(c *Config) { c.DNS.Fallback = []Resolver{{Type: "dhcp"}} }, "direct"},
		"cache":        {func(c *Config) { c.DNS.CacheSize = 4096; c.DNS.Stale = true }, ""},
		"small cache":  {func(c *Config) { c.DNS.CacheSize = 10 }, "cache size"},
		"stale no":     {func(c *Config) { c.DNS.NoCache = true; c.DNS.Stale = true }, "cache is off"},
		"udp":          {func(c *Config) { c.UDPNAT = UDPNAT{60, "address_dependent", "address_and_port_dependent", 4096} }, ""},
		"udp timeout":  {func(c *Config) { c.UDPNAT.Timeout = 1 }, "timeout"},
		"udp behavior": {func(c *Config) { c.UDPNAT.Mapping = "endpoint_independent" }, "behavior"},
	} {
		c1 := baseConfig(t)
		c.change(&c1)
		_, err := Build(c1)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	c := baseConfig(t)
	c.Inbound = Inbound{Mode: "tun"}
	c.UDPNAT, c.DNS.Stale = UDPNAT{Timeout: 60, Max: 4096}, true
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	cfg := parse(t, b)
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	if in["udp_timeout"] != "60s" || in["udp_nat_max"] != float64(4096) || in["udp_mapping"] != nil || cfg["dns"].(map[string]any)["optimistic"] != true {
		t.Errorf("tun = %v, dns = %v", in, cfg["dns"])
	}
	// Settings nobody touched leave the config as it was.
	plain, _ := json.Marshal(parse(t, must(Build(baseConfig(t)))))
	for _, k := range []string{"udp_", "optimistic", "cache_capacity", "disable_cache", "dns-hosts", "dns-mdns", "net."} {
		if strings.Contains(string(plain), k) {
			t.Errorf("a default config has %s", k)
		}
	}
}
