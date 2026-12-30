package config

import (
	"encoding/json"
	"testing"

	"github.com/split-route/core/rules"
)

// Each route rule's origin is at the rule's own index, whatever rules come before it, and in the second pass by address too.
func TestBuildRoutesNamesEachRulesOrigin(t *testing.T) {
	c := Config{
		Tunnels: []Tunnel{{ID: "a", Name: "A", Protocol: "trojan", Options: json.RawMessage(`{"type":"trojan","server":"a.example","server_port":443,"password":"x"}`), Bypass: []string{"192.0.2.0/24"}}},
		WorkDir: "/data/x", BlockSTUN: true, BlockDNSBypass: true, BlockQUIC: true, BlockIPv6: true, DNS: DNS{FakeIP: true},
		Lists: []List{{ID: "ads", Name: "Ads", Action: rules.Block}, {ID: "near", Name: "Near", Action: rules.Direct, IPs: true},
			{ID: "tls", Name: "TLS", Action: rules.Direct, Match: &RouteMatch{Protocol: []string{"tls"}}}},
	}
	built, origins, err := BuildRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(built, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(origins) != len(cfg.Route.Rules) {
		t.Fatalf("%d origins for %d rules", len(origins), len(cfg.Route.Rules))
	}
	count := map[string]int{}
	for i, r := range cfg.Route.Rules {
		want := RuleOrigin{Kind: "default"}
		if set, ok := r["rule_set"].([]any); ok {
			want = RuleOrigin{Kind: "list", List: set[0].(string)}
		} else if p, ok := r["protocol"].([]any); ok && p[0] == "tls" {
			want = RuleOrigin{Kind: "list", List: "tls"}
		} else if r["inbound"] != nil {
			want.Kind = "dns_bypass"
		} else if r["ip_is_private"] != nil {
			want.Kind = "local"
		} else if r["ip_cidr"] != nil {
			want.Kind = "bypass"
		} else if r["protocol"] == "stun" {
			want.Kind = "stun"
		} else if r["ip_version"] != nil {
			want.Kind = "ipv6"
		} else if r["port"] != nil {
			want.Kind = "quic"
		}
		if origins[i] != want {
			t.Errorf("rule %d %v: origin %+v, want %+v", i, r, origins[i], want)
		}
		count[origins[i].Kind+origins[i].List]++
	}
	if count["listads"] != 1 || count["listnear"] != 2 || count["listtls"] != 1 || count["local"] != 1 || count["bypass"] != 2 || count["stun"] != 1 || count["dns_bypass"] != 3 || count["ipv6"] != 1 || count["quic"] != 1 {
		t.Errorf("origins = %v", count)
	}
}
