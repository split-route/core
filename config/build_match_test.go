package config

import (
	"encoding/json"
	"testing"

	"github.com/split-route/core/rules"
)

// route rules of the built config, as the engine reads them.
func builtRoute(t *testing.T, c Config) []map[string]any {
	t.Helper()
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Route struct {
			Rules   []map[string]any `json:"rules"`
			RuleSet []map[string]any `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Route.Rules
}

func TestBuildPutsTheRouteLevelFieldsOfAListInItsRule(t *testing.T) {
	tun := []Tunnel{{ID: "a", Name: "A", Protocol: "vless", Options: []byte(`{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`)}}
	build := func(l List) map[string]any {
		l.ID, l.Name = "l1", "L"
		rs := builtRoute(t, Config{WorkDir: t.TempDir(), Tunnels: tun, Lists: []List{l}, Inbound: Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}})
		for _, r := range rs {
			if r["action"] == "sniff" {
				continue
			}
			return r
		}
		t.Fatal("no list rule")
		return nil
	}
	// Only route-level fields: no rule-set at all.
	r := build(List{Action: rules.Block, Match: &RouteMatch{Protocol: []string{"bittorrent"}}})
	if r["rule_set"] != nil || r["action"] != "reject" || r["protocol"] == nil {
		t.Errorf("a protocol-only block rule = %v", r)
	}
	// A set and a protocol, "and": one rule with both, inverted as a whole.
	r = build(List{Action: rules.Direct, Binary: true, Match: &RouteMatch{Protocol: []string{"tls"}, And: true, Invert: true, HasSet: true}})
	if r["rule_set"] == nil || r["protocol"] == nil || r["invert"] != true || r["type"] != nil || r["outbound"] != "direct" {
		t.Errorf("an 'and' rule = %v", r)
	}
	// "or": a logical rule over one rule per field.
	r = build(List{Action: rules.Tunnel, Binary: true, Match: &RouteMatch{Protocol: []string{"quic"}, IPVersion: 6, HasSet: true}})
	subs, _ := r["rules"].([]any)
	if r["type"] != "logical" || r["mode"] != "or" || len(subs) != 3 || r["outbound"] != SelectorTag {
		t.Errorf("an 'or' rule = %v", r)
	}
	// One field and invert: a plain rule with invert, not a logical one.
	r = build(List{Action: rules.Block, Match: &RouteMatch{IPVersion: 6, Invert: true}})
	if r["type"] != nil || r["ip_version"] != float64(6) || r["invert"] != true {
		t.Errorf("an inverted single field = %v", r)
	}
}

func TestMatchValuesAreValidatedByConfig(t *testing.T) {
	for name, m := range map[string]*RouteMatch{
		"empty":    {},
		"protocol": {Protocol: []string{"gopher"}},
		"ip":       {IPVersion: 3},
	} {
		if err := (Config{Lists: []List{{ID: "l1", Name: "L", Action: rules.Block, Match: m}}}).Validate(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
