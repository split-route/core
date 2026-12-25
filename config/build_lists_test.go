package config

import (
	"strings"
	"testing"

	"github.com/split-route/core/rules"
)

func TestBuildDeclaresABinaryListAsBinary(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "b", Name: "B", Action: rules.Block, Binary: true}, {ID: "s", Name: "S", Action: rules.Block}}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	formats := map[string]string{}
	for _, r := range parse(t, b)["route"].(map[string]any)["rule_set"].([]any) {
		m := r.(map[string]any)
		formats[m["tag"].(string)] = m["format"].(string) + " " + m["path"].(string)
	}
	if !strings.HasPrefix(formats["b"], "binary ") || !strings.HasSuffix(formats["b"], "/b.srs") || !strings.HasPrefix(formats["s"], "source ") {
		t.Errorf("rule_set = %v", formats)
	}
}

// Every connection's program is looked for, whether or not a list names one.
func TestBuildAlwaysFindsProcesses(t *testing.T) {
	b, err := Build(baseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if parse(t, b)["route"].(map[string]any)["find_process"] != true {
		t.Error("find_process off")
	}
}

// Ordered, the lists apply in the order sent, whatever their action, and the tun keeps no LAN rule of its own: a list routes it. Unordered,
// block lists come before direct ones and the LAN is kept direct.
func TestBuildOrderedListsKeepTheirOrderAndRouteTheLAN(t *testing.T) {
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.Lists = []List{{ID: "d", Name: "D", Action: rules.Direct}, {ID: "b", Name: "B", Action: rules.Block}}
	order := func() (lists []string, lan bool) {
		b, err := Build(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range parse(t, b)["route"].(map[string]any)["rules"].([]any) {
			m := r.(map[string]any)
			if m["ip_is_private"] == true {
				lan = true
			}
			if set, ok := m["rule_set"].([]any); ok {
				lists = append(lists, set[0].(string))
			}
		}
		return lists, lan
	}
	if got, lan := order(); strings.Join(got, ",") != "b,d" || !lan {
		t.Errorf("unordered: lists %v, LAN rule %v; want b,d and a LAN rule", got, lan)
	}
	c.Ordered = true
	if got, lan := order(); strings.Join(got, ",") != "d,b" || lan {
		t.Errorf("ordered: lists %v, LAN rule %v; want d,b and none", got, lan)
	}
	// IPv6 refused: the LAN's own IPv6 still stays local, the one place it can go.
	c.BlockIPv6 = true
	if _, lan := order(); !lan {
		t.Error("ordered with IPv6 blocked: no rule keeps the LAN's IPv6 local")
	}
}
