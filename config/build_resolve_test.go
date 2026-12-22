package config

import (
	"testing"

	"github.com/split-route/core/rules"
)

// The lookup is made only where connections arrive by name and a list holds addresses, after every list, and only those lists repeat.
func TestBuildLooksNamesUpForAddressLists(t *testing.T) {
	proxy := Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 18080}
	for name, tc := range map[string]struct {
		in         Inbound
		fake, ips  bool
		wantLookup bool
	}{
		"proxy":                 {proxy, false, true, true},
		"proxy, only names":     {proxy, false, false, false},
		"tun with fake ip":      {Inbound{}, true, true, true},
		"tun, only names":       {Inbound{}, true, false, false},
		"tun without fake ip":   {Inbound{}, false, true, false},
		"proxy ignores fake ip": {proxy, true, true, true},
	} {
		c := baseConfig(t)
		c.Inbound, c.DNS.FakeIP, c.Ordered = tc.in, tc.fake, true
		c.Lists = []List{{ID: "ip", Name: "IP", Action: rules.Direct, IPs: tc.ips}, {ID: "names", Name: "Names", Action: rules.Block}}
		var got string
		for _, r := range builtRoute(t, c) {
			if set, ok := r["rule_set"].([]any); ok {
				got += set[0].(string) + " "
			} else if r["action"] == "resolve" {
				got += "resolve "
			}
		}
		want := "ip names "
		if tc.wantLookup {
			want += "resolve ip "
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
