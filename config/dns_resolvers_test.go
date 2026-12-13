package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/split-route/core/rules"
)

// Direct names resolve through the live direct resolver, which is declared with no tunnel behind it; "local" is no longer their server.
func TestBuildDeclaresTheDirectResolver(t *testing.T) {
	c := baseConfig(t)
	c.Lists = []List{{ID: "ir", Name: "IR", Action: rules.Direct}}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	dns := parse(t, b)["dns"].(map[string]any)
	var found bool
	for _, s := range dns["servers"].([]any) {
		if m := s.(map[string]any); m["tag"] == DirectTag {
			found = true
			if m["type"] != LiveDNSType || m["direct"] != true || m["detour"] != nil {
				t.Errorf("direct resolver: %v", m)
			}
		}
	}
	if !found {
		t.Error("no direct resolver declared")
	}
	if got := dnsRuleOrder(dns); got[0] != "ir-dns:route>dns-direct" {
		t.Errorf("dns rules = %v", got)
	}
}

func TestTunnelAndDirectLists(t *testing.T) {
	d := DNS{Type: "tls", Remote: "9.9.9.9", Fallback: []Resolver{{Server: "8.8.8.8"}, {Type: "tls", Server: "9.9.9.9"}, {Type: "https", Server: "1.1.1.1"}}}
	want := []Resolver{{Type: "tls", Server: "9.9.9.9"}, {Type: "udp", Server: "8.8.8.8"}, {Type: "https", Server: "1.1.1.1"}}
	if got := d.Tunnel(); !reflect.DeepEqual(got, want) { // the repeat of Remote is dropped
		t.Errorf("tunnel list %v, want %v", got, want)
	}
	if got := (DNS{}).Tunnel(); !reflect.DeepEqual(got, []Resolver{{Type: "udp", Server: "1.1.1.1"}}) {
		t.Errorf("default tunnel list %v", got)
	}
	if got := (DNS{}).DirectList(); !reflect.DeepEqual(got, []Resolver{{Type: ResolverSystem}}) {
		t.Errorf("default direct list %v: want the system's", got)
	}
	if got := (DNS{Direct: []Resolver{{Server: "8.8.4.4"}}}).DirectList(); !reflect.DeepEqual(got, []Resolver{{Type: "udp", Server: "8.8.4.4"}}) {
		t.Errorf("direct list %v", got)
	}
}

func TestValidateResolverLists(t *testing.T) {
	many := make([]Resolver, MaxResolvers+1)
	for i := range many {
		many[i] = Resolver{Server: "10.0.0." + string(rune('1'+i))}
	}
	sys := Resolver{Type: ResolverSystem}
	for _, tc := range []struct {
		name string
		dns  DNS
		bad  string // a part of the error, "" for none
	}{
		{"none", DNS{}, ""},
		{"system among direct", DNS{Direct: []Resolver{sys, {Server: "8.8.4.4"}}}, ""},
		{"system in the tunnels'", DNS{Fallback: []Resolver{sys}}, "only be a direct"},
		{"system with a server", DNS{Direct: []Resolver{{Type: ResolverSystem, Server: "1.1.1.1"}}}, "no server"},
		{"twice", DNS{Direct: []Resolver{{Server: "8.8.4.4"}, {Server: "8.8.4.4"}}}, "twice"},
		{"too many", DNS{Direct: many}, "at most"},
		{"bad type", DNS{Fallback: []Resolver{{Type: "gopher", Server: "1.1.1.1"}}}, "dns type"},
		{"bad server", DNS{Direct: []Resolver{{Server: "1.1.1.1%en0"}}}, "dns server"},
		{"path off https", DNS{Fallback: []Resolver{{Server: "1.1.1.1", Path: "/x"}}}, "dns path"},
	} {
		c := baseConfig(t)
		c.DNS = tc.dns
		err := c.Validate()
		switch {
		case tc.bad == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)):
			t.Errorf("%s: error %v, want one with %q", tc.name, err, tc.bad)
		}
	}
}
