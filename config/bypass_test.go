package config

import (
	"reflect"
	"strings"
	"testing"
)

// A tunnel's bypass sends its networks direct only while that tunnel alone carries the final route, after the lists.
func TestBypass(t *testing.T) {
	c := baseConfig(t)
	c.Tunnels[0].Bypass = []string{"94.182.99.192/26"}
	cfg := parse(t, must(Build(c)))
	var got []string
	for _, r := range cfg["route"].(map[string]any)["rules"].([]any) {
		m := r.(map[string]any)
		if m["ip_cidr"] != nil {
			if !reflect.DeepEqual(m["ip_cidr"], []any{"94.182.99.192/26"}) || m["outbound"] != "direct" {
				t.Errorf("bypass rule = %v", m)
			}
			got = append(got, strings.TrimRight(m["clash_mode"].(string), "~"))
		}
	}
	if !reflect.DeepEqual(got, []string{"f:office", "b:office"}) {
		t.Errorf("bypass rules for modes %v", got)
	}

	for _, m := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"default, no pool", func(*Config) {}, bypassMode("office")},
		{"named final", func(c *Config) { c.Final.Tunnel = "office" }, finalMode("office")},
		{"pool: other members share the route", func(c *Config) { c.Pool = &Pool{Strategy: "round_robin", Members: []string{"office", "home"}} }, selectedMode("office")},
		{"another default", func(c *Config) { c.Default = "home" }, selectedMode("home")},
	} {
		cc := c
		m.edit(&cc)
		if got := cc.Mode(); got != m.want {
			t.Errorf("%s: Mode = %q, want %q", m.name, strings.TrimRight(got, "~"), strings.TrimRight(m.want, "~"))
		}
	}

	for _, b := range []string{"0.0.0.0/0", "10.0.0.0/7", "10.0.0.1/8", "::/64", "nope"} {
		cc := baseConfig(t)
		cc.Tunnels[0].Bypass = []string{b}
		if err := cc.Validate(); err == nil {
			t.Errorf("bypass %q validated", b)
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
