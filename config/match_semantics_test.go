package config

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// The route rule matchRule makes must mean what the spec says ("or": any field, "and": every field, invert: not), tested with
// sing-box's own rule code. A rule with a rule-set can't run here (it needs the router), so these have route-level fields only.
func TestMatchRuleMeansWhatTheSpecSays(t *testing.T) {
	ctx := context.Background()
	conn := func(protocol string, ip string) *adapter.InboundContext {
		return &adapter.InboundContext{Network: "tcp", Protocol: protocol, Destination: M.SocksaddrFrom(netip.MustParseAddr(ip), 443)}
	}
	cases := []struct {
		name  string
		m     RouteMatch
		match map[[2]string]bool // {protocol, ip}: want
	}{
		{"or", RouteMatch{Protocol: []string{"quic"}, IPVersion: 6}, map[[2]string]bool{
			{"quic", "203.0.113.5"}: true, {"tls", "2001:db8::1"}: true, {"quic", "2001:db8::1"}: true, {"tls", "203.0.113.5"}: false}},
		{"and", RouteMatch{Protocol: []string{"quic"}, IPVersion: 6, And: true}, map[[2]string]bool{
			{"quic", "203.0.113.5"}: false, {"tls", "2001:db8::1"}: false, {"quic", "2001:db8::1"}: true}},
		{"or inverted", RouteMatch{Protocol: []string{"quic"}, IPVersion: 6, Invert: true}, map[[2]string]bool{
			{"quic", "203.0.113.5"}: false, {"tls", "203.0.113.5"}: true, {"quic", "2001:db8::1"}: false}},
		{"and inverted", RouteMatch{Protocol: []string{"quic"}, IPVersion: 6, And: true, Invert: true}, map[[2]string]bool{
			{"quic", "2001:db8::1"}: false, {"quic", "203.0.113.5"}: true, {"tls", "2001:db8::1"}: true}},
		{"one protocol", RouteMatch{Protocol: []string{"bittorrent", "stun"}}, map[[2]string]bool{
			{"bittorrent", "203.0.113.5"}: true, {"stun", "203.0.113.5"}: true, {"tls", "203.0.113.5"}: false}},
		{"ip version only", RouteMatch{IPVersion: 4}, map[[2]string]bool{
			{"tls", "203.0.113.5"}: true, {"tls", "2001:db8::1"}: false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := matchRule(&c.m, "")
			raw["action"] = "reject"
			data, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			var opt option.Rule
			if err := singjson.UnmarshalContext(ctx, data, &opt); err != nil {
				t.Fatalf("sing-box can't read %s: %v", data, err)
			}
			r, err := rule.NewRule(ctx, log.NewNOPFactory().Logger(), opt, false)
			if err != nil {
				t.Fatalf("sing-box can't build %s: %v", data, err)
			}
			for in, want := range c.match {
				if got := r.Match(conn(in[0], in[1])); got != want {
					t.Errorf("%s: protocol %s to %s = %v, want %v (%s)", c.name, in[0], in[1], got, want, data)
				}
			}
		})
	}
}
