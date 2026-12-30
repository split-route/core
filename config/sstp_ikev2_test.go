package config

import (
	"encoding/json"
	"testing"
)

func TestCheckSSTPAndIKEv2(t *testing.T) {
	const sstp, ike = `{"type":"sstp-client","server":"vpn.example.com"`, `{"type":"ikev2-client","server":"vpn.example.com"`
	for name, c := range map[string]struct {
		protocol, options string
		ok                bool
	}{
		"sstp":               {"sstp", sstp + `,"tls":{"enabled":true}}`, true},
		"sstp without tls":   {"sstp", sstp + `}`, false},
		"sstp tls off":       {"sstp", sstp + `,"tls":{"enabled":false}}`, false},
		"sstp no server":     {"sstp", `{"type":"sstp-client","tls":{"enabled":true}}`, false},
		"sstp bad port":      {"sstp", sstp + `,"server_port":0,"tls":{"enabled":true}}`, false},
		"sstp stored user":   {"sstp", sstp + `,"username":"u","tls":{"enabled":true}}`, false},
		"sstp on demand":     {"sstp", sstp + `,"on_demand":true,"tls":{"enabled":true}}`, false},
		"sstp reads a file":  {"sstp", sstp + `,"tls":{"enabled":true},"eap_tls":{"client_key_path":"/etc/passwd"}}`, false},
		"ikev2":              {"ikev2", ike + `,"transport":"tcp","remote_id":"vpn.example.com"}`, true},
		"ikev2 psk":          {"ikev2", ike + `,"pre_shared_key":"k"}`, true},
		"ikev2 transport":    {"ikev2", ike + `,"transport":"raw"}`, false},
		"ikev2 stored pass":  {"ikev2", ike + `,"PassWord":"p"}`, false},
		"ikev2 reads a file": {"ikev2", ike + `,"certificate_path":"/etc/passwd"}`, false},
		"ikev2 proposal":     {"ikev2", ike + `,"ike_proposals":["aes256-sha256-modp2048"],"esp_proposals":["aes256gcm16"]}`, true},
		"ikev2 bad ike":      {"ikev2", ike + `,"ike_proposals":["aes256-sha256"]}`, false},
		"ikev2 bad esp":      {"ikev2", ike + `,"esp_proposals":["nonsense"]}`, false},
		"ikev2 detour":       {"ikev2", ike + `,"detour":"direct"}`, false},
	} {
		if err := CheckTunnel(c.protocol, []byte(c.options)); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	for options, want := range map[string]Endpoint{
		`{"server":"h"}`: {Host: "h", Port: 500, UDP: true},
		`{"server":"h","transport":"udp_encapsulation"}`:   {Host: "h", Port: 4500, UDP: true},
		`{"server":"h","transport":"tcp","server_port":1}`: {Host: "h", Port: 1},
	} {
		if got, err := TunnelEndpoint("ikev2", json.RawMessage(options)); err != nil || got != want {
			t.Errorf("%s = %+v, %v", options, got, err)
		}
	}
	if got, err := TunnelEndpoint("sstp", json.RawMessage(`{"server":"h"}`)); err != nil || got != (Endpoint{Host: "h", Port: 443}) {
		t.Errorf("sstp = %+v, %v", got, err)
	}
}

func TestValidOtherVPN(t *testing.T) {
	for name, c := range map[string]struct {
		addr, fake string
		ok         bool
	}{
		"netbird": {"100.92.0.7", "", true}, "private": {"10.8.0.2", "", true},
		"network": {"100.64.0.0/10", "", false}, "ipv6": {"fd00::5", "", false}, "mapped": {"::ffff:100.92.0.7", "", false},
		"text": {"any", "", false}, "a second rule": {"1.2.3.4 to any\npass out all", "", false}, "empty": {"", "", false},
		"any address": {"0.0.0.0", "", false}, "loopback": {"127.0.0.1", "", false}, "link-local": {"169.254.1.1", "", false},
		"multicast": {"224.0.0.1", "", false}, "broadcast": {"255.255.255.255", "", false},
		"the tun": {"172.19.0.1", "", false}, "fake address": {"198.18.0.5", "", false}, "other fake range": {"100.92.0.7", "100.64.0.0/10", false},
	} {
		if err := ValidOtherVPN([]string{c.addr}, c.fake); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	if ValidOtherVPN([]string{"10.8.0.1", "10.8.0.2", "10.8.0.3", "10.8.0.4", "10.8.0.5"}, "") == nil {
		t.Error("more than MaxOtherVPN must be refused")
	}
}

func TestTunExclude(t *testing.T) {
	for name, c := range map[string]struct {
		cidr, fake string
		ok         bool
	}{
		"network": {"203.0.113.0/24", "", true}, "address": {"203.0.113.7/32", "", true}, "ipv6": {"2001:db8::/32", "", true},
		"everything": {"0.0.0.0/0", "", false}, "half": {"128.0.0.0/1", "", false}, "all ipv6": {"2000::/3", "", false},
		"not masked": {"203.0.113.7/24", "", false}, "no prefix": {"203.0.113.7", "", false}, "text": {"any to any", "", false},
		"mapped":  {"::ffff:203.0.113.0/120", "", false},
		"the tun": {"172.16.0.0/12", "", false}, "the tun's ipv6": {"fdfe:dcba:9876::/48", "", false},
		"fake addresses": {"198.18.0.0/16", "", false}, "other fake range": {"100.64.0.0/16", "100.64.0.0/10", false},
	} {
		if err := ValidTunExclude([]string{c.cidr}, c.fake); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	c := baseConfig(t)
	c.Inbound = Inbound{}
	c.TunExclude = []string{"203.0.113.0/24"}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	in := parse(t, b)["inbounds"].([]any)[0].(map[string]any)
	if got, _ := in["route_exclude_address"].([]any); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Errorf("inbound = %v", in)
	}
}
