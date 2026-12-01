package config

import (
	"encoding/json"
	"testing"
)

func TestTunnelEndpoint(t *testing.T) {
	tests := []struct {
		name, protocol, options string
		want                    Endpoint
		wantErr                 bool
	}{
		{"vless", "vless", `{"type":"vless","server":"a.example","server_port":443}`, Endpoint{"a.example", 443, false}, false},
		{"port as string", "trojan", `{"server":"1.2.3.4","server_port":"8443"}`, Endpoint{"1.2.3.4", 8443, false}, false},
		{"hysteria2 is udp", "hysteria2", `{"server":"h.example","server_port":443}`, Endpoint{"h.example", 443, true}, false},
		{"tuic is udp", "tuic", `{"server":"t.example","server_port":4433}`, Endpoint{"t.example", 4433, true}, false},
		{"openvpn udp", "openvpn", `{"servers":[{"server":"o.example","server_port":1194,"network":"udp"}]}`, Endpoint{"o.example", 1194, true}, false},
		{"openvpn udp4 and udp6", "openvpn", `{"servers":[{"server":"o.example","server_port":1194,"network":"udp4"},{"server":"p.example","server_port":1195,"network":"udp6"}]}`, Endpoint{"o.example", 1194, true}, false},
		{"openvpn one tcp remote", "openvpn", `{"servers":[{"server":"o.example","server_port":1194,"network":"udp"},{"server":"p.example","server_port":443,"network":"tcp"}]}`, Endpoint{"o.example", 1194, false}, false},
		{"wireguard peer", "wireguard", `{"type":"wireguard","peers":[{"address":"w.example","port":51820}]}`, Endpoint{"w.example", 51820, true}, false},
		{"wireguard without a peer address", "wireguard", `{"peers":[{"port":51820}]}`, Endpoint{}, true},
		{"hysteria v1 is udp", "hysteria", `{"server":"h.example","server_port":443}`, Endpoint{"h.example", 443, true}, false},
		{"socks is tcp", "socks", `{"server":"s.example","server_port":1080}`, Endpoint{"s.example", 1080, false}, false},
		{"no server", "vless", `{"type":"vless"}`, Endpoint{}, true},
		{"port zero", "vless", `{"server":"a","server_port":0}`, Endpoint{}, true},
		{"port too big", "vless", `{"server":"a","server_port":70000}`, Endpoint{}, true},
		{"fractional port", "vless", `{"server":"a","server_port":44.5}`, Endpoint{}, true},
		{"not json", "vless", `nope`, Endpoint{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TunnelEndpoint(tc.protocol, json.RawMessage(tc.options))
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v (error %v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// Keys that end in _path read files and are refused; tcp_multi_path is Multipath TCP and isn't one of them.
func TestCheckTunnelPathKeys(t *testing.T) {
	base := func(extra string) []byte {
		return []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"x"` + extra + `}`)
	}
	if err := CheckTunnel("trojan", base(`,"tcp_multi_path":true`)); err != nil {
		t.Errorf("tcp_multi_path: %v", err)
	}
	for _, extra := range []string{`,"tls":{"certificate_path":"/etc/passwd"}`, `,"tls":{"ech":{"config_path":"/x"}}`, `,"private_key_path":"/x"`, `,"x_multi_path":true`} {
		if err := CheckTunnel("trojan", base(extra)); err == nil {
			t.Errorf("%s: want an error", extra)
		}
	}
}
