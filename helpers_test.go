package core

import (
	"encoding/json"
	"testing"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/openvpn"
)

const profile = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nremote-cert-tls server\n" +
	"<ca>\n-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n</ca>\n" +
	"<cert>\n-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n</cert>\n" +
	"<key>\n-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n</key>\n"

func ovpnTunnel(t *testing.T, id, name string) config.Tunnel {
	t.Helper()
	p, err := openvpn.Parse([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := openvpn.Endpoint(p, "x", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ep)
	return config.Tunnel{ID: id, Name: name, Protocol: "openvpn", Options: b}
}

func baseConfig(t *testing.T) config.Config {
	return config.Config{
		Tunnels: []config.Tunnel{ovpnTunnel(t, "office", "Office"), ovpnTunnel(t, "home", "Home")},
		WorkDir: "/data/split-route",
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 18080},
	}
}

func parse(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func tj(id, proto, via, opts string) config.Tunnel {
	return config.Tunnel{ID: id, Name: id, Protocol: proto, Via: via, Options: []byte(opts)}
}
