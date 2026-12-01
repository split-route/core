//go:build with_openvpn

package core

import (
	"encoding/json"
	"testing"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/links"
)

// Every protocol the engine accepts must also start in sing-box: Validate doesn't know the option schema, so a wrong
// key shows only here. The options are the shapes an app's edit dialog writes.
func TestNewProtocolsStart(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	const wgKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	const wgPub = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	cases := map[string]string{
		"socks":                `{"outbounds":[{"type":"socks","server":"a.example.com","server_port":1080,"version":"5","username":"u","password":"p","network":"tcp","udp_over_tcp":true,"connect_timeout":"5s","tcp_fast_open":true}]}`,
		"http":                 `{"outbounds":[{"type":"http","server":"a.example.com","server_port":8080,"username":"u","password":"p","path":"/x","headers":{"X-A":"b"},"tls":{"enabled":true,"server_name":"s"}}]}`,
		"ssh":                  `{"outbounds":[{"type":"ssh","server":"a.example.com","server_port":22,"user":"root","password":"p","client_version":"SSH-2.0-OpenSSH_9.0","host_key_algorithms":["ssh-ed25519"]}]}`,
		"hysteria":             `{"outbounds":[{"type":"hysteria","server":"a.example.com","server_port":443,"up_mbps":10,"down_mbps":50,"obfs":"x","auth_str":"pw","disable_mtu_discovery":true,"server_ports":["20000:30000"],"hop_interval":"30s","tls":{"enabled":true,"server_name":"s","alpn":["h3"]}}]}`,
		"snell":                `{"outbounds":[{"type":"snell","server":"a.example.com","server_port":443,"version":4,"psk":"pw","obfs_mode":"tls","obfs_host":"example.com"}]}`,
		"wireguard":            `{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"` + wgKey + `","mtu":1280,"peers":[{"address":"a.example.com","port":51820,"public_key":"` + wgPub + `","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":25,"reserved":[1,2,3]}]}]}`,
		"vless tls extras":     `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true,"server_name":"s","min_version":"1.2","max_version":"1.3","fragment":true,"record_fragment":true,"handshake_timeout":"10s","disable_sni":false,"ech":{"enabled":false},"utls":{"enabled":true,"fingerprint":"chrome"}},"multiplex":{"enabled":true,"protocol":"smux","brutal":{"enabled":true,"up_mbps":10,"down_mbps":50}},"transport":{"type":"grpc","service_name":"s","idle_timeout":"15s","ping_timeout":"15s","permit_without_stream":true}}]}`,
		"vless ws":             `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true},"transport":{"type":"ws","path":"/","headers":{"Host":"h"}}}]}`,
		"vless quic transport": `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true},"transport":{"type":"quic"}}]}`,
		"hysteria2 ports":      `{"outbounds":[{"type":"hysteria2","server":"a.example.com","server_port":443,"password":"p","server_ports":["20000:30000"],"hop_interval":"30s","hop_interval_max":"60s","bbr_profile":"standard","tls":{"enabled":true}}]}`,
		"shadowsocks uot":      `{"outbounds":[{"type":"shadowsocks","server":"a.example.com","server_port":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true}]}`,
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := links.Parse([]byte(cfg))
			if err != nil || len(r.Nodes) != 1 {
				t.Fatalf("parse: %v %+v", err, r)
			}
			if err := config.CheckTunnel(r.Nodes[0].Protocol, mustJSON(t, r.Nodes[0].Options)); err != nil {
				t.Fatalf("check: %v", err)
			}
			startsNode(t, r.Nodes[0])
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A wg-quick file imports as a tunnel the engine starts.
func TestWireGuardConfStarts(t *testing.T) {
	r, err := links.Parse([]byte("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\nMTU = 1280\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example.com:51820\nPersistentKeepalive = 25\n"))
	if err != nil || len(r.Nodes) != 1 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	if err := config.CheckTunnel(r.Nodes[0].Protocol, mustJSON(t, r.Nodes[0].Options)); err != nil {
		t.Fatalf("check: %v", err)
	}
	startsNode(t, r.Nodes[0])
}
