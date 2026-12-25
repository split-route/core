//go:build with_openvpn

package core

import (
	"testing"

	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/links"
)

func TestEditorFieldsStart(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	const pin = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	tcp := `"connect_timeout":"5s","tcp_fast_open":true,"tcp_multi_path":true,"disable_tcp_keep_alive":false,"tcp_keep_alive":"5m","tcp_keep_alive_interval":"75s"`
	tlsAll := `"tls":{"enabled":true,"server_name":"s","alpn":["h2"],"insecure":true,"min_version":"1.2","max_version":"1.3","cipher_suites":["TLS_AES_128_GCM_SHA256"],"curve_preferences":["X25519"],"certificate_public_key_sha256":["` + pin + `"],"disable_sni":true,"fragment":true,"fragment_fallback_delay":"500ms","record_fragment":true,"handshake_timeout":"15s","utls":{"enabled":true,"fingerprint":"chrome_pq"}}`
	const hexPin = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	nat := `"udp_timeout":"5m","udp_mapping":"address_dependent","udp_filtering":"address_and_port_dependent","udp_nat_max":1024`
	h2 := `"idle_timeout":"30s","keep_alive_period":"10s","stream_receive_window":"4 MB","connection_receive_window":"8 MB","max_concurrent_streams":100`
	tlsH2 := `"tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"chrome"}}`
	cases := map[string]string{
		"vless all":         `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","flow":"xtls-rprx-vision","packet_encoding":"xudp","network":"tcp",` + tcp + `,` + tlsAll + `,"multiplex":{"enabled":true,"protocol":"yamux","max_connections":4,"min_streams":4,"padding":true,"brutal":{"enabled":true,"up_mbps":10,"down_mbps":50}}}]}`,
		"vless ws":          `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true},"transport":{"type":"ws","path":"/","headers":{"Host":"h"},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}}]}`,
		"vless http":        `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true},"transport":{"type":"http","host":["a"],"path":"/","method":"GET","idle_timeout":"15s","ping_timeout":"15s"}}]}`,
		"vless httpupgrade": `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true},"transport":{"type":"httpupgrade","host":"h","path":"/"}}]}`,
		"vless reality":     `{"outbounds":[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"` + id + `","tls":{"enabled":true,"server_name":"s","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"ab"}}}]}`,
		"vmess all":         `{"outbounds":[{"type":"vmess","server":"a.example.com","server_port":443,"uuid":"` + id + `","security":"zero","alter_id":0,"global_padding":true,"authenticated_length":true,"packet_encoding":"packetaddr","network":"tcp",` + tcp + `,"multiplex":{"enabled":true}}]}`,
		"trojan all":        `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","network":"tcp",` + tcp + `,` + tlsAll + `}]}`,
		"shadowsocks all":   `{"outbounds":[{"type":"shadowsocks","server":"a.example.com","server_port":443,"method":"aes-128-gcm","password":"p","plugin":"obfs-local","plugin_opts":"obfs=tls","udp_over_tcp":true,"network":"tcp",` + tcp + `,"multiplex":{"enabled":true}}]}`,
		"hysteria2 all":     `{"outbounds":[{"type":"hysteria2","server":"a.example.com","server_port":443,"password":"p","up_mbps":10,"down_mbps":50,"obfs":{"type":"salamander","password":"x"},"server_ports":["20000:30000"],"hop_interval":"30s","hop_interval_max":"60s","bbr_profile":"aggressive","brutal_debug":true,"disable_chrome_parrot":true,"connect_timeout":"5s","tls":{"enabled":true,"server_name":"s","alpn":["h3"],"insecure":true,"min_version":"1.3","fragment":true,"record_fragment":true,"handshake_timeout":"15s","certificate_public_key_sha256":["` + pin + `"]}}]}`,
		"tuic all":          `{"outbounds":[{"type":"tuic","server":"a.example.com","server_port":443,"uuid":"` + id + `","password":"p","congestion_control":"new_reno","udp_relay_mode":"quic","udp_over_stream":false,"zero_rtt_handshake":true,"heartbeat":"10s","connect_timeout":"5s","tls":{"enabled":true,"alpn":["h3"]}}]}`,
		"anytls all":        `{"outbounds":[{"type":"anytls","server":"a.example.com","server_port":443,"password":"p","idle_session_check_interval":"30s","idle_session_timeout":"30s","min_idle_session":2,"client_metadata":"x","connect_timeout":"5s","tcp_multi_path":true,"disable_tcp_keep_alive":true,"tcp_keep_alive":"5m","tcp_keep_alive_interval":"75s",` + tlsAll + `}]}`,
		"hysteria all":      `{"outbounds":[{"type":"hysteria","server":"a.example.com","server_port":443,"auth_str":"pw","up_mbps":10,"down_mbps":50,"obfs":"x","server_ports":["20000:30000"],"hop_interval":"30s","recv_window_conn":1048576,"recv_window":4194304,"disable_mtu_discovery":true,"connect_timeout":"5s","tls":{"enabled":true,"server_name":"s","alpn":["h3"]}}]}`,
		"socks all":         `{"outbounds":[{"type":"socks","server":"a.example.com","server_port":1080,"version":"4a","username":"u","password":"p","udp_over_tcp":true,"network":"tcp",` + tcp + `}]}`,
		"http all":          `{"outbounds":[{"type":"http","server":"a.example.com","server_port":8080,"username":"u","password":"p","path":"/x",` + tcp + `,"tls":{"enabled":true,"server_name":"s","min_version":"1.2","fragment":true}}]}`,
		"ssh all":           `{"outbounds":[{"type":"ssh","server":"a.example.com","server_port":22,"user":"root","password":"p","private_key_passphrase":"x","host_key":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"],"host_key_algorithms":["ssh-ed25519"],"client_version":"SSH-2.0-OpenSSH_9.0","cipher":["aes128-ctr"],"mac":["hmac-sha2-256"],"kex_algorithm":["curve25519-sha256"],` + tcp + `}]}`,
		"snell all":         `{"outbounds":[{"type":"snell","server":"a.example.com","server_port":443,"version":4,"psk":"pw","obfs_mode":"http","obfs_host":"example.com","userkey":"k","reuse":true,"network":"tcp",` + tcp + `}]}`,
		"snell v6":          `{"outbounds":[{"type":"snell","server":"a.example.com","server_port":443,"version":6,"psk":"pw"}]}`,
		"wireguard all":     `{"endpoints":[{"type":"wireguard","name":"wgx","address":["10.0.0.2/32","fd00::2/128"],"private_key":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","mtu":1280,"listen_port":51821,"udp_timeout":"5m","workers":2,"connect_timeout":"5s","peers":[{"address":"a.example.com","port":51820,"public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","pre_shared_key":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":25}]}]}`,
		"tls ech":           `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"ech":{"enabled":true,"query_server_name":"q.example.com"}}}]}`,
		"tls spoof":         `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"spoof":"example.com","spoof_method":"wrong-sequence"}}]}`,
		"tls sha256":        `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"certificate_sha256":["` + hexPin + `"]}}]}`,
		"tls segment":       `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"fragment":"segment","fragment_fallback_delay":"500ms"}}]}`,
		"tls disorder":      `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"fragment":"disorder"}}]}`,
		"tls record":        `{"outbounds":[{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"fragment":"record"}}]}`,
		"anytls reality":    `{"outbounds":[{"type":"anytls","server":"a.example.com","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"s","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"ab"}}}]}`,
		"http 1":            `{"outbounds":[{"type":"http","server":"a.example.com","server_port":8080,"version":1,"headers":{"X-A":["b","c"]}}]}`,
		"http 2":            `{"outbounds":[{"type":"http","server":"a.example.com","server_port":443,"version":2,"disable_version_fallback":true,"connection_rotation_interval":"10m",` + h2 + `,"tls":{"enabled":true}}]}`,
		"http reality":      `{"outbounds":[{"type":"http","server":"a.example.com","server_port":443,"tls":{"enabled":true,"server_name":"s","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"ab"}}}]}`,
		"http 3":            `{"outbounds":[{"type":"http","server":"a.example.com","server_port":443,"version":3,` + h2 + `,"initial_packet_size":1280,"disable_path_mtu_discovery":true,"tls":{"enabled":true}}]}`,
		"hysteria auth":     `{"outbounds":[{"type":"hysteria","server":"a.example.com","server_port":443,"auth":"cHc=","up_mbps":10,"down_mbps":50,"network":"tcp","tls":{"enabled":true}}]}`,
		"hysteria2 network": `{"outbounds":[{"type":"hysteria2","server":"a.example.com","server_port":443,"password":"p","network":"tcp","tls":{"enabled":true}}]}`,
		"hysteria2 realm":   `{"outbounds":[{"type":"hysteria2","tag":"r","password":"p","realm":{"server_url":"https://realm.example.com","realm_id":"id","token":"t","stun_servers":["stun.example.com:3478"],"ip_version":4,"port_mapping":{"enabled":true,"lifetime":"1h","timeout":"5s"}},"tls":{"enabled":true,"server_name":"s"}}]}`,
		"tuic network":      `{"outbounds":[{"type":"tuic","server":"a.example.com","server_port":443,"uuid":"` + id + `","network":"tcp","tls":{"enabled":true}}]}`,
		"uot 1":             `{"outbounds":[{"type":"shadowsocks","server":"a.example.com","server_port":443,"method":"aes-128-gcm","password":"p","udp_over_tcp":{"enabled":true,"version":1}}]}`,
		"uot 2":             `{"outbounds":[{"type":"socks","server":"a.example.com","server_port":1080,"udp_over_tcp":{"enabled":true,"version":2}}]}`,
		"wireguard nat":     `{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",` + nat + `,"peers":[{"address":"a.example.com","port":51820,"public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","allowed_ips":["0.0.0.0/0"]}]}]}`,
		"masque all":        `{"endpoints":[{"type":"masque-client","server":"a.example.com","username":"u","password":"p","server_port":443,"mtu":1280,"protocol":"connect-ip","path":"/x","headers":{"X-A":"b"},"version":3,"disable_version_fallback":true,"address":["10.0.0.2/32"],"advertise_routes":["10.1.0.0/16"],"connection_rotation_interval":"10m",` + nat + `,` + h2 + `,"initial_packet_size":1400,"disable_path_mtu_discovery":true,` + `"tls":{"enabled":true,"server_name":"s","insecure":true}}]}`,
		"masque 2":          `{"endpoints":[{"type":"masque-client","connect_timeout":"5s","reuse_addr":true,"udp_fragment":true,"server":"a.example.com","server_port":443,"version":2,"http2_connect_mode":"plain","capsule_include_context_id":true,` + h2 + `,` + tcp + `,` + tlsH2 + `}]}`,
		"naive all":         `{"outbounds":[{"type":"naive","server":"a.example.com","server_port":443,"username":"u","password":"p","insecure_concurrency":2,"extra_headers":{"X-A":"b"},"stream_receive_window":"4 MB","connection_receive_window":"8 MB","connection_rotation_interval":"10m","udp_over_tcp":true,` + tcp + `,"tls":{"enabled":true,"server_name":"s","ech":{"enabled":true,"query_server_name":"q"}}}]}`,
		"naive quic":        `{"outbounds":[{"type":"naive","connect_timeout":"5s","reuse_addr":true,"udp_fragment":true,"server":"a.example.com","server_port":443,"username":"u","password":"p","quic":true,"quic_congestion_control":"bbr2","quic_session_receive_window":"20 MB","tls":{"enabled":true}}]}`,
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
