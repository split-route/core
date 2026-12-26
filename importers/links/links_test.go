package links

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

func b64(s string) string  { return base64.StdEncoding.EncodeToString([]byte(s)) }
func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func vmessLink(j string) string { return "vmess://" + b64(j) }

// Every link a user can paste, with what must come out of it.
func TestParseLink(t *testing.T) {
	tests := []struct {
		name  string
		link  string
		want  Node // Name, Protocol, Server compared; Options by subset
		check func(t *testing.T, o map[string]any)
	}{
		{
			name: "vless reality",
			link: "vless://" + uuid + "@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=7xhH4b_VkliBxGulljcyPOH-bYUA2dl-XAdZAsfhk04&sid=6ba85179e30d4fc2&type=tcp&headerType=none#Reality%20%F0%9F%87%BA%F0%9F%87%B8",
			want: Node{Name: "Reality 🇺🇸", Protocol: "vless", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				tls := o["tls"].(map[string]any)
				r := tls["reality"].(map[string]any)
				if o["flow"] != "xtls-rprx-vision" || r["public_key"] != "7xhH4b_VkliBxGulljcyPOH-bYUA2dl-XAdZAsfhk04" || r["short_id"] != "6ba85179e30d4fc2" || tls["server_name"] != "www.microsoft.com" {
					t.Errorf("got %v", o)
				}
				if tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
					t.Errorf("utls: %v", tls["utls"])
				}
			},
		},
		{
			name: "vless websocket with early data and bracketed IPv6",
			link: "vless://" + uuid + "@[2001:db8::1]:8443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws%3Fed%3D2048&alpn=h2,http/1.1#v6",
			want: Node{Name: "v6", Protocol: "vless", Server: "[2001:db8::1]:8443"},
			check: func(t *testing.T, o map[string]any) {
				tr := o["transport"].(map[string]any)
				if o["server"] != "2001:db8::1" || tr["type"] != "ws" || tr["path"] != "/ws" || tr["max_early_data"] != 2048 ||
					tr["early_data_header_name"] != "Sec-WebSocket-Protocol" || tr["headers"].(map[string]any)["Host"] != "cdn.example.com" {
					t.Errorf("got %v", o)
				}
				if !reflect.DeepEqual(o["tls"].(map[string]any)["alpn"], []string{"h2", "http/1.1"}) {
					t.Errorf("alpn: %v", o["tls"])
				}
			},
		},
		{
			name: "vless grpc",
			link: "vless://" + uuid + "@example.com:443?security=tls&sni=example.com&type=grpc&serviceName=svc",
			want: Node{Name: "example.com", Protocol: "vless", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["transport"].(map[string]any)["service_name"] != "svc" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "vmess json with string port and aid",
			link: vmessLink(`{"v":"2","ps":"vm test","add":"example.com","port":"443","id":"` + uuid + `","aid":"0","scy":"auto","net":"ws","type":"none","host":"example.com","path":"/ws?ed=2048","tls":"tls","sni":"example.com"}`),
			want: Node{Name: "vm test", Protocol: "vmess", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["uuid"] != uuid || o["alter_id"] != 0 || o["security"] != "auto" || o["transport"].(map[string]any)["max_early_data"] != 2048 {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "vmess json with numeric port, URL-safe base64 without padding",
			link: "vmess://" + b64u(`{"ps":"n","add":"1.2.3.4","port":8080,"id":"`+uuid+`","aid":2,"net":"tcp"}`),
			want: Node{Name: "n", Protocol: "vmess", Server: "1.2.3.4:8080"},
			check: func(t *testing.T, o map[string]any) {
				if o["alter_id"] != 2 || o["server_port"] != 8080 || o["tls"] != nil {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "ss SIP002 with base64url userinfo",
			link: "ss://" + b64u("aes-256-gcm:password") + "@example.com:8388#SS%20node",
			want: Node{Name: "SS node", Protocol: "shadowsocks", Server: "example.com:8388"},
			check: func(t *testing.T, o map[string]any) {
				if o["method"] != "aes-256-gcm" || o["password"] != "password" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "ss 2022 with percent-encoded userinfo",
			link: "ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@example.com:8388#ss2022",
			want: Node{Name: "ss2022", Protocol: "shadowsocks", Server: "example.com:8388"},
			check: func(t *testing.T, o map[string]any) {
				if o["method"] != "2022-blake3-aes-256-gcm" || o["password"] != "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI=" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "ss legacy, whole body in base64",
			link: "ss://" + b64("chacha20-ietf-poly1305:pa:ss@example.com:443") + "#legacy",
			want: Node{Name: "legacy", Protocol: "shadowsocks", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["method"] != "chacha20-ietf-poly1305" || o["password"] != "pa:ss" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "ss with obfs plugin",
			link: "ss://" + b64u("aes-128-gcm:pw") + "@example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.org#obfs",
			want: Node{Name: "obfs", Protocol: "shadowsocks", Server: "example.com:8388"},
			check: func(t *testing.T, o map[string]any) {
				if o["plugin"] != "obfs-local" || o["plugin_opts"] != "obfs=http;obfs-host=example.org" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "trojan over websocket",
			link: "trojan://password123@example.com:443?security=tls&sni=example.com&type=ws&host=example.com&path=%2Ftrojan#Trojan",
			want: Node{Name: "Trojan", Protocol: "trojan", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["password"] != "password123" || o["transport"].(map[string]any)["path"] != "/trojan" || o["tls"].(map[string]any)["enabled"] != true {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "trojan is TLS by default",
			link: "trojan://pw@example.com:443",
			want: Node{Name: "example.com", Protocol: "trojan", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["tls"].(map[string]any)["enabled"] != true {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "hysteria2 with salamander and port hopping, insecure",
			link: "hy2://letmein@example.com:443/?sni=example.com&obfs=salamander&obfs-password=gawrgura&insecure=1&mport=20000-30000#hy2",
			want: Node{Name: "hy2", Protocol: "hysteria2", Server: "example.com:443", Warning: "Certificate checks are off for this server."},
			check: func(t *testing.T, o map[string]any) {
				ob := o["obfs"].(map[string]any)
				if o["password"] != "letmein" || ob["type"] != "salamander" || ob["password"] != "gawrgura" ||
					!reflect.DeepEqual(o["server_ports"], []string{"20000:30000"}) || o["tls"].(map[string]any)["insecure"] != true {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "tuic",
			link: "tuic://" + uuid + ":secret@example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=example.com#tuic",
			want: Node{Name: "tuic", Protocol: "tuic", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["uuid"] != uuid || o["password"] != "secret" || o["congestion_control"] != "bbr" || o["udp_relay_mode"] != "native" {
					t.Errorf("got %v", o)
				}
			},
		},
		{
			name: "anytls",
			link: "anytls://secret@example.com:443?sni=example.com#anytls",
			want: Node{Name: "anytls", Protocol: "anytls", Server: "example.com:443"},
			check: func(t *testing.T, o map[string]any) {
				if o["password"] != "secret" || o["tls"].(map[string]any)["server_name"] != "example.com" {
					t.Errorf("got %v", o)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := ParseLink(tt.link)
			if err != nil {
				t.Fatal(err)
			}
			if n.Name != tt.want.Name || n.Protocol != tt.want.Protocol || n.Server != tt.want.Server || n.Warning != tt.want.Warning {
				t.Errorf("got %+v, want %+v", n, tt.want)
			}
			if n.Options["type"] != tt.want.Protocol {
				t.Errorf("options type = %v", n.Options["type"])
			}
			tt.check(t, n.Options)
			if _, err := json.Marshal(n.Options); err != nil {
				t.Errorf("options must be JSON: %v", err)
			}
		})
	}
}

// A link that asks for something the engine can't do is refused by name, never
// downgraded. The reason must not repeat the link's secrets.
func TestParseLinkRefusals(t *testing.T) {
	tests := []struct{ name, link, reason string }{
		{"reality without public key", "vless://" + uuid + "@example.com:443?security=reality&sni=example.com&fp=chrome", "public key"},
		{"reality without sni", "vless://" + uuid + "@example.com:443?security=reality&pbk=abc", "server name"},
		{"xhttp transport", "vless://" + uuid + "@example.com:443?security=tls&type=xhttp&path=%2Fx", "xhttp"},
		{"splithttp transport", "vless://" + uuid + "@example.com:443?security=tls&type=splithttp", "splithttp"},
		{"mkcp transport", "vless://" + uuid + "@example.com:443?type=kcp", "kcp"},
		{"old xtls flow", "vless://" + uuid + "@example.com:443?security=tls&flow=xtls-rprx-direct", "flow"},
		{"vless encryption", "vless://" + uuid + "@example.com:443?encryption=mlkem768x25519plus.native.0rtt.secret", "encryption"},
		{"tcp http obfuscation", "vless://" + uuid + "@example.com:443?type=tcp&headerType=http", "obfuscation"},
		{"unknown security", "vless://" + uuid + "@example.com:443?security=xtls", "security"},
		{"unknown fingerprint", "vless://" + uuid + "@example.com:443?security=tls&fp=netscape", "fingerprint"},
		{"hysteria2 pin", "hysteria2://pw@example.com:443/?pinSHA256=AB:CD", "pinSHA256"},
		{"vmess over quic", vmessLink(`{"add":"example.com","port":"443","id":"` + uuid + `","net":"quic"}`), "quic"},
		{"ss unknown plugin", "ss://" + b64u("aes-128-gcm:pw") + "@example.com:8388/?plugin=kcptun", "kcptun"},
		{"no port", "trojan://pw@example.com", "port"},
		{"ssr", "ssr://abc", "ssr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseLink(tt.link)
			if err == nil {
				t.Fatal("expected a refusal")
			}
			if !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("reason %q should mention %q", err, tt.reason)
			}
			for _, secret := range []string{uuid, "pw@", "AB:CD", "secret"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("reason leaks %q: %v", secret, err)
				}
			}
		})
	}
}

func TestParseBodies(t *testing.T) {
	good1 := "trojan://pw1@a.example.com:443#A"
	good2 := "vless://" + uuid + "@b.example.com:443?security=tls#B"
	bad := "vless://" + uuid + "@c.example.com:443?type=xhttp#C xhttp"
	plain := good1 + "\n# a comment\n\n" + bad + "\r\n" + good2 + "\n"

	t.Run("plain list keeps good nodes and names the skipped one", func(t *testing.T) {
		r, err := Parse([]byte(plain))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Nodes) != 2 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, "xhttp") || r.Skipped[0].Label != "C xhttp" {
			t.Errorf("got %+v", r)
		}
	})
	for name, body := range map[string]string{
		"base64 standard":       b64(plain),
		"base64 url-safe":       base64.URLEncoding.EncodeToString([]byte(plain)),
		"base64 unpadded":       strings.TrimRight(b64(plain), "="),
		"base64 wrapped lines":  wrap(b64(plain), 20),
		"base64 with BOM/space": "\ufeff  " + b64(plain) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := Parse([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Nodes) != 2 || len(r.Skipped) != 1 {
				t.Errorf("got %d nodes, %d skipped", len(r.Nodes), len(r.Skipped))
			}
		})
	}

	t.Run("sing-box outbounds", func(t *testing.T) {
		body := `{"outbounds":[
		 {"type":"selector","tag":"proxy","outbounds":["a"]},
		 {"type":"direct","tag":"direct"},
		 {"type":"trojan","tag":"A","server":"a.example.com","server_port":443,"password":"pw","domain_resolver":"local","tls":{"enabled":true,"insecure":true}},
		 {"type":"ssh","tag":"S","server":"s.example.com","server_port":22},
		 {"type":"vless","tag":"NoPort","server":"x.example.com"}
		],"endpoints":[{"type":"wireguard","tag":"wg"}]}`
		r, err := Parse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		// ssh is a protocol now (a node); the WireGuard endpoint has no peer, so it and the outbound with no port are skipped.
		if len(r.Nodes) != 2 || r.Nodes[0].Name != "A" || r.Nodes[0].Server != "a.example.com:443" || r.Nodes[0].Warning == "" || r.Nodes[1].Protocol != "ssh" {
			t.Fatalf("nodes: %+v", r.Nodes)
		}
		if _, ok := r.Nodes[0].Options["tag"]; ok {
			t.Error("tag must be removed")
		}
		if _, ok := r.Nodes[0].Options["domain_resolver"]; ok {
			t.Error("domain_resolver must be removed")
		}
		if len(r.Skipped) != 2 {
			t.Errorf("skipped: %+v", r.Skipped)
		}
	})

	t.Run("sing-box wireguard endpoint", func(t *testing.T) {
		body := `{"endpoints":[
		 {"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"k","domain_resolver":"local","peers":[{"address":"w.example.com","port":51820,"public_key":"p","allowed_ips":["0.0.0.0/0"]}]},
		 {"type":"tailscale","tag":"ts"}
		]}`
		r, err := Parse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Nodes) != 1 || r.Nodes[0].Protocol != "wireguard" || r.Nodes[0].Name != "wg" || r.Nodes[0].Server != "w.example.com:51820" {
			t.Fatalf("nodes: %+v", r.Nodes)
		}
		if _, ok := r.Nodes[0].Options["tag"]; ok {
			t.Error("tag must be removed")
		}
		if _, ok := r.Nodes[0].Options["domain_resolver"]; ok {
			t.Error("domain_resolver must be removed")
		}
		if len(r.Skipped) != 1 || r.Skipped[0].Label != "ts" {
			t.Errorf("skipped: %+v", r.Skipped)
		}
	})

	for name, tt := range map[string]struct{ body, reason string }{
		"empty":                 {"  \n", "nothing"},
		"html page":             {"<html><body>Please log in</body></html>", "not a list"},
		"clash without servers": {"port: 7890\nproxies: []\n", "no servers"},
		"clash with providers":  {"proxy-providers:\n  a:\n    url: https://a.example/x\n", "proxy-providers"},
		"clash that isn't yaml": {"proxies:\n  - {name: a, password: s3cret\n", "isn't valid YAML"},
		"plain words":           {"hello world", "not a list"},
		"empty json":            {`{"log":{}}`, "no outbounds"},
		"bad json":              {`{"outbounds":`, "malformed"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			_, err := Parse([]byte(tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("got %v, want an error mentioning %q", err, tt.reason)
			}
		})
	}
}

func TestParseTooMany(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= MaxNodes; i++ {
		b.WriteString("trojan://pw@a.example.com:443#n\n")
	}
	if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("got %v", err)
	}
}

// A skip label for an opaque link must not echo its body.
func TestLabelsHideSecrets(t *testing.T) {
	for _, line := range []string{
		"vmess://" + b64(`{"add":"x","id":"secret-id"}`),
		"ss://" + b64("aes-128-gcm:hunter2@example.com:1"),
		"trojan://hunter2@example.com:443?type=xhttp",
	} {
		if l := label(line); strings.Contains(l, "hunter2") || strings.Contains(l, "secret-id") || strings.Contains(l, "eyJ") {
			t.Errorf("label %q leaks", l)
		}
	}
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	return b.String() + s
}

func TestParseWireGuardConf(t *testing.T) {
	const conf = `# exported
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1280
PostUp = iptables -A FORWARD -i %i -j ACCEPT

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wg.example.com:51820
PersistentKeepalive = 25
`
	r, err := Parse([]byte(conf))
	if err != nil || len(r.Nodes) != 1 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	n := r.Nodes[0]
	if n.Protocol != "wireguard" || n.Name != "wg.example.com" || n.Server != "wg.example.com:51820" || n.Warning == "" {
		t.Fatalf("node: %+v", n)
	}
	if n.Options["mtu"] != 1280 || len(n.Options["address"].([]string)) != 2 {
		t.Errorf("options: %+v", n.Options)
	}
	p := n.Options["peers"].([]any)[0].(map[string]any)
	if p["port"] != 51820 || p["persistent_keepalive_interval"] != 25 || len(p["allowed_ips"].([]string)) != 2 || p["pre_shared_key"] == nil {
		t.Errorf("peer: %+v", p)
	}
	for name, bad := range map[string]string{
		"amnezia":      "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\nJc = 4\n[Peer]\nPublicKey = p\nEndpoint = a:1\n",
		"no endpoint":  "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p\n",
		"no key":       "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p\nEndpoint = a:1\n",
		"no address":   "[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = p\nEndpoint = a:1\n",
		"unknown key":  "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\nMagic = 1\n[Peer]\nPublicKey = p\nEndpoint = a:1\n",
		"bad endpoint": "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p\nEndpoint = nohost\n",
		"no peer":      "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestSingBoxOpenConnectEndpoint(t *testing.T) {
	r, err := Parse([]byte(`{"endpoints":[{"type":"openconnect","tag":"Office","server":"https://vpn.example.com:8443/portal","flavor":"gp","auth_group":"staff","domain_resolver":"x"}]}`))
	if err != nil || len(r.Nodes) != 1 || len(r.Skipped) != 0 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	n := r.Nodes[0]
	if n.Protocol != "openconnect" || n.Name != "Office" || n.Server != "vpn.example.com:8443" {
		t.Errorf("node = %+v", n)
	}
	if _, has := n.Options["tag"]; has {
		t.Error("the tag is the engine's")
	}
	if _, has := n.Options["domain_resolver"]; has {
		t.Error("the domain resolver is the engine's")
	}
	for name, cfg := range map[string]string{
		"stored username": `{"endpoints":[{"type":"openconnect","server":"vpn.example.com","username":"u"}]}`,
		"stored password": `{"endpoints":[{"type":"openconnect","server":"vpn.example.com","password":"p"}]}`,
		"stored cookie":   `{"endpoints":[{"type":"openconnect","server":"vpn.example.com","cookie":"c"}]}`,
		"no server":       `{"endpoints":[{"type":"openconnect","flavor":"gp"}]}`,
		"cased password":  `{"endpoints":[{"type":"openconnect","server":"vpn.example.com","PassWord":"p"}]}`,
	} {
		r, err := Parse([]byte(cfg))
		if err != nil || len(r.Nodes) != 0 || len(r.Skipped) != 1 {
			t.Errorf("%s: want one skip, got %v %+v", name, err, r)
		}
	}
}

func TestSingBoxSSTPAndIKEv2Endpoints(t *testing.T) {
	r, err := Parse([]byte(`{"endpoints":[
	  {"type":"sstp-client","tag":"Office","server":"vpn.example.com","system":true,"domain_resolver":"x","tls":{"enabled":true}},
	  {"type":"ikev2-client","server":"ike.example.com","transport":"udp_encapsulation","remote_id":"ike.example.com"},
	  {"type":"ikev2-client","server":"ike.example.com","username":"u"},
	  {"type":"sstp-client","tls":{"enabled":true}}]}`))
	if err != nil || len(r.Nodes) != 2 || len(r.Skipped) != 2 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	if n := r.Nodes[0]; n.Protocol != "sstp" || n.Name != "Office" || n.Server != "vpn.example.com:443" || n.Options["tag"] != nil || n.Options["system"] != nil {
		t.Errorf("sstp = %+v", n)
	}
	if n := r.Nodes[1]; n.Protocol != "ikev2" || n.Name != "ike.example.com" || n.Server != "ike.example.com:4500" {
		t.Errorf("ikev2 = %+v", n)
	}
}

func TestSingBoxShadowTLSBecomesAServersOption(t *testing.T) {
	cfg := `{"outbounds":[
	  {"type":"shadowsocks","tag":"ss","method":"aes-128-gcm","password":"p","udp_over_tcp":true,"detour":"stls"},
	  {"type":"shadowtls","tag":"stls","server":"s.example.com","server_port":443,"version":3,"password":"pw","tls":{"enabled":true,"server_name":"cloud.example.com"},"domain_resolver":"x"}
	]}`
	r, err := Parse([]byte(cfg))
	if err != nil || len(r.Nodes) != 1 || len(r.Skipped) != 0 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	n := r.Nodes[0]
	st, _ := n.Options["shadowtls"].(map[string]any)
	if n.Protocol != "shadowsocks" || n.Server != "s.example.com:443" || n.Options["detour"] != nil || n.Options["server"] != "s.example.com" ||
		st["version"] != float64(3) || st["password"] != "pw" || st["server_name"] != "cloud.example.com" {
		t.Errorf("node = %+v", n)
	}
	for name, cfg := range map[string]string{
		"a detour to something else": `{"outbounds":[{"type":"vless","tag":"a","server":"a.example.com","server_port":443,"uuid":"u","detour":"b"},{"type":"trojan","tag":"b","server":"b.example.com","server_port":443,"password":"p"}]}`,
		"an unknown detour":          `{"outbounds":[{"type":"vless","tag":"a","server":"a.example.com","server_port":443,"uuid":"u","detour":"nope"}]}`,
		"a ShadowTLS with a detour":  `{"outbounds":[{"type":"trojan","tag":"a","password":"p","detour":"s"},{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"detour":"x","tls":{"enabled":true,"server_name":"c.example.com"}}]}`,
		"a ShadowTLS with utls":      `{"outbounds":[{"type":"trojan","tag":"a","password":"p","detour":"s"},{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"tls":{"enabled":true,"server_name":"c.example.com","utls":{"enabled":true,"fingerprint":"chrome"}}}]}`,
		"a ShadowTLS with alpn":      `{"outbounds":[{"type":"trojan","tag":"a","password":"p","detour":"s"},{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"tls":{"enabled":true,"server_name":"c.example.com","alpn":["h2"]}}]}`,
		"no server name":             `{"outbounds":[{"type":"trojan","tag":"a","password":"p","detour":"s"},{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"tls":{"enabled":true}}]}`,
		"a socks behind it":          `{"outbounds":[{"type":"socks","tag":"a","detour":"s"},{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"tls":{"enabled":true,"server_name":"c.example.com"}}]}`,
		"a ShadowTLS alone":          `{"outbounds":[{"type":"shadowtls","tag":"s","server":"s.example.com","server_port":443,"version":1,"tls":{"enabled":true,"server_name":"c.example.com"}}]}`,
	} {
		r, err := Parse([]byte(cfg))
		imported := false
		for _, n := range r.Nodes {
			imported = imported || n.Name == "a" || n.Protocol == "shadowtls"
		}
		if err != nil || imported || len(r.Skipped) == 0 {
			t.Errorf("%s: the server that goes through it must be skipped with a reason, got %v %+v", name, err, r)
		}
	}
	// The imported options pass the core's checks (the importer must not make something CheckTunnel refuses): see core.
}

func TestLinkECH(t *testing.T) {
	cfg := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 70))
	n, err := ParseLink("trojan://pw@example.com:443?security=tls&sni=example.com&ech=" + url.QueryEscape(cfg) + "#x")
	if err != nil {
		t.Fatal(err)
	}
	o := n.Options
	ech := o["tls"].(map[string]any)["ech"].(map[string]any)
	lines := ech["config"].([]string)
	if ech["enabled"] != true || lines[0] != "-----BEGIN ECH CONFIGS-----" || lines[len(lines)-1] != "-----END ECH CONFIGS-----" {
		t.Fatalf("ech = %v", ech)
	}
	n, err = ParseLink("trojan://pw@example.com:443?security=tls&echConfigList=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") + "#x")
	if err != nil {
		t.Fatal(err)
	}
	o = n.Options
	if e := o["tls"].(map[string]any)["ech"].(map[string]any); e["query_server_name"] != "cloudflare-ech.com" || e["config"] != nil {
		t.Fatalf("ech = %v", e)
	}
	if _, err = ParseLink("trojan://pw@example.com:443?security=tls&ech=%25%25"); err == nil {
		t.Fatal("a broken ECH value was accepted")
	}
}
