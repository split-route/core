package links

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func clashNodes(t *testing.T) map[string]Node {
	t.Helper()
	b, err := os.ReadFile("testdata/clash.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(b)
	if err != nil || len(r.Skipped) != 0 {
		t.Fatalf("%v, skipped %+v", err, r.Skipped)
	}
	out := map[string]Node{}
	for _, n := range r.Nodes {
		out[n.Name] = n
	}
	if len(out) != 18 {
		t.Fatalf("%d servers", len(out))
	}
	return out
}

func TestClashServersMapCompletely(t *testing.T) {
	nodes := clashNodes(t)
	for name, want := range map[string]string{
		"🇩🇪 ss":    `{"type":"shadowsocks","server":"ss.example.com","server_port":443,"method":"chacha20-ietf-poly1305","password":"0123"}`,
		"ss-uot":   `{"type":"shadowsocks","server":"ss.example.com","server_port":443,"method":"aes-128-gcm","password":"p","udp_over_tcp":{"enabled":true,"version":1}}`,
		"ss-obfs":  `{"type":"shadowsocks","server":"ss.example.com","server_port":443,"method":"aes-128-gcm","password":"p","plugin":"obfs-local","plugin_opts":"obfs=tls;obfs-host=bing.com"}`,
		"ss-v2ray": `{"type":"shadowsocks","server":"ss.example.com","server_port":443,"method":"aes-128-gcm","password":"p","plugin":"v2ray-plugin","plugin_opts":"mode=websocket;tls;host=h.example;path=/a\\;b;mux=0"}`,
		"ss-stls":  `{"type":"shadowsocks","server":"ss.example.com","server_port":443,"method":"aes-128-gcm","password":"p","udp_over_tcp":{"enabled":true,"version":2},"shadowtls":{"version":3,"server_name":"cloud.example.com","password":"q"}}`,
		"vmess-ws": `{"type":"vmess","server":"vm.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","alter_id":0,"security":"auto","tls":{"enabled":true,"server_name":"cdn.example.com"},"transport":{"type":"ws","path":"/ray","headers":{"Host":"cdn.example.com"},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}}`,
		"vmess-up": `{"type":"vmess","server":"vm.example.com","server_port":80,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","alter_id":0,"security":"auto","transport":{"type":"httpupgrade","path":"/u","host":"cdn.example.com"}}`,
		"trojan":   `{"type":"trojan","server":"tr.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"t.example","alpn":["h2","http/1.1"],"insecure":true}}`,
		"hy2":      `{"type":"hysteria2","server":"hy.example.com","server_port":20000,"server_ports":["20000:30000","40000:40000"],"hop_interval":"30s","password":"pw","up_mbps":30,"down_mbps":200,"obfs":{"type":"salamander","password":"o"},"tls":{"enabled":true,"server_name":"h.example"}}`,
		"wg":       `{"type":"wireguard","private_key":"eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=","address":["172.16.0.2/32","fd01::2/128"],"mtu":1408,"peers":[{"address":"192.0.2.1","port":2480,"public_key":"Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=","allowed_ips":["0.0.0.0/0","::/0"],"reserved":[209,98,59]}]}`,
		"vless-reality": `{"type":"vless","server":"vl.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"www.example.com",
			"utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"01234567"}}}`,
		"vless-grpc": `{"type":"vless","server":"vl.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true},"transport":{"type":"grpc","service_name":"svc"},"multiplex":{"enabled":true,"protocol":"smux","max_streams":8,"padding":true}}`,
	} {
		b, _ := json.Marshal(nodes[name].Options)
		var got, exp any
		_ = json.Unmarshal(b, &got)
		if err := json.Unmarshal([]byte(want), &exp); err != nil {
			t.Fatal(name, err)
		}
		if !reflect.DeepEqual(got, exp) {
			t.Errorf("%s:\n got %s\nwant %s", name, b, want)
		}
	}
	if nodes["trojan"].Warning == "" || nodes["vmess-ws"].Warning != "" {
		t.Error("only a server without certificate checks has the warning")
	}
}

// What the engine can't honor skips that server alone, names the setting and never shows a credential.
func TestClashSkipsWhatItCannotHonor(t *testing.T) {
	for setting, why := range map[string]string{
		"type: ssr":                `type "ssr"`,
		"type: snell, psk: s3cret": `type "snell"`,
		"type: trojan, password: s3cret, fingerprint: AA:BB":                         "without it",
		"type: trojan, password: s3cret, new-obfuscation: s3cret":                    `"new-obfuscation"`,
		"type: trojan, password: s3cret, dialer-proxy: other":                        "dialer-proxy",
		"type: trojan, password: s3cret, ss-opts: {enabled: true, password: s3cret}": "ss-opts",
		"type: trojan, password: s3cret, network: xhttp":                             "xhttp",
		"type: trojan, password: s3cret, client-fingerprint: netscape":               "netscape",
		"type: trojan, password: s3cret, skip-cert-verify: maybe":                    "skip-cert-verify",
		"type: trojan": "password is missing",
		"type: vless, uuid: s3cret, encryption: mlkem768x25519plus.native.s3cret":               "encryption",
		"type: vless, uuid: s3cret, tls: true, reality-opts: {short-id: ab}":                    "public key",
		"type: vmess, uuid: s3cret, network: http, http-opts: {path: [/]}":                      "HTTP obfuscation",
		"type: vmess, uuid: s3cret, network: ws, ws-opts: {path: /, new: 1}":                    "ws-opts.new",
		"type: ss, cipher: aes-128-gcm, password: s3cret, plugin: restls":                       "restls",
		"type: ss, cipher: aes-128-gcm, password: s3cret, plugin: obfs, plugin-opts: {mode: x}": "obfs mode",
		"type: tuic, token: s3cret":                     "TUIC v4",
		"type: hysteria2, password: s3cret, up: 3 Gbps": "Mbps",
		"type: socks5, tls: true":                       "SOCKS",
		"type: wireguard, private-key: s3cret, public-key: x, ip: 10.0.0.2, amnezia-wg-option: {jc: 5}": "AmneziaWG",
		"type: ssh, username: u, private-key: ./id_rsa":                                                 "file on another device",
	} {
		r, err := Parse([]byte("proxies:\n  - {name: bad, server: a.example.com, port: 443, " + setting + "}\n  - {name: good, server: a.example.com, port: 443, type: trojan, password: p}\n"))
		if err != nil || len(r.Nodes) != 1 || r.Nodes[0].Name != "good" || len(r.Skipped) != 1 {
			t.Errorf("%s: %v %+v", setting, err, r)
			continue
		}
		s := r.Skipped[0]
		if s.Label != "bad" || !strings.Contains(s.Reason, why) || strings.Contains(s.Reason, "s3cret") {
			t.Errorf("%s: skipped as %+v, want %q", setting, s, why)
		}
	}
}

// An alias stands for a part of the file at no cost to the writer: reading must not grow with every use of it.
func TestClashAliasesCannotMultiplyTheWork(t *testing.T) {
	var b strings.Builder
	b.WriteString("a: &a {" + strings.Repeat("k: 1, ", 2000) + "z: 1}\n")
	for _, x := range []string{"b a", "c b", "d c"} {
		b.WriteString(x[:1] + ": &" + x[:1] + " {<<: [" + strings.Repeat("*"+x[2:]+", ", 400) + "*" + x[2:] + "]}\n")
	}
	b.WriteString("proxies:\n" + strings.Repeat("  - {<<: *d, name: x, type: trojan}\n", 100))
	if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "too complex") {
		t.Fatalf("got %v", err)
	}
}

func FuzzClash(f *testing.F) {
	b, err := os.ReadFile("testdata/clash.yaml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(b))
	f.Add("proxies: [{type: ss, <<: [{}, {name: x}]}, 1, ~, [a]]")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parseClash(s)
		if err != nil {
			return
		}
		for _, n := range r.Nodes {
			if n.Protocol == "" || n.Server == "" || n.Options["type"] == nil {
				t.Fatalf("an unusable server: %+v", n)
			}
		}
	})
}
