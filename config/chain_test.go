package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckChains(t *testing.T) {
	n := func(id, proto, via string) ChainNode { return ChainNode{ID: id, Protocol: proto, Via: via} }
	for name, c := range map[string]struct {
		nodes []ChainNode
		want  string // "" = ok, else a part of the error
	}{
		"no chains":            {[]ChainNode{n("a", "vless", ""), n("b", "wireguard", "")}, ""},
		"one hop":              {[]ChainNode{n("a", "vless", "b"), n("b", "trojan", "")}, ""},
		"three hops":           {[]ChainNode{n("a", "vless", "b"), n("b", "vmess", "c"), n("c", "shadowsocks", "d"), n("d", "trojan", "")}, ""},
		"four hops":            {[]ChainNode{n("a", "vless", "b"), n("b", "vmess", "c"), n("c", "shadowsocks", "d"), n("d", "trojan", "e"), n("e", "vless", "")}, "more than 3"},
		"itself":               {[]ChainNode{n("a", "vless", "a")}, "itself"},
		"a loop of two":        {[]ChainNode{n("a", "vless", "b"), n("b", "vless", "a")}, "loop"},
		"a loop of three":      {[]ChainNode{n("a", "vless", "b"), n("b", "vless", "c"), n("c", "vless", "a")}, "loop"},
		"a loop not through a": {[]ChainNode{n("a", "vless", "b"), n("b", "vless", "c"), n("c", "vless", "b")}, "loop"},
		"unknown hop":          {[]ChainNode{n("a", "vless", "zz")}, "doesn't exist"},
		"a quic server":        {[]ChainNode{n("a", "hysteria2", "b"), n("b", "vless", "")}, "can't go through"},
		"through a quic one":   {[]ChainNode{n("a", "vless", "b"), n("b", "tuic", "")}, "can't carry"},
		"through wireguard":    {[]ChainNode{n("a", "vless", "b"), n("b", "wireguard", "")}, "can't carry"},
		"through openvpn":      {[]ChainNode{n("a", "vless", "b"), n("b", "openvpn", "")}, "can't carry"},
		"through openconnect":  {[]ChainNode{n("a", "vless", "b"), n("b", "openconnect", "")}, "can't carry"},
		"an ssh server":        {[]ChainNode{n("a", "ssh", "b"), n("b", "vless", "")}, "can't go through"},
		"through socks":        {[]ChainNode{n("a", "vless", "b"), n("b", "socks", "")}, "can't carry"},
	} {
		err := CheckChains(c.nodes)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestShadowTLSObjectIsStrict(t *testing.T) {
	ss := func(extra string) []byte {
		return []byte(`{"type":"shadowsocks","server":"a.example.com","server_port":8388,"method":"aes-128-gcm","password":"p"` + extra + `}`)
	}
	good := `"shadowtls":{"version":3,"password":"pw","server_name":"cloud.example.com"}`
	if err := CheckTunnel("shadowsocks", ss(`,"udp_over_tcp":true,`+good)); err != nil {
		t.Fatalf("a shadowsocks server behind ShadowTLS: %v", err)
	}
	if err := CheckTunnel("shadowsocks", ss(`,"udp_over_tcp":{"enabled":true},`+good)); err != nil {
		t.Fatalf("udp_over_tcp as an object: %v", err)
	}
	for name, opts := range map[string]string{
		"no udp over tcp":           string(ss(`,` + good)),
		"udp over tcp off":          string(ss(`,"udp_over_tcp":false,` + good)),
		"other spelling":            string(ss(`,"udp_over_tcp":true,"ShadowTLS":{"version":3,"password":"pw","server_name":"x.example.com"}`)),
		"two spellings":             string(ss(`,"udp_over_tcp":true,` + good + `,"SHADOWTLS":{"version":3,"password":"pw","server_name":"x.example.com"}`)),
		"an extra key":              string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"x.example.com","detour":"direct"}`)),
		"an extra tls key":          string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"x.example.com","tls":{"utls":{}}}`)),
		"version 4":                 string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":4,"password":"pw","server_name":"x.example.com"}`)),
		"version 0":                 string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":0,"password":"pw","server_name":"x.example.com"}`)),
		"version 2.5":               string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":2.5,"password":"pw","server_name":"x.example.com"}`)),
		"v3 without a password":     string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":3,"server_name":"x.example.com"}`)),
		"no server name":            string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw"}`)),
		"a server name with a path": string(ss(`,"udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"x.example.com/a"}`)),
		"an object is expected":     string(ss(`,"udp_over_tcp":true,"shadowtls":"yes"`)),
	} {
		if err := CheckTunnel("shadowsocks", []byte(opts)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// Version 1 has no password; the other three protocols can be behind it; the rest can't.
	if err := CheckTunnel("trojan", []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"p","shadowtls":{"version":1,"server_name":"x.example.com"}}`)); err != nil {
		t.Errorf("trojan behind ShadowTLS v1: %v", err)
	}
	for _, p := range []string{"socks", "http", "ssh", "hysteria2", "tuic", "anytls", "snell", "hysteria"} {
		if err := CheckTunnel(p, []byte(`{"type":"`+p+`","server":"a.example.com","server_port":443,"shadowtls":{"version":1,"server_name":"x.example.com"}}`)); err == nil {
			t.Errorf("%s behind ShadowTLS: want an error", p)
		}
	}
}

func builtOutbounds(t *testing.T, tunnels []Tunnel, c Config) map[string]map[string]any {
	t.Helper()
	c.Tunnels, c.WorkDir = tunnels, t.TempDir()
	c.Inbound = Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}
	b, err := Build(c)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, o := range cfg.Outbounds {
		out[o["tag"].(string)] = o
	}
	return out
}

func tj(id, proto, via, opts string) Tunnel {
	return Tunnel{ID: id, Name: id, Protocol: proto, Via: via, Options: []byte(opts)}
}

func TestBuildWritesTheDetoursOfChainsAndShadowTLS(t *testing.T) {
	trojan := `{"type":"trojan","server":"b.example.com","server_port":443,"password":"p"}`
	vless := `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`
	ss := `{"type":"shadowsocks","server":"s.example.com","server_port":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"cloud.example.com"}}`
	out := builtOutbounds(t, []Tunnel{tj("a", "vless", "b", vless), tj("b", "trojan", "", trojan), tj("s", "shadowsocks", "", ss), tj("c", "shadowsocks", "b", ss)}, Config{})
	// A chained server goes through its hop and leaves its own name to it: no domain_resolver.
	if a := out["t-a"]; a["detour"] != "t-b" || a["domain_resolver"] != nil {
		t.Errorf("a chained server = %v", a)
	}
	if b := out["t-b"]; b["detour"] != nil || b["domain_resolver"] == nil {
		t.Errorf("the hop is a plain server that resolves its own name: %v", b)
	}
	// ShadowTLS: a second outbound with the real server's address, the server goes through it, and the object is not a sing-box key.
	stls, s := out["stls/t-s"], out["t-s"]
	if stls == nil || stls["type"] != "shadowtls" || stls["server"] != "s.example.com" || stls["server_port"] != float64(8388) || stls["version"] != float64(3) ||
		stls["password"] != "pw" || stls["domain_resolver"] == nil || stls["detour"] != nil {
		t.Errorf("the ShadowTLS outbound = %v", stls)
	}
	if tls, _ := stls["tls"].(map[string]any); tls["enabled"] != true || tls["server_name"] != "cloud.example.com" {
		t.Errorf("its tls = %v", stls["tls"])
	}
	if s["detour"] != "stls/t-s" || s["shadowtls"] != nil || s["domain_resolver"] != nil {
		t.Errorf("a server behind ShadowTLS = %v", s)
	}
	// Both at once: the ShadowTLS outbound goes through the hop, the server through the ShadowTLS outbound.
	if c, cs := out["stls/t-c"], out["t-c"]; c["detour"] != "t-b" || c["domain_resolver"] != nil || cs["detour"] != "stls/t-c" {
		t.Errorf("ShadowTLS and a hop: %v / %v", c, cs)
	}
	// Only servers are selector members, never the ShadowTLS outbounds.
	members, _ := out[SelectorTag]["outbounds"].([]any)
	for _, m := range members {
		if strings.HasPrefix(m.(string), "stls/") {
			t.Errorf("the selector holds %v", m)
		}
	}
	if len(members) != 5 { // the four servers and the pool
		t.Errorf("members = %v", members)
	}
}

// The ShadowTLS outbound takes the real server's address from the options the way sing-box reads them: a differently cased key
// (which passes the checks, since only a second spelling of the same name is refused) must not leave the outbound with no server.
func TestShadowTLSOutboundReadsTheServerKeyWithoutRegardToCase(t *testing.T) {
	ss := `{"type":"shadowsocks","Server":"s.example.com","SERVER_PORT":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"cloud.example.com"}}`
	out := builtOutbounds(t, []Tunnel{tj("s", "shadowsocks", "", ss)}, Config{})
	if stls := out["stls/t-s"]; stls["server"] != "s.example.com" || stls["server_port"] != float64(8388) {
		t.Errorf("the ShadowTLS outbound = %v", stls)
	}
}

func TestADetourInOptionsStaysRefusedWhenTheEngineWritesItsOwn(t *testing.T) {
	trojan := `{"type":"trojan","server":"b.example.com","server_port":443,"password":"p"}`
	for name, opts := range map[string]string{
		"detour":       `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","detour":"t-b"}`,
		"cased detour": `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","DeTour":"t-b"}`,
		"in tls":       `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true,"detour":"x"}}`,
	} {
		c := Config{WorkDir: t.TempDir(), Tunnels: []Tunnel{tj("a", "vless", "b", opts), tj("b", "trojan", "", trojan)}}
		if _, err := Build(c); err == nil {
			t.Errorf("%s: Build accepted a detour from the options", name)
		}
	}
	// A bad chain fails Build too (the engine never gets one).
	vless := `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`
	if _, err := Build(Config{WorkDir: t.TempDir(), Tunnels: []Tunnel{tj("a", "vless", "b", vless), tj("b", "vless", "a", vless)}}); err == nil {
		t.Error("a loop reached Build")
	}
}
