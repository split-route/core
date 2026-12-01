//go:build with_openvpn

package core

import (
	"context"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/split-route/core/config"
	"github.com/split-route/core/importers/links"
)

// A sing-box configuration with a ShadowTLS outbound imports as one server that passes CheckTunnel and starts in the engine.
func TestImportedShadowTLSServerStarts(t *testing.T) {
	r, err := links.Parse([]byte(`{"outbounds":[
	  {"type":"shadowsocks","tag":"ss","method":"aes-128-gcm","password":"p","udp_over_tcp":true,"detour":"stls"},
	  {"type":"shadowtls","tag":"stls","server":"s.example.com","server_port":443,"version":3,"password":"pw","tls":{"enabled":true,"server_name":"cloud.example.com"}}]}`))
	if err != nil || len(r.Nodes) != 1 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	startsNode(t, r.Nodes[0])
	// Without udp_over_tcp the same file imports but the core refuses the server, with the reason.
	r, err = links.Parse([]byte(`{"outbounds":[
	  {"type":"shadowsocks","tag":"ss","method":"aes-128-gcm","password":"p","detour":"stls"},
	  {"type":"shadowtls","tag":"stls","server":"s.example.com","server_port":443,"version":3,"password":"pw","tls":{"enabled":true,"server_name":"cloud.example.com"}}]}`))
	if err != nil || len(r.Nodes) != 1 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	if err := config.CheckTunnel(r.Nodes[0].Protocol, mustJSON(t, r.Nodes[0].Options)); err == nil || !strings.Contains(err.Error(), "UDP over TCP") {
		t.Errorf("CheckTunnel = %v, want the UDP over TCP reason", err)
	}
}

// sing-box must accept what Build makes for chains and ShadowTLS, and the real engine must start with it: Validate and the builder
// don't know sing-box's schema, and the order of outbounds that depend on each other is sing-box's to resolve.
func TestInstanceStartsChainsAndShadowTLS(t *testing.T) {
	trojan := `{"type":"trojan","server":"b.example.com","server_port":443,"password":"p","tls":{"enabled":true}}`
	vless := `{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`
	vmess := `{"type":"vmess","server":"v.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}`
	ss := `{"type":"shadowsocks","server":"s.example.com","server_port":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true,"shadowtls":{"version":3,"password":"pw","server_name":"cloud.example.com"}}`
	ssv1 := `{"type":"shadowsocks","server":"s.example.com","server_port":8388,"method":"aes-128-gcm","password":"p","udp_over_tcp":true,"shadowtls":{"version":1,"server_name":"cloud.example.com"}}`
	for name, ts := range map[string][]config.Tunnel{
		"one hop":                   {tj("a", "vless", "b", vless), tj("b", "trojan", "", trojan)},
		"three hops":                {tj("a", "vless", "b", vless), tj("b", "vmess", "c", vmess), tj("c", "trojan", "d", trojan), tj("d", "vless", "", vless)},
		"hops listed in any order":  {tj("b", "trojan", "", trojan), tj("a", "vless", "b", vless)},
		"shadowtls":                 {tj("s", "shadowsocks", "", ss)},
		"shadowtls v1":              {tj("s", "shadowsocks", "", ssv1)},
		"shadowtls behind a hop":    {tj("s", "shadowsocks", "b", ss), tj("b", "trojan", "", trojan)},
		"a hop that uses shadowtls": {tj("a", "vless", "s", vless), tj("s", "shadowsocks", "", ss)},
	} {
		t.Run(name, func(t *testing.T) {
			c := config.Config{Tunnels: ts, WorkDir: shortDir(t), Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}}
			e, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err != nil {
				t.Fatalf("the engine refused the config: %v", err)
			}
			if st := e.Status(); len(st.Tunnels) != len(ts) {
				t.Errorf("status = %+v", st.Tunnels)
			}
			e.Stop()
			// The same config in tun mode is accepted by sing-box (a tun can't be opened without root, but it can be created).
			c.Inbound = config.Inbound{}
			built, err := config.Build(c)
			if err != nil {
				t.Fatal(err)
			}
			ctx := include.Context(context.Background())
			var opts option.Options
			if err := singjson.UnmarshalContext(ctx, built, &opts); err != nil {
				t.Fatalf("sing-box can't read the tun config: %v", err)
			}
			inst, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatalf("sing-box refused the tun config: %v", err)
			}
			inst.Close()
		})
	}
}
