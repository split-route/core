//go:build with_openvpn

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/split-route/core/config"
	"github.com/split-route/core/warp"
)

func fakeWarp(t *testing.T, tunnel string, s warp.Settings) *config.Warp {
	t.Helper()
	k := warp.Keys{Tunnel: tunnel, PrivateKey: "QCAtMbFsY0xM0xqWq0dfWlBOvYJxLXmGVkFxXQAAAEA=", PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Reserved: []byte{1, 2, 3}, V4: "172.16.0.2", V6: "2606:4700:110::2"}
	b, _ := json.Marshal(k)
	w, err := s.Config(b)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// sing-box must accept WARP on either side of every protocol there is.
func TestInstanceStartsWithWarpAroundEveryProtocol(t *testing.T) {
	uuid := `"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"`
	at := `"server":"a.example.com","server_port":443`
	tls := `"tls":{"enabled":true}`
	var ts []config.Tunnel
	for proto, o := range map[string]string{
		"vless": `{"type":"vless",` + at + `,` + uuid + `}`, "vmess": `{"type":"vmess",` + at + `,` + uuid + `}`, "trojan": `{"type":"trojan",` + at + `,"password":"p",` + tls + `}`,
		"shadowsocks": `{"type":"shadowsocks",` + at + `,"method":"aes-128-gcm","password":"p"}`, "hysteria2": `{"type":"hysteria2",` + at + `,"password":"p",` + tls + `}`,
		"tuic": `{"type":"tuic",` + at + `,` + uuid + `,` + tls + `}`, "anytls": `{"type":"anytls",` + at + `,"password":"p",` + tls + `}`, "ssh": `{"type":"ssh",` + at + `,"user":"u","password":"p"}`,
		"http": `{"type":"http",` + at + `}`, "socks": `{"type":"socks",` + at + `}`, "naive": `{"type":"naive",` + at + `,"username":"u","password":"p",` + tls + `}`,
		"masque":    `{"type":"masque-client",` + at + `,` + tls + `}`,
		"wireguard": `{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"QCAtMbFsY0xM0xqWq0dfWlBOvYJxLXmGVkFxXQAAAEA=","peers":[{"address":"a.example.com","port":1,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","allowed_ips":["0.0.0.0/0"]}]}`,
	} {
		if err := config.CheckTunnel(proto, []byte(o)); err != nil {
			t.Errorf("%s: %v", proto, err)
			continue
		}
		ts = append(ts, tj(proto, proto, "", o))
	}
	for _, after := range []bool{true, false} {
		c := config.Config{Tunnels: ts, WorkDir: shortDir(t), Warp: fakeWarp(t, warp.WireGuard, warp.Settings{After: after, Protocol: warp.WireGuard}), Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}}
		e, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start(); err != nil {
			t.Fatalf("after %v: %v", after, err)
		}
		e.Stop()
		c.Tunnels = []config.Tunnel{pkiTunnel(t, "openvpn")} // its server's own resolvers are a mode of the engine
		if e, err = New(c); err != nil {
			t.Fatal(err)
		}
		if err := e.Start(); err != nil {
			t.Errorf("openvpn, after %v: %v", after, err)
		}
		// And WARP switched on and off while it runs.
		for _, w := range []*config.Warp{nil, c.Warp} {
			c.Warp = w
			if _, err := e.Reload(c); err != nil {
				t.Errorf("openvpn, after %v, WARP %v: %v", after, w != nil, err)
			}
		}
		e.Close()
	}
}

// WARP itself, with a real account (WARP_LIVE is a file with its id and token, whose keys this replaces): through a server on this
// machine (after), and a public address through WARP (before).
func TestWarpLive(t *testing.T) {
	path := os.Getenv("WARP_LIVE")
	if path == "" {
		t.Skip("set WARP_LIVE to a file with a WARP account's id and token")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var acc warp.Account
	if err := json.Unmarshal(b, &acc); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	port := freePort(t)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, fmt.Appendf(nil, `{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"aes-128-gcm","password":"p"}]}`, port))
	if err != nil {
		t.Fatal(err)
	}
	server, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ss := func(id string) config.Tunnel {
		return tj(id, "shadowsocks", "", fmt.Sprintf(`{"type":"shadowsocks","server":"127.0.0.1","server_port":%d,"method":"aes-128-gcm","password":"p"}`, port))
	}
	// An OpenVPN server that pushes resolvers of its own, which WARP after it must leave out.
	cert, key := testPEM(t)
	pem := func(l []string) string { b, _ := json.Marshal(l); return string(b) }
	vport := freePort(t)
	vopts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, fmt.Appendf(nil, `{"log":{"disabled":true},"endpoints":[{"type":"openvpn-server","tag":"v","listen":"127.0.0.1","listen_port":%d,"network":"tcp","address":["10.99.0.1/24"],"topology":"subnet",
		"users":[{"username":"u","password":"p"}],"tls":{"certificate":%s,"key":%s,"verify_client_certificate":"none"},"push":{"redirect_gateway":true,"dns":["10.99.0.1"]}}]}`, vport, pem(cert), pem(key)))
	if err != nil {
		t.Fatal(err)
	}
	vserver, err := box.New(box.Options{Context: ctx, Options: vopts})
	if err != nil {
		t.Fatal(err)
	}
	if err := vserver.Start(); err != nil {
		t.Fatal(err)
	}
	defer vserver.Close()
	vpn := tj("v", "openvpn", "", fmt.Sprintf(`{"type":"openvpn-client","servers":[{"server":"127.0.0.1","server_port":%d,"network":"tcp"}],"username":"u","password":"p","tls":{"certificate":%s}}`, vport, pem(cert)))
	trace := func(e *Instance, id string) string {
		c, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		for {
			const link = "https://www.cloudflare.com/cdn-cgi/trace"
			var body []byte
			var err error
			if id == "" { // the default route, as an application's traffic takes it
				body, err = e.Fetch(c, link, 1<<16)
			} else {
				body, err = e.FetchVia(c, id, link, 1<<16)
			}
			if err == nil {
				for _, l := range strings.Split(string(body), "\n") {
					if strings.HasPrefix(l, "warp=") {
						return l
					}
				}
			}
			if c.Err() != nil {
				return err.Error()
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	for _, tunnel := range []string{warp.WireGuard, warp.MASQUE} {
		if acc, err = warp.Enroll(context.Background(), &http.Client{Timeout: 20 * time.Second}, acc, tunnel, ""); err != nil {
			t.Fatal(err)
		}
		protocols := []string{warp.WireGuard}
		if tunnel == warp.MASQUE {
			protocols = []string{"h2", "h3"}
		}
		for _, p := range protocols {
			w, err := warp.Settings{After: true, Protocol: p}.Config(acc.Keys)
			if err != nil {
				t.Fatal(err)
			}
			c := config.Config{Tunnels: []config.Tunnel{ss("a"), ss("b"), vpn}, Default: "a", WorkDir: shortDir(t), Warp: w, Stats: true, Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}}
			e, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			if got := trace(e, ""); got != "warp=on" {
				t.Errorf("%s after: %s", p, got)
			}
			first := time.Since(began)
			if got := trace(e, "a"); got == "warp=on" {
				t.Errorf("%s: a named server went through WARP", p)
			}
			c.Default = "b" // the server under WARP changes: only WireGuard needs a restart
			if restarted, err := e.Reload(c); err != nil || restarted != (p == warp.WireGuard) {
				t.Errorf("reload: %v %v", restarted, err)
			}
			began = time.Now()
			if got := trace(e, ""); got != "warp=on" {
				t.Errorf("%s after a switch: %s", p, got)
			}
			t.Logf("%s after: first answer %v, after a switch %v", p, first, time.Since(began))
			c.Default = "v"
			if _, err := e.Reload(c); err != nil {
				t.Fatal(err)
			}
			began = time.Now()
			if got := trace(e, ""); got != "warp=on" {
				t.Errorf("%s after OpenVPN: %s", p, got)
			}
			t.Logf("%s after OpenVPN: %v", p, time.Since(began))
			// Before: a proxy at a public address. It isn't one, but its refusal has come back through WARP.
			c.Warp, _ = warp.Settings{Protocol: p}.Config(acc.Keys)
			c.Tunnels = []config.Tunnel{tj("a", "http", "", `{"type":"http","server":"one.one.one.one","server_port":80}`)}
			c.Default = "a"
			if _, err := e.Reload(c); err != nil {
				t.Fatal(err)
			}
			var last error
			for range 20 {
				q, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := e.Dial(q, "a", "tcp", "example.com:443")
				cancel()
				if err == nil {
					conn.Close()
				}
				if last = err; err != nil && strings.Contains(err.Error(), "400") {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			t.Logf("%s before: %v", p, last)
			if last == nil || !strings.Contains(last.Error(), "400") {
				t.Errorf("%s before: %v", p, last)
			}
			// As the only server, its handshake in pieces where it has one over TCP.
			c.Tunnels, c.Default, c.Warp, c.TLSFragment = []config.Tunnel{tj("warp", c.Warp.Protocol, "", string(c.Warp.Options))}, "warp", nil, true
			if _, err := e.Reload(c); err != nil {
				t.Fatal(err)
			}
			began = time.Now()
			if got := trace(e, ""); got != "warp=on" {
				t.Errorf("%s as the server: %s", p, got)
			}
			t.Logf("%s as the server: %v", p, time.Since(began))
			e.Close()
		}
	}
}
