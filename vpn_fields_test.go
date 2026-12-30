//go:build with_sstp && with_ikev2 && with_openconnect && with_naive_outbound

package core

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
)

const natFields = `"udp_timeout":"5m","udp_mapping":"address_dependent","udp_filtering":"address_and_port_dependent","udp_nat_max":1024`

// Every field the app's editor offers for the VPNs that sign in: the real engine must start with it.
func TestVPNFieldsStart(t *testing.T) {
	cert, key := selfSigned(t)
	c, _ := json.Marshal([]string{cert})
	k, _ := json.Marshal([]string{key})
	pem := func(s string) string { return strings.NewReplacer("CERT", string(c), "KEY", string(k)).Replace(s) }
	tcp := `"connect_timeout":"5s","tcp_fast_open":true,"tcp_multi_path":true,"tcp_keep_alive":"5m","tcp_keep_alive_interval":"75s",`
	for name, x := range map[string][2]string{
		"sstp":             {"sstp", `{"type":"sstp-client","server":"127.0.0.1","username":"u","password":"p","identity":"i","mppe":true,"auth_methods":["mschapv2"],"host":"h",` + tcp + natFields + `,"tls":{"enabled":true,"insecure":true}}`},
		"sstp eap":         {"sstp", pem(`{"type":"sstp-client","server":"127.0.0.1","auth_methods":["eap-tls"],"identity":"i","eap_tls":{"server_name":"s","insecure":true,"certificate":CERT,"client_certificate":CERT,"client_key":KEY},"tls":{"enabled":true}}`)},
		"ikev2":            {"ikev2", `{"type":"ikev2-client","server":"127.0.0.1","username":"u","password":"p","ike_proposals":["aes256-sha256-modp2048"],"esp_proposals":["aes256-sha256"],"ike_lifetime":"4h","child_lifetime":"1h","nat_traversal_port":4501,"tcp_fallback":true,"tcp_fallback_port":4502,` + natFields + `}`},
		"ikev2 eap":        {"ikev2", pem(`{"type":"ikev2-client","server":"127.0.0.1","local_id":"me","eap_tls":{"identity":"i","server_name":"s","certificate":CERT,"client_certificate":CERT,"client_key":KEY}}`)},
		"ikev2 tcp":        {"ikev2", `{"type":"ikev2-client","server":"127.0.0.1","username":"u","password":"p","post_quantum":"preferred","transport":"tcp",` + strings.TrimSuffix(tcp, ",") + `}`},
		"ikev1":            {"ikev1", `{"type":"ikev1-client","server":"127.0.0.1","username":"u","password":"p","pre_shared_key":"k","group":"g","mode":"main","local_id":"me","remote_id":"r","weak_crypto":true,"mtu":1400,"dpd_interval":"30s","ike_proposals":["3des-md5-modp1024"],"esp_proposals":["aes256-sha256"],"ike_lifetime":"24h","child_lifetime":"1h","nat_traversal_port":4501,"server_port":501}`},
		"ikev1 CA":         {"ikev1", pem(`{"type":"ikev1-client","server":"127.0.0.1","xauth":false,"pre_shared_key":"k","mode":"aggressive","certificate":CERT}`)},
		"openconnect":      {"openconnect", pem(`{"type":"openconnect","server":"https://127.0.0.1:1","username":"u","password":"p","version":"9.0","base_mtu":1400,"compression_disabled":true,"pfs":true,"ipv6_disabled":true,"local_hostname":"h","mobile":{"platform_version":"17","device_type":"iPhone","device_unique_id":"x"},"queue_length":32,"tcp_keep_alive_enabled":true,"http_keepalive_disabled":true,"xml_post_disabled":true,"external_auth_disabled":true,"password_authentication_disabled":false,"trojan_interval":"1h",` + natFields + `,` + strings.TrimSuffix(tcp, ",") + `,"token":{"mode":"totp","secret":"base32:JBSWY3DPEHPK3PXP"},"tls":{"server_name":"s","certificate_authority":CERT,"client_certificate":CERT,"client_key":KEY,"peer_fingerprint":["sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],"system_trust_disabled":true}}`)},
		"openconnect hotp": {"openconnect", `{"type":"openconnect","server":"127.0.0.1:1","username":"u","password":"p","compression_mode":"stateless","dtls_local_port":45678,"token":{"mode":"hotp","secret":"base32:JBSWY3DPEHPK3PXP","counter":3}}`},
	} {
		t.Run(name, func(t *testing.T) {
			e, err := New(config.Config{Tunnels: []config.Tunnel{{ID: "v", Name: "v", Protocol: x[0], Options: []byte(x[1])}}, WorkDir: shortDir(t),
				Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if err := e.Start(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// testServer runs a sing-box with these inbounds and endpoints, and a small website on the loopback.
func testServer(t *testing.T, cfg map[string]any) (*box.Box, int) {
	t.Helper()
	cfg["log"] = map[string]any{"disabled": true}
	ctx, _ := newContext(config.DNS{})
	raw, _ := json.Marshal(cfg)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	web := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") })}
	go web.Serve(l)
	t.Cleanup(func() { web.Close() })
	return b, l.Addr().(*net.TCPAddr).Port
}

func testEngine(t *testing.T, tunnels ...config.Tunnel) *Instance {
	t.Helper()
	e, err := New(config.Config{Tunnels: tunnels, WorkDir: shortDir(t), Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
		Final: config.Final{Action: rules.Direct}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	return e
}

// MASQUE against sing-box's own server: it carries traffic, also when another tunnel is the selected one, and the server can not open a
// connection back to what listens on this device.
func TestMASQUECarriesTrafficAndLetsNothingIn(t *testing.T) {
	cert, key := selfSigned(t)
	port := freePort(t)
	server, web := testServer(t, map[string]any{"endpoints": []any{map[string]any{"type": "masque-server", "tag": "m", "listen": "127.0.0.1", "listen_port": port, "address": "10.7.0.1/24",
		"users": []any{map[string]any{"username": "ali", "password": "right"}}, "tls": map[string]any{"enabled": true, "certificate": cert, "key": key}}}})
	o, _ := json.Marshal(map[string]any{"type": "masque-client", "server": "127.0.0.1", "server_port": port, "username": "ali", "password": "right", "tls": map[string]any{"enabled": true, "certificate": cert}})
	other := config.Tunnel{ID: "o", Name: "o", Protocol: "socks", Options: []byte(`{"type":"socks","server":"127.0.0.1","server_port":1}`)}
	e := testEngine(t, other, config.Tunnel{ID: "m", Name: "m", Protocol: "masque", Options: o})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := e.Test(ctx, "m", "http://10.7.0.1:"+strconv.Itoa(web)+"/"); err != nil {
		t.Fatalf("no traffic through MASQUE: %v", err)
	}
	ep, _ := server.Endpoint().Get("m")
	reached := false
	for last := byte(1); last < 5 && !reached; last++ {
		dctx, stop := context.WithTimeout(ctx, time.Second)
		c, err := ep.DialContext(dctx, "tcp", M.ParseSocksaddrHostPort("10.7.0."+strconv.Itoa(int(last)), uint16(web)))
		if err == nil && last > 1 {
			c.SetDeadline(time.Now().Add(time.Second))
			io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			b, _ := io.ReadAll(c)
			reached = len(b) > 0
		}
		if c != nil {
			c.Close()
		}
		stop()
	}
	if reached {
		t.Error("the server reached a service on this device's loopback through the tunnel")
	}
}

func TestNaiveCarriesTraffic(t *testing.T) {
	cert, key := selfSigned(t)
	port := freePort(t)
	_, web := testServer(t, map[string]any{"inbounds": []any{map[string]any{"type": "naive", "tag": "n", "listen": "127.0.0.1", "listen_port": port, "network": "tcp",
		"users": []any{map[string]any{"username": "ali", "password": "right"}}, "tls": map[string]any{"enabled": true, "certificate": cert, "key": key}}}})
	o, _ := json.Marshal(map[string]any{"type": "naive", "server": "127.0.0.1", "server_port": port, "username": "ali", "password": "right", "tls": map[string]any{"enabled": true, "server_name": "vpn.test", "certificate": cert}})
	e := testEngine(t, config.Tunnel{ID: "n", Name: "n", Protocol: "naive", Options: o})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := e.Test(ctx, "n", "http://127.0.0.1:"+strconv.Itoa(web)+"/"); err != nil {
		t.Fatalf("no traffic through NaiveProxy: %v", err)
	}
}
