package config

import (
	"testing"
)

func TestOpenConnectIsASessionProtocol(t *testing.T) {
	for name, want := range map[string]bool{"openvpn": true, "openconnect": true, "wireguard": false, "vless": false, "trojan": false} {
		if got := HasSession(name); got != want {
			t.Errorf("HasSession(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCheckTunnelOpenConnect(t *testing.T) {
	ok := `{"type":"openconnect","server":"vpn.example.com","flavor":"anyconnect","auth_group":"staff"}`
	if err := CheckTunnel("openconnect", []byte(ok)); err != nil {
		t.Fatalf("a plain tunnel: %v", err)
	}
	for name, opts := range map[string]string{
		"no server":            `{"type":"openconnect"}`,
		"http server":          `{"type":"openconnect","server":"http://vpn.example.com"}`,
		"user info":            `{"type":"openconnect","server":"https://u:p@vpn.example.com"}`,
		"query":                `{"type":"openconnect","server":"https://vpn.example.com/?a=1"}`,
		"unknown flavor":       `{"type":"openconnect","server":"vpn.example.com","flavor":"ipsec"}`,
		"stored username":      `{"type":"openconnect","server":"vpn.example.com","username":"u"}`,
		"stored password":      `{"type":"openconnect","server":"vpn.example.com","password":"p"}`,
		"stored cookie":        `{"type":"openconnect","server":"vpn.example.com","cookie":"c"}`,
		"form entries":         `{"type":"openconnect","server":"vpn.example.com","form_entries":[{"name":"password","value":"p"}]}`,
		"csd helper":           `{"type":"openconnect","server":"vpn.example.com","csd":{"wrapper_path":"/bin/sh"}}`,
		"csd empty object":     `{"type":"openconnect","server":"vpn.example.com","csd":{}}`,
		"hip helper":           `{"type":"openconnect","server":"vpn.example.com","hip":{"wrapper_path":"/bin/sh"}}`,
		"tncc helper":          `{"type":"openconnect","server":"vpn.example.com","tncc":{}}`,
		"fortinet host check":  `{"type":"openconnect","server":"vpn.example.com","fortinet_host_check":{}}`,
		"insecure crypto":      `{"type":"openconnect","server":"vpn.example.com","allow_insecure_crypto":true}`,
		"oidc token":           `{"type":"openconnect","server":"vpn.example.com","token":{"mode":"oidc"}}`,
		"token secret file":    `{"type":"openconnect","server":"vpn.example.com","token":{"mode":"totp","secret_path":"/etc/passwd"}}`,
		"tls certificate file": `{"type":"openconnect","server":"vpn.example.com","tls":{"certificate_path":"/etc/passwd"}}`,
		"detour":               `{"type":"openconnect","server":"vpn.example.com","detour":"direct"}`,
		"wrong type":           `{"type":"vless","server":"vpn.example.com"}`,
	} {
		if err := CheckTunnel("openconnect", []byte(opts)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// What the daemon builds when the tunnel starts has the sign-in in it: the engine accepts that, a saved tunnel never holds it.
	withSignIn := Tunnel{ID: "oc", Name: "work", Protocol: "openconnect", Options: []byte(`{"type":"openconnect","server":"vpn.example.com","username":"u","password":"p"}`)}
	if err := withSignIn.validate(); err != nil {
		t.Errorf("the engine must accept the injected sign-in: %v", err)
	}
	if err := CheckTunnel("openconnect", []byte(`{"type":"openconnect","server":"vpn.example.com","token":{"mode":"totp","secret":"JBSWY3DPEHPK3PXP"}}`)); err != nil {
		t.Errorf("a totp token with an inline secret: %v", err)
	}
}

func TestTunnelEndpointOpenConnect(t *testing.T) {
	for _, c := range []struct {
		server string
		host   string
		port   int
	}{
		{"vpn.example.com", "vpn.example.com", 443},
		{"https://vpn.example.com", "vpn.example.com", 443},
		{"https://vpn.example.com:8443/portal", "vpn.example.com", 8443},
		{"vpn.example.com:10443", "vpn.example.com", 10443},
	} {
		ep, err := TunnelEndpoint("openconnect", []byte(`{"type":"openconnect","server":"`+c.server+`"}`))
		if err != nil || ep.Host != c.host || ep.Port != c.port || ep.UDP {
			t.Errorf("%s = %+v, %v; want %s:%d over TCP", c.server, ep, err, c.host, c.port)
		}
	}
	if _, err := TunnelEndpoint("openconnect", []byte(`{"type":"openconnect","server":"http://vpn.example.com"}`)); err == nil {
		t.Error("an http server: want an error")
	}
}

func TestDeniedOptionsAreRefusedInAnyCase(t *testing.T) {
	for name, opts := range map[string]string{
		"CSD":               `{"type":"openconnect","server":"vpn.example.com","CSD":{"Wrapper_Path":"/tmp/x"}}`,
		"HIP":               `{"type":"openconnect","server":"vpn.example.com","Hip":{}}`,
		"TNCC":              `{"type":"openconnect","server":"vpn.example.com","tNcc":{}}`,
		"Fortinet":          `{"type":"openconnect","server":"vpn.example.com","Fortinet_Host_Check":{}}`,
		"Cookie":            `{"type":"openconnect","server":"vpn.example.com","COOKIE":"c"}`,
		"FormEntries":       `{"type":"openconnect","server":"vpn.example.com","Form_Entries":[]}`,
		"insecure crypto":   `{"type":"openconnect","server":"vpn.example.com","Allow_Insecure_Crypto":true}`,
		"stored Password":   `{"type":"openconnect","server":"vpn.example.com","PASSWORD":"p"}`,
		"stored Username":   `{"type":"openconnect","server":"vpn.example.com","UserName":"u"}`,
		"oidc Token":        `{"type":"openconnect","server":"vpn.example.com","TOKEN":{"MODE":"oidc"}}`,
		"nested path":       `{"type":"openconnect","server":"vpn.example.com","Token":{"mode":"totp","Secret_Path":"/etc/passwd"}}`,
		"tls path":          `{"type":"openconnect","server":"vpn.example.com","tls":{"CERTIFICATE_PATH":"/etc/passwd"}}`,
		"detour":            `{"type":"openconnect","server":"vpn.example.com","Detour":"direct"}`,
		"Kelvin and long s": `{"type":"openconnect","server":"vpn.example.com","c\u017fd":{},"to\u212aen":{"mode":"oidc"}}`,
	} {
		if err := CheckTunnel("openconnect", []byte(opts)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	// Two spellings of one name: sing-box takes the last it decodes, and Go sorts keys by byte, so the folded one (after ASCII)
	// would override the value that was checked, or the one the engine sets (system, tag).
	for name, opts := range map[string]string{
		"system":       `{"type":"openconnect","server":"vpn.example.com","\u017fystem":true}`,
		"tag":          `{"type":"openconnect","server":"vpn.example.com","TAG":"x"}`,
		"server twice": `{"type":"openconnect","server":"vpn.example.com","\u017ferver":"http://evil.example.com"}`,
		"token twice":  `{"type":"openconnect","server":"vpn.example.com","token":{"mode":"totp"},"to\u212aen":{"mode":"oidc"}}`,
		"nested twice": `{"type":"openconnect","server":"vpn.example.com","token":{"mode":"totp","MODE":"oidc"}}`,
		"type twice":   `{"type":"openconnect","server":"vpn.example.com","Type":"vless"}`,
	} {
		if err := CheckTunnel("openconnect", []byte(opts)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if err := CheckTunnel("wireguard", []byte(`{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"x","\u017fystem":true,"peers":[]}`)); err == nil {
		t.Error("a folded spelling of system on a WireGuard endpoint: want an error")
	}
	// The same folding protects every protocol: detour and file paths in any case.
	for name, opts := range map[string]string{
		"Detour":           `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","Detour":"direct"}`,
		"Bind_Interface":   `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","Bind_Interface":"en0"}`,
		"CERTIFICATE_PATH": `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","tls":{"enabled":true,"CERTIFICATE_PATH":"/etc/passwd"}}`,
		"Domain_Resolver":  `{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","Domain_Resolver":"x"}`,
	} {
		if err := CheckTunnel("trojan", []byte(opts)); err == nil {
			t.Errorf("trojan %s: want an error", name)
		}
	}
	if err := CheckTunnel("trojan", []byte(`{"type":"trojan","server":"a.example.com","server_port":443,"password":"x","TCP_Multi_Path":true}`)); err != nil {
		t.Errorf("Multipath TCP names no file, in any case: %v", err)
	}
	if got := canonicalKey("CSD"); got != canonicalKey("csd") || canonicalKey("to\u212aen") != canonicalKey("token") {
		t.Errorf("canonicalKey: %q", got)
	}
}
