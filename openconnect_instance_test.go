//go:build with_openconnect && with_openvpn

package core

import (
	"testing"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// The engine accepts OpenConnect options and starts the endpoint: Validate doesn't know sing-box's option schema, so a wrong
// key shows only here. The server doesn't exist, so the tunnel is connecting, never ready, and never has a challenge it answered itself.
func TestInstanceStartsAnOpenConnectTunnel(t *testing.T) {
	opts := []byte(`{"type":"openconnect","server":"vpn.invalid","flavor":"anyconnect","auth_group":"staff","username":"u","password":"p","no_udp":true,"mtu":1400,"dpd_interval":"30s","reconnect_timeout":"1m"}`)
	// The sign-in the daemon adds in memory: CheckTunnel refuses it in a saved tunnel (checked on the options without it).
	if err := config.CheckTunnel("openconnect", []byte(`{"type":"openconnect","server":"vpn.invalid"}`)); err != nil {
		t.Fatal(err)
	}
	e, err := New(config.Config{
		Tunnels: []config.Tunnel{{ID: "oc", Name: "work", Protocol: "openconnect", Options: opts}},
		WorkDir: shortDir(t),
		Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatalf("the engine refused the options: %v", err)
	}
	defer e.Stop()
	st := e.Status()
	if len(st.Tunnels) != 1 || st.Tunnels[0].State == status.StateReady {
		t.Errorf("status = %+v, want one session tunnel that is not ready", st.Tunnels)
	}
}
