//go:build with_gvisor

package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// The engine accepts the endpoint sing-box doesn't have, runs it, and reports a server that never answers as connecting, not as a failure of the
// engine. The protocol itself is tested in package ikev1.
func TestInstanceRunsIKEv1(t *testing.T) {
	for name, o := range map[string]map[string]any{
		"a group": {"server": "127.0.0.1", "server_port": freePort(t), "group": "staff", "pre_shared_key": "k", "username": "ali", "password": "p", "dpd_interval": "20s"},
		"a name":  {"server": "vpn.invalid", "pre_shared_key": "k", "xauth": false, "mtu": 1300, "ike_proposals": []string{"aes256-sha256-modp2048"}},
	} {
		t.Run(name, func(t *testing.T) {
			o["type"] = config.IKEv1Type
			b, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			e, err := New(config.Config{Tunnels: []config.Tunnel{{ID: "v", Name: "v", Protocol: "ikev1", Options: b}}, WorkDir: shortDir(t),
				Inbound: config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: freePort(t)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			if st := e.Status().Tunnels[0]; st.State != status.StateConnecting {
				t.Errorf("status = %+v", st)
			}
			if err := e.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestIKEv1RefusalIsARefusedSignIn(t *testing.T) {
	if got := refuseWording("XAUTH authentication failed"); !strings.HasPrefix(got, refusedPrefix) {
		t.Errorf("%q", got)
	}
}
