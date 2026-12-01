package supervisor

import (
	"errors"
	"testing"

	"github.com/split-route/core/supervisor/api"
)

// The rules of Apply about the kill switch; the switch itself is tested in platform/killswitch.

func TestApplyRefusesToStartUnprotected(t *testing.T) {
	a, _ := testApp(t)
	a.ks.(*fakeKS).err = errors.New("pfctl failed")
	s := api.Snapshot{VPN: true, Selected: "t1", KillSwitch: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err == nil {
		t.Fatal("apply succeeded without the rules")
	}
	if a.Status().ConnectedSince != 0 || a.Status().Running {
		t.Fatal("the VPN started without the kill switch")
	}
}

func TestKillSwitchFollowsTheSwitchAndStaysArmedWhenATunnelFails(t *testing.T) {
	a, _ := testApp(t)
	ks := a.ks.(*fakeKS)
	bad := proxy("t1", "Alpha")
	bad.Options = []byte(`{"type":"vless","server":"x","server_port":1,"uuid":"u","detour":"direct"}`) // refused: the tunnel fails
	s := api.Snapshot{VPN: true, Selected: "t1", KillSwitch: true, KillSwitchLAN: true, Tunnels: []api.TunnelSpec{bad}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if armed, _ := ks.Status(); !armed || !ks.lan {
		t.Fatalf("a failed tunnel must leave the rules in force: armed=%v lan=%v", armed, ks.lan)
	}
	s.VPN = false // the VPN switch off is the user's intent: the rules go
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if armed, _ := ks.Status(); armed {
		t.Fatal("still armed after the VPN went off")
	}
	s.VPN, s.KillSwitch = true, false // the setting off removes them too
	_ = a.Apply(s)
	if armed, _ := ks.Status(); armed {
		t.Fatal("armed with the setting off")
	}
}
