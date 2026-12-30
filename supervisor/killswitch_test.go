package supervisor

import (
	"errors"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The rules of Apply about the kill switch; the switch itself is tested in platform/killswitch.

func TestApplyRefusesToStartUnprotected(t *testing.T) {
	a, _ := testApp(t)
	a.ks.ks.(*fakeKS).err = errors.New("pfctl failed")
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
	ks := a.ks.ks.(*fakeKS)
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

// Set to hold always, the rules stay when the VPN is switched off, also over a barrier a failed restart left; only the setting lifts them.
func TestKillSwitchAlwaysHoldsWithTheVPNOff(t *testing.T) {
	a, _ := testApp(t)
	ks := a.ks.ks.(*fakeKS)
	s := api.Snapshot{VPN: true, Selected: "t1", KillSwitch: true, KillSwitchAlways: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	apply := func(what string, want bool) {
		t.Helper()
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
		if armed, _ := ks.Status(); armed != want {
			t.Fatalf("%s: armed = %v", what, armed)
		}
	}
	apply("on", true)
	s.VPN = false
	apply("switched off", true)
	s.VPN = true
	apply("on again", true)
	a.ks.hold()
	s.VPN = false
	apply("switched off after a failed restart", true)
	a.ks.release()
	if armed, _ := ks.Status(); !armed {
		t.Fatal("a late release lifted the block")
	}
	s.KillSwitchAlways = false
	apply("only for drops, with the VPN off", false)
	s.KillSwitchAlways, s.KillSwitch = true, false
	apply("the kill switch off", false)
}

// A replaced service starts blocked: the first snapshot does not open the firewall, whatever the kill switch, the engine's start does.
// Switching the VPN off ends it too, and so does time, for a VPN that does not come back.
func TestUpdateHold(t *testing.T) {
	was := updateHold
	t.Cleanup(func() { updateHold = was })
	updateHold = time.Hour
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	start := func() (*Supervisor, func() bool) {
		a, _ := testApp(t)
		ks := a.ks.ks.(*fakeKS)
		ks.updating = true
		if err := a.Apply(s); err != nil { // before Run gets to it: Apply restores first
			t.Fatal(err)
		}
		return a, func() bool { armed, _ := ks.Status(); return armed }
	}
	a, armed := start()
	if !armed() {
		t.Fatal("the first snapshot opened the firewall before the engine ran")
	}
	a.ks.release() // what the engine's start does
	if armed() {
		t.Fatal("still blocked with the VPN back and the kill switch off")
	}
	a, armed = start()
	off := s
	off.VPN = false
	if err := a.Apply(off); err != nil || armed() {
		t.Fatalf("still blocked with the VPN switched off (err %v)", err)
	}
	updateHold = 20 * time.Millisecond
	_, armed = start()
	for end := time.Now().Add(5 * time.Second); armed(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("blocked for good by a VPN that did not come back")
		}
	}
}

// A restart arms the firewall for as long as the engine is down, whatever the setting, and puts the setting back when the new engine
// runs. A request to disarm meanwhile waits. A restart that fails leaves it armed until the VPN is switched off.
func TestRestartBarrier(t *testing.T) {
	ks := &fakeKS{}
	g := newKillGuard(ks)
	armed := func() bool { a, _ := ks.Status(); return a }
	if err := g.Set(false, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	g.hold()
	if !armed() || !ks.lan {
		t.Fatalf("the barrier is not up: armed=%v lan=%v", armed(), ks.lan)
	}
	if err := g.Set(false, false, nil, nil); err != nil || !armed() {
		t.Fatalf("a disarm during the restart opened the firewall (err %v)", err)
	}
	g.release()
	if armed() {
		t.Error("the setting (off) was not restored")
	}
	g.release() // not held: nothing happens
	// With the kill switch on, a restart changes nothing about it, before or after.
	_ = g.Set(true, false, nil, nil)
	g.hold()
	g.release()
	if !armed() || ks.lan {
		t.Errorf("the setting (on, no LAN) was not kept: armed=%v lan=%v", armed(), ks.lan)
	}
	// A restart that fails never releases; switching the VPN off clears it.
	_ = g.Set(false, false, nil, nil)
	g.hold()
	if err := g.Set(false, false, nil, nil); err != nil || !armed() {
		t.Fatal("a failed restart must stay blocked")
	}
	g.clear()
	if err := g.Set(false, false, nil, nil); err != nil || armed() {
		t.Errorf("the VPN is off and the firewall is still armed (err %v)", err)
	}
	// Where the platform can't arm, the restart goes ahead and nothing stays held.
	ks.err = errors.New("no firewall")
	g.hold()
	if g.held {
		t.Error("a hold that could not arm stayed held")
	}
}

// A local proxy has no tun to guard: a restart (a port change, a port taken) arms nothing, so a failed start can not leave the
// firewall blocking a machine.
func TestRestartBarrierSkipsTheProxy(t *testing.T) {
	ks := &fakeKS{}
	g := newKillGuard(ks)
	g.setProxy(true)
	g.hold()
	if armed, _ := ks.Status(); armed {
		t.Fatal("a proxy restart armed the firewall")
	}
	g.setProxy(false)
	g.hold()
	if armed, _ := ks.Status(); !armed {
		t.Fatal("a tun restart must still be guarded")
	}
}
