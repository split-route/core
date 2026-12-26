package supervisor

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

type fakeLink struct {
	t         linkTarget
	none      bool
	err       error
	offline   bool
	index     int
	did       []string
	probes    int
	lostCalls int
}

func (f *fakeLink) linkTarget() (linkTarget, bool)      { return f.t, !f.none }
func (f *fakeLink) probe(context.Context, string) error { f.probes++; return f.err }
func (f *fakeLink) online(string) bool                  { return !f.offline }
func (f *fakeLink) network() int                        { return f.index }
func (f *fakeLink) reconnect(id string)                 { f.did = append(f.did, "reconnect "+id) }
func (f *fakeLink) lost(string)                         { f.lostCalls++ }
func (f *fakeLink) pause(id string, paused bool) {
	f.did = append(f.did, map[bool]string{true: "pause ", false: "resume "}[paused]+id)
}

type linkRun struct {
	*testing.T
	f   *fakeLink
	c   *linkCheck
	now time.Time
}

func newLinkRun(t *testing.T, target linkTarget) *linkRun {
	r := &linkRun{T: t, f: &fakeLink{t: target, index: 1}, now: time.Now()}
	r.c = newLinkCheck(r.f)
	r.c.now = func() time.Time { return r.now }
	return r
}

// run ticks each second for d, as the loop does.
func (r *linkRun) run(d time.Duration) {
	for range int(d / time.Second) {
		r.c.tick(context.Background())
		r.now = r.now.Add(time.Second)
	}
}

func (r *linkRun) want(engine, state api.State, reason string) {
	r.Helper()
	ts := map[string]api.TunnelStatus{"a": {State: engine}}
	r.c.apply(ts)
	if ts["a"].State != state || ts["a"].Error != reason {
		r.Fatalf("%+v, want %s %q", ts["a"], state, reason)
	}
}

func (r *linkRun) wantDid(want ...string) {
	r.Helper()
	if !slices.Equal(r.f.did, want) {
		r.Fatalf("did %q, want %q", r.f.did, want)
	}
	r.f.did = nil
}

func TestADeadSessionIsNoticedAndConnectsAgain(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", session: true, up: true})
	r.want(api.Connected, api.Connected, "") // its handshake is the proof
	r.run(3 * time.Second)
	r.f.err = errors.New("timeout")
	r.c.failed("a") // a connection through it failed: no wait for the next check
	r.run(6 * time.Second)
	r.want(api.Connected, api.Reconnecting, reasonNoAnswer)
	r.wantDid("reconnect a")
	if r.f.lostCalls != 1 {
		t.Errorf("told %d times", r.f.lostCalls)
	}
	r.f.t.up = false
	r.run(2 * time.Second)
	r.f.t.up, r.f.err = true, nil
	r.run(time.Second)
	r.want(api.Connected, api.Connected, "")
}

func TestOneLostConnectionIsNotADeadServer(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", up: true})
	r.run(2 * time.Second)
	r.f.err = errors.New("timeout")
	r.now = r.now.Add(linkUp)
	r.run(time.Second)
	r.f.err = nil
	r.want(api.Ready, api.Ready, "")
	r.run(3 * time.Second)
	r.want(api.Ready, api.Ready, "")
	r.wantDid()
}

// While there is no internet a session waits, so it connects the moment it is back.
func TestASessionWaitsWhileThereIsNoInternet(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", session: true, up: true})
	r.run(2 * time.Second)
	r.f.err, r.f.offline, r.f.index = errors.New("no route"), true, 0 // the network went: checked at once
	r.run(3 * time.Second)
	r.want(api.Connected, api.Reconnecting, reasonNoInternet)
	r.wantDid("pause a")
	r.f.t.up = false
	r.run(time.Minute)
	r.want(api.Connecting, api.Connecting, reasonNoInternet)
	r.wantDid()
	r.f.offline, r.f.index = false, 2
	r.run(time.Second)
	r.wantDid("resume a")
	r.want(api.Connecting, api.Connecting, "")
	if r.f.lostCalls != 0 {
		t.Error("the server was blamed for the network")
	}
}

func TestAPausedSessionIsNotLeftBehind(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", session: true, up: true})
	r.f.err, r.f.offline = errors.New("no route"), true
	r.run(4 * time.Second)
	r.wantDid("pause a")
	r.f.t = linkTarget{key: "b", id: "b", up: true}
	r.run(time.Second)
	r.wantDid("resume a")
}

// A company's VPN may lead nowhere but its own network.
func TestAVPNWithNoWayToTheInternetStaysConnected(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", session: true, up: true})
	r.f.err = errors.New("timeout")
	r.run(5 * time.Minute)
	r.want(api.Connected, api.Connected, "")
	r.wantDid()
}

func TestASessionThatDoesNotConnectIsHelpedAFewTimes(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", session: true})
	r.run(10 * time.Second)
	r.want(api.Connecting, api.Connecting, "")
	r.run(8 * time.Second)
	r.want(api.Connecting, api.Connecting, reasonNoAnswer)
	r.run(5 * time.Minute)
	r.wantDid("reconnect a", "reconnect a", "reconnect a")
}

// WireGuard has no state of its own: it is connected once something got through it.
func TestWireGuardIsConnectedOnceItCarriesSomething(t *testing.T) {
	r := newLinkRun(t, linkTarget{key: "a", id: "a", up: true})
	r.want(api.Ready, api.Connecting, "")
	r.f.err = errors.New("timeout")
	r.run(4 * time.Second)
	r.want(api.Ready, api.Reconnecting, reasonNoAnswer)
	r.wantDid("reconnect a")
	r.f.err = nil
	r.run(6 * time.Second)
	r.want(api.Ready, api.Ready, "")
	// A proxy is not looked at.
	r.f.none = true
	probes := r.f.probes
	r.run(time.Minute)
	r.want(api.Ready, api.Ready, "")
	if r.f.probes != probes {
		t.Error("probed with nothing to watch")
	}
}

func TestOnlyAWireGuardThatTakesEverythingIsProbed(t *testing.T) {
	for options, want := range map[string]bool{
		`{"peers":[{"allowed_ips":["0.0.0.0/0","::/0"]}]}`: true,
		`{"peers":[{"allowed_ips":["10.0.0.0/8"]}]}`:       false,
		`{}`: false,
	} {
		if got := carriesAll([]byte(options)); got != want {
			t.Errorf("%s: %v", options, got)
		}
	}
}

func TestOnlyRealVPNsAreWatched(t *testing.T) {
	all := []byte(`{"peers":[{"allowed_ips":["0.0.0.0/0"]}]}`)
	for name, c := range map[string]struct {
		w       wantedTunnel
		state   status.State
		pool    bool
		watched bool
		session bool
	}{
		"openvpn":           {wantedTunnel{protocol: "openvpn"}, status.StateConnected, false, true, true},
		"openvpn, starting": {wantedTunnel{protocol: "openvpn"}, status.StateConnecting, false, true, true},
		"openvpn, sign-in":  {wantedTunnel{protocol: "openvpn"}, status.StateNeedsAuth, false, false, false},
		"wireguard":         {wantedTunnel{protocol: "wireguard", options: all}, status.StateReady, false, true, false},
		"warp over masque":  {wantedTunnel{id: "warp", protocol: "masque"}, status.StateReady, false, true, false},
		"vless":             {wantedTunnel{protocol: "vless"}, status.StateReady, false, false, false},
		"a pool":            {wantedTunnel{protocol: "openvpn"}, status.StateConnected, true, false, false},
	} {
		if c.w.id == "" {
			c.w.id = "a"
		}
		e := dialEngine{&fakeEngine{status: status.Status{Tunnels: []status.TunnelStatus{{ID: c.w.id, State: c.state}}}}, make(chan string, 4)}
		h := &host{eng: e, vpnOn: true, selected: c.w.id, warpID: "warp", wanted: []*wantedTunnel{&c.w}}
		if c.pool {
			h.pool = &config.Pool{}
		}
		got, ok := linkMeasurer{latencyMeasurer{&Supervisor{host: h}}}.linkTarget()
		if ok != c.watched || ok && (got.session != c.session || got.up != (c.state != status.StateConnecting)) {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
}
