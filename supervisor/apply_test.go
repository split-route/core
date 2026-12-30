package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	singsrs "github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/ruleset"
	"github.com/split-route/core/srs"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
	"github.com/split-route/core/warp"
)

const testProfile = "client\ndev tun\nremote vpn.example.com 443 tcp\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"

// fakeKS records the kill switch the supervisor asked for; never a real firewall.
type fakeKS struct {
	mu         sync.Mutex
	armed, lan bool
	exclude    []netip.Prefix
	from       []netip.Addr
	err        error // what Set fails with
	updating   bool  // Restore finds the barrier of an update
}

func (k *fakeKS) Set(on, lan bool, exclude []netip.Prefix, from []netip.Addr) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return k.err
	}
	k.armed, k.lan, k.exclude, k.from = on, lan, exclude, from
	return nil
}

func (k *fakeKS) Restore() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed = k.armed || k.updating
	return k.updating
}

func (k *fakeKS) Status() (bool, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed, ""
}

// fakeNet binds nothing and answers no ping: tests never touch the network layer.
type fakeNet struct{}

func (fakeNet) PhysicalInterface() (int, error) { return 0, nil }
func (fakeNet) BindControl(int) func(string, string, syscall.RawConn) error {
	return nil
}
func (fakeNet) Ping(context.Context, netip.Addr, int) (time.Duration, error) {
	return 0, errors.New("no ping in tests")
}

func testApp(t *testing.T) (*Supervisor, *fakes) {
	t.Helper()
	f := &fakes{}
	a, err := New(Config{Version: "test", WorkDir: filepath.Join(t.TempDir(), "engine"), KillSwitch: &fakeKS{}, Network: fakeNet{}, NewEngine: f.factory})
	if err != nil {
		t.Fatal(err)
	}
	a.host.settle = time.Hour
	t.Cleanup(a.host.close)
	return a, f
}

func proxy(id, name string) api.TunnelSpec {
	return api.TunnelSpec{ID: id, Name: name, Protocol: "vless", Options: json.RawMessage(`{"type":"vless","server":"example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`)}
}

func ovpn(id, name string) api.TunnelSpec {
	return api.TunnelSpec{ID: id, Name: name, Protocol: api.ProtocolOpenVPN, Profile: testProfile, NeedsAuth: true}
}

func tunnelNames(c config.Config) string {
	var out []string
	for _, t := range c.Tunnels {
		out = append(out, t.Name)
	}
	return strings.Join(out, ",")
}

// applied runs the host's pending change now and returns the engine's latest config.
func applied(t *testing.T, a *Supervisor, f *fakes) config.Config {
	t.Helper()
	a.host.applyNow()
	return f.latest().last()
}

func TestApplyLoadsProxiesTheSelectedAndTheNamed(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t2",
		Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta"), ovpn("t3", "Work"), ovpn("t4", "Home")},
		Lists:   []api.ListSpec{{Name: "work", Action: rules.Tunnel, Tunnel: "work", Entries: []string{"corp.example.com"}}}}
	s.Tunnels[2].Username, s.Tunnels[2].Password = "u", "p"
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	c := applied(t, a, f)
	if got := tunnelNames(c); got != "Alpha,Beta,Work" { // Home: an OpenVPN tunnel no list names stays unloaded
		t.Errorf("loaded %s", got)
	}
	if c.Default != "t2" {
		t.Errorf("default %q", c.Default)
	}
	if len(c.Lists) != 1 || c.Lists[0].Tunnel != "t3" {
		t.Errorf("lists %+v", c.Lists)
	}
	if _, err := os.Stat(ruleset.Path(ruleset.Dir(a.host.workDir), c.Lists[0].ID)); err != nil {
		t.Errorf("the list's rule set was not written: %v", err)
	}
}

func TestApplyTwiceChangesNothing(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Lists: []api.ListSpec{{Name: "ads", Action: rules.Block, Entries: []string{"ads.example.com"}}}}
	for range 2 {
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
	}
	applied(t, a, f)
	if n := f.latest().cfgCount(); n != 1 {
		t.Errorf("a repeated snapshot reloaded the engine %d times", n)
	}
}

// What a list marked threat refused is in the status; another list's, or one that blocks nothing, is not.
func TestStatusHasTheMarkedListsThreats(t *testing.T) {
	a, f := testApp(t)
	list := func(name string, action rules.Action, threat bool) api.ListSpec {
		return api.ListSpec{Name: name, Action: action, Threat: threat, Entries: []string{name + ".example.com"}}
	}
	if err := a.Apply(api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Lists: []api.ListSpec{list("bad", rules.Block, true), list("ads", rules.Block, false), list("work", rules.Direct, true)}}); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	got := a.Status().Threats
	if len(got) != 1 || got[0].List != listID("bad") {
		t.Errorf("threats = %+v, want only the marked block list's", got)
	}
}

func TestApplyVPNOffStopsEverything(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	s.VPN = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	a.host.applyNow()
	if !f.latest().isClosed() {
		t.Error("the engine kept running with the VPN off")
	}
	if a.host.tunnelsRunning() {
		t.Error("a tunnel is still wanted")
	}
}

func TestApplyRenamesInPlaceAndReconnectsOnChange(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	s.Tunnels[0].Name = "Renamed"
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := tunnelNames(applied(t, a, f)); got != "Renamed" {
		t.Errorf("after a rename: %s", got)
	}
	s.Tunnels[0].Options = json.RawMessage(`{"type":"vless","server":"other.example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`)
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); !strings.Contains(string(c.Tunnels[0].Options), "other.example.com") {
		t.Errorf("a changed tunnel kept its old options: %s", c.Tunnels[0].Options)
	}
}

func TestApplyOpenVPNWaitsForCredentialsThenConnects(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t3", Tunnels: []api.TunnelSpec{ovpn("t3", "Work")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if st := a.Status().Tunnels["t3"]; st.State != api.NeedsAuth || st.Need != "auth" {
		t.Fatalf("no credentials: %+v", st)
	}
	s.Tunnels[0].Username, s.Tunnels[0].Password = "alice", "secret"
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	c := applied(t, a, f)
	if len(c.Tunnels) != 1 || !strings.Contains(string(c.Tunnels[0].Options), "alice") {
		t.Errorf("the credentials did not reach the engine: %v", ids(c))
	}
}

// A failed tunnel stays out when the app sends the same snapshot again (every
// change does); only Retry brings it back. Retrying bad credentials locks accounts.
func TestApplyAFailedTunnelIsNotRetriedUntilAsked(t *testing.T) {
	a, f := testApp(t)
	good := proxy("t2", "Beta")
	bad := ovpn("t1", "Work")
	bad.Username, bad.Password = "a", "wrong"
	// A list names Work, so the engine loads it although it isn't selected.
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t2", Tunnels: []api.TunnelSpec{bad, good},
		Lists: []api.ListSpec{{Name: "l", Action: rules.Tunnel, Tunnel: "Work", Entries: []string{"example.com"}}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{
		{ID: "t1", State: status.StateFailed, Error: "authentication failed"}, {ID: "t2", State: status.StateReady}}})
	if st := a.Status().Tunnels["t1"]; st.State != api.Failed {
		t.Fatalf("t1 = %+v", st)
	}
	for range 3 {
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
	}
	if c := applied(t, a, f); strings.Contains(string(c.Tunnels[0].Options), "wrong") || len(c.Tunnels) != 1 {
		t.Errorf("a re-sent snapshot brought the failed tunnel back: %v", ids(c))
	}
	s.Retry = []string{"t1"}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); len(c.Tunnels) != 2 {
		t.Errorf("Retry did not load it again: %v", ids(c))
	}
}

func TestApplyForgetsTunnelsTheAppRemoved(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	s.Tunnels = s.Tunnels[:1]
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := tunnelNames(applied(t, a, f)); got != "Alpha" {
		t.Errorf("loaded %s", got)
	}
	if _, ok := a.Status().Tunnels["t2"]; ok {
		t.Error("the removed tunnel is still reported")
	}
}

func TestApplyListsOffSendsNoLists(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Lists: []api.ListSpec{{Name: "ads", Action: rules.Block, Entries: []string{"ads.example.com"}}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); len(c.Lists) != 1 {
		t.Fatalf("lists %+v", c.Lists)
	}
	s.ListsOn = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); len(c.Lists) != 0 {
		t.Errorf("lists off still applied %+v", c.Lists)
	}
	if got := a.Status().Lists; len(got) != 1 || got[0].Entries != 1 {
		t.Errorf("counts %+v", got)
	}
}

func TestApplyRefusesWhatItMustNot(t *testing.T) {
	good := proxy("t1", "Alpha")
	cases := map[string]func(*api.Snapshot){
		"an id that is a path":        func(s *api.Snapshot) { s.Tunnels[0].ID = "../x" },
		"the same id twice":           func(s *api.Snapshot) { s.Tunnels = append(s.Tunnels, s.Tunnels[0]) },
		"the same name in other case": func(s *api.Snapshot) { d := proxy("t2", "ALPHA"); s.Tunnels = append(s.Tunnels, d) },
		"a selected tunnel not sent":  func(s *api.Snapshot) { s.Selected = "t9" },
		"a proxy with no options":     func(s *api.Snapshot) { s.Tunnels[0].Options = nil },
		"a list naming a tunnel and a block action": func(s *api.Snapshot) {
			s.Lists = []api.ListSpec{{Name: "x", Action: rules.Block, Tunnel: "Alpha"}}
		},
		"an unknown list format": func(s *api.Snapshot) { s.Lists = []api.ListSpec{{Name: "x", Action: rules.Direct, Format: "file"}} },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			a, f := testApp(t)
			s := api.Snapshot{VPN: true, Tunnels: []api.TunnelSpec{good}}
			mod(&s)
			if err := a.Apply(s); err == nil {
				t.Error("accepted")
			}
			if f.count() != 0 {
				t.Error("an engine started")
			}
		})
	}
}

// Options that could read a file or steer the engine's own traffic are the
// core's to refuse: the daemon takes options from the socket, so it must hold.
func TestApplyFailsATunnelWithForbiddenOptions(t *testing.T) {
	a, _ := testApp(t)
	evil := proxy("t1", "Evil")
	evil.Options = json.RawMessage(`{"type":"vless","server":"example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4","tls":{"enabled":true,"certificate_path":"/etc/master.passwd"}}`)
	if err := a.Apply(api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{evil}}); err != nil {
		t.Fatal(err)
	}
	st := a.Status().Tunnels["t1"]
	if st.State != api.Failed || !strings.Contains(st.Error, "certificate_path") {
		t.Errorf("t1 = %+v", st)
	}
}

func TestApplyListFormats(t *testing.T) {
	a, _ := testApp(t)
	s := api.Snapshot{ListsOn: true, Lists: []api.ListSpec{
		{Name: "mine", Action: rules.Direct, Entries: []string{"example.com", "8.8.8.0/24"}},
		{Name: "feed", Action: rules.Block, Format: api.FormatImport, Text: "0.0.0.0 ads.example.net\n0.0.0.0 track.example.net\n"},
		{Name: "empty", Action: rules.Block, Format: api.FormatImport},
	}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range a.Status().Lists {
		got[c.Name] = c.Entries
	}
	if got["mine"] == 0 || got["feed"] != 2 || got["empty"] != 0 {
		t.Errorf("counts %v", got)
	}
	s.Lists = []api.ListSpec{{Name: "bad", Action: rules.Direct, Entries: []string{"not an entry!"}}}
	if err := a.Apply(s); err == nil {
		t.Error("an invalid entry was accepted")
	}
}

func TestDesiredTunnels(t *testing.T) {
	ts := []api.TunnelSpec{ovpn("t1", "Work"), ovpn("t2", "Home"), ovpn("t3", "Spare"), proxy("t4", "Alpha")}
	got := desiredTunnels(ts, "t2", []api.ListSpec{{Name: "l", Action: rules.Tunnel, Tunnel: "WORK"}}, api.FinalSpec{Action: rules.Tunnel, Tunnel: "spare"}, false)
	for id, want := range map[string]bool{"t1": true, "t2": true, "t3": true, "t4": true} {
		if got[id] != want {
			t.Errorf("%s: %v, want %v", id, got[id], want)
		}
	}
}

func TestParsers(t *testing.T) {
	a, _ := testApp(t)
	c, err := a.CheckProfile(testProfile)
	if err != nil || !c.NeedsAuth || c.Refused != "" || len(c.Remotes) == 0 {
		t.Errorf("check = %+v, %v", c, err)
	}
	if c, err := a.CheckProfile(testProfile + "up /tmp/x.sh\nscript-security 2\n"); err != nil || c.Refused == "" {
		t.Errorf("a profile that runs scripts: %+v, %v", c, err)
	}
	n, err := a.ParseLinks("vless://b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4@example.com:443?security=tls&sni=example.com#One\nnot a link\n")
	if err != nil || len(n.Nodes) != 1 || n.Nodes[0].Name != "One" || n.Nodes[0].Protocol != "vless" {
		t.Errorf("links = %+v, %v", n, err)
	}
	canon := a.CanonEntries([]string{"Example.COM", "# note", "", "nope nope"})
	if canon[0].Entry != "example.com" && !strings.Contains(canon[0].Entry, "example.com") || canon[1].Entry != "# note" || canon[3].Error == "" {
		t.Errorf("canon = %+v", canon)
	}
	e, err := a.ParseEntries("example.com\n8.8.8.0/24\n", api.FormatCustom, true)
	if err != nil || e.Count != 2 || len(e.Lines) != 2 {
		t.Errorf("entries = %+v, %v", e, err)
	}
	if _, err := a.ParseEntries("   \n", api.FormatCustom, false); err == nil {
		t.Error("an empty file was accepted as a list")
	}
}

// The same JSON the app's ServiceLinkTests builds: the two sides must agree on the wire.
func TestSnapshotFromTheApp(t *testing.T) {
	const golden = `{"block_ipv6":true,"block_quic":true,"block_stun":true,"lists":[{"action":"direct","format":"rules","name":"Office","rules":{"domain_suffix":["example.com"],"ip_cidr":["8.8.8.0/24"]}},{"action":"block","name":"malware"},{"action":"tunnel","format":"rules","name":"Work list","rules":{"domain":["a.example.com"],"mode":"and","port":[443]},"tunnel":"Work"}],"lists_on":true,"retry":["*"],"selected":"t1","stats":true,"tunnels":[{"id":"t1","name":"Proxy","needs_auth":false,"options":{"server":"example.com","server_port":443,"type":"vless"},"protocol":"vless"},{"id":"t2","name":"Work","needs_auth":true,"password":"pw","profile":"client\n","protocol":"openvpn","username":"alice"}],"vpn":true}`
	dec := json.NewDecoder(strings.NewReader(golden))
	dec.DisallowUnknownFields() // a field the app sends that the daemon doesn't know is a mismatch
	var s api.Snapshot
	if err := dec.Decode(&s); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !s.VPN || !s.ListsOn || s.Selected != "t1" || len(s.Tunnels) != 2 || len(s.Lists) != 3 || s.Tunnels[1].Username != "alice" || s.Lists[2].Tunnel != "Work" || s.Retry[0] != "*" || !s.Stats {
		t.Errorf("decoded %+v", s)
	}
}

func TestTestMeasuresLoadedTunnelsAndTimesOutTheRest(t *testing.T) {
	a, f := testApp(t)
	a.host.testTimeout = 200 * time.Millisecond
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta"), ovpn("t3", "Work")}}
	if got := a.Test([]string{"t1"}, api.TestOptions{}); got["t1"].Error != "The VPN is off" {
		t.Errorf("the VPN is off: %+v", got)
	}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	eng := f.latest()
	eng.mu.Lock()
	eng.tests = map[string]time.Duration{"t1": 120 * time.Millisecond}
	eng.testErrs = map[string]error{"t2": errors.New("dial tcp 203.0.113.9:443: connect: connection refused")}
	eng.mu.Unlock()
	a.host.testTimeout = 2 * time.Second
	got := a.Test([]string{"t1", "t2", "t3", "t9"}, api.TestOptions{})
	if got["t1"].MS != 120 || got["t1"].Error != "" {
		t.Errorf("t1 = %+v", got["t1"])
	}
	if got["t2"].Error != "Failed" || !strings.Contains(got["t2"].Detail, "connection refused") {
		t.Errorf("a refused connection is a failure with its reason: %+v", got["t2"])
	}
	for name, err := range map[string]error{"deadline": context.DeadlineExceeded, "i/o": errors.New("read tcp: i/o timeout"), "wrapped": errors.New("outbound/vless[t-t2]: context deadline exceeded")} {
		if r := testFailure(context.Background(), err); r.Error != "Timeout" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := testFailure(context.Background(), errors.New("tls: handshake failure")); r.Error != "Failed" || r.Detail == "" {
		t.Errorf("tls: %+v", r)
	}
	for _, id := range []string{"t3", "t9"} { // an OpenVPN tunnel no list names, and one that doesn't exist
		if got[id].Error != "Not loaded" {
			t.Errorf("%s = %+v", id, got[id])
		}
	}
}

// A connectivity test loads every tunnel, and puts the extras away again when it is over.
func TestApplyLoadAllLoadsEveryOpenVPNTunnelThenUnloadsThem(t *testing.T) {
	a, f := testApp(t)
	home := ovpn("t4", "Home")
	home.Username, home.Password = "u", "p"
	work := ovpn("t3", "Work")
	work.Username, work.Password = "u", "p"
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), work, home}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := tunnelNames(applied(t, a, f)); got != "Alpha" {
		t.Fatalf("loaded %s", got)
	}
	s.LoadAll = true
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := tunnelNames(applied(t, a, f)); got != "Alpha,Work,Home" {
		t.Errorf("a test loads every tunnel: %s", got)
	}
	s.LoadAll = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := tunnelNames(applied(t, a, f)); got != "Alpha" {
		t.Errorf("after the test: %s", got)
	}
}

// An OpenVPN tunnel is tested by address: by name it would resolve through the selected tunnel's DNS.
func TestTestUsesAnAddressForOpenVPN(t *testing.T) {
	a, f := testApp(t)
	work := ovpn("t3", "Work")
	work.Username, work.Password = "u", "p"
	s := api.Snapshot{VPN: true, Selected: "t1", LoadAll: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), work}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	eng := applied2(t, a, f)
	eng.mu.Lock()
	eng.tests = map[string]time.Duration{"t1": time.Millisecond, "t3": time.Millisecond}
	eng.mu.Unlock()
	a.Test([]string{"t1", "t3"}, api.TestOptions{})
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if !strings.Contains(eng.testLinks["t1"], "captive.apple.com") || strings.Contains(eng.testLinks["t3"], "captive.apple.com") || !strings.HasPrefix(eng.testLinks["t3"], "http://1.1.1.1") {
		t.Errorf("links = %v", eng.testLinks)
	}
}

func applied2(t *testing.T, a *Supervisor, f *fakes) *fakeEngine {
	t.Helper()
	a.host.applyNow()
	return f.latest()
}

func TestApplyFinalRouteReachesTheEngineAndIsValidated(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}}
	for name, tc := range map[string]struct {
		final api.FinalSpec
		want  config.Final
	}{
		"default":      {api.FinalSpec{}, config.Final{}},
		"direct":       {api.FinalSpec{Action: rules.Direct}, config.Final{Action: rules.Direct}},
		"block":        {api.FinalSpec{Action: rules.Block}, config.Final{Action: rules.Block}},
		"named tunnel": {api.FinalSpec{Action: rules.Tunnel, Tunnel: "BETA"}, config.Final{Action: rules.Tunnel, Tunnel: "t2"}},
	} {
		s.Final = tc.final
		if err := a.Apply(s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := applied(t, a, f).Final; got != tc.want {
			t.Errorf("%s: final = %+v, want %+v", name, got, tc.want)
		}
	}
	s.Final = api.FinalSpec{Action: rules.Block}
	s.ListsOn = false // routing off: the lists go, the default route stays
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	c := applied(t, a, f)
	if c.Final != (config.Final{Action: rules.Block}) || len(c.Lists) != 0 {
		t.Errorf("routing off: final = %+v, %d lists", c.Final, len(c.Lists))
	}
	for name, bad := range map[string]api.FinalSpec{
		"unknown action":    {Action: "maybe"},
		"tunnel on direct":  {Action: rules.Direct, Tunnel: "Beta"},
		"tunnel, no action": {Tunnel: "Beta"},
	} {
		s.ListsOn, s.Final = true, bad
		if err := a.Apply(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A rule-set a person shares comes back as the binary file the engine reads, and a binary one is not touched.
func TestCheckRuleSetKeepsABinaryAndReadsJSON(t *testing.T) {
	a, _ := testApp(t)
	var buf bytes.Buffer
	rs := option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: "default", DefaultOptions: option.DefaultHeadlessRule{
		DomainSuffix: []string{"example.org"}, DomainKeyword: []string{"ads"}, Port: []uint16{443},
	}}, {Type: "default", DefaultOptions: option.DefaultHeadlessRule{AdGuardDomain: []string{"||ads.example^"}}}}}
	if err := singsrs.Write(&buf, rs, C.RuleSetVersionCurrent); err != nil {
		t.Fatal(err)
	}
	info, err := a.CheckRuleSet(buf.Bytes())
	if err != nil || info.Rules != 2 || !bytes.Equal(info.Data, buf.Bytes()) {
		t.Fatalf("a binary rule-set must come back as it was: %+v, %v", info, err)
	}
	info, err = a.CheckRuleSet([]byte(`{"version":3,"rules":[{"domain_suffix":["example.net"]}]}`))
	if err != nil || info.Rules != 1 || !srs.IsRuleSetBinary(info.Data) {
		t.Fatalf("json source: %+v, %v", info, err)
	}
	if _, err := a.CheckRuleSet([]byte("example.com\n")); err == nil {
		t.Error("text was taken for a rule-set")
	}
}

// Lists built from rules and imported rule-sets reach the engine as binary rule-sets; programs turn lookup on.
func TestApplyRulesAndRuleSetLists(t *testing.T) {
	a, f := testApp(t)
	imported, err := srs.CompileRules(config.RuleSpec{DomainSuffix: []string{"example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Lists: []api.ListSpec{
			{Name: "built", Action: rules.Direct, Format: api.FormatRules, Rules: &config.RuleSpec{Mode: "and", DomainSuffix: []string{"example.com"}, Port: []uint16{443}}},
			{Name: "apps", Action: rules.Block, Format: api.FormatRules, Rules: &config.RuleSpec{Applications: []string{"/Applications/Foo.app"}}},
			{Name: "shared", Action: rules.Block, Format: api.FormatRuleSet, Data: imported},
			{Name: "text", Action: rules.Block, Entries: []string{"example.net"}},
			{Name: "ranges", Action: rules.Direct, Format: api.FormatRules, Rules: &config.RuleSpec{IPCIDR: []string{"203.0.113.0/24"}}},
			{Name: "text ranges", Action: rules.Direct, Entries: []string{"198.51.100.0/24"}},
		}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	c := applied(t, a, f)
	got := map[string]bool{}
	for _, l := range c.Lists {
		if l.IPs != strings.Contains(l.Name, "ranges") {
			t.Errorf("%s: ips = %v", l.Name, l.IPs)
		}
		got[l.Name] = l.Binary
	}
	want := map[string]bool{"built": true, "apps": true, "shared": true, "text": false}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: binary = %v, want %v", name, got[name], w)
		}
	}
	dir := ruleset.Dir(a.host.workDir)
	if _, err := os.Stat(ruleset.BinaryPath(dir, listID("built"))); err != nil {
		t.Errorf("no rule-set file for a rules list: %v", err)
	}
	if _, err := os.Stat(ruleset.DNSPath(dir, listID("built"))); err != nil {
		t.Errorf("a direct rules list needs its names-only twin: %v", err)
	}
	if _, err := os.Stat(ruleset.DNSPath(dir, listID("apps"))); err == nil {
		t.Error("a blocking list has a names-only twin")
	}
	for name, bad := range map[string]api.ListSpec{
		"no fields":      {Name: "x", Action: rules.Block, Format: api.FormatRules, Rules: &config.RuleSpec{}},
		"bad regex":      {Name: "x", Action: rules.Block, Format: api.FormatRules, Rules: &config.RuleSpec{DomainRegex: []string{"["}}},
		"no rules given": {Name: "x", Action: rules.Block, Format: api.FormatRules},
		"no data":        {Name: "x", Action: rules.Block, Format: api.FormatRuleSet},
		"junk data":      {Name: "x", Action: rules.Block, Format: api.FormatRuleSet, Data: []byte("junk")},
	} {
		s.Lists = []api.ListSpec{bad}
		if err := a.Apply(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestApplySTUNAndFingerprintReachTheEngine(t *testing.T) {
	a, f := testApp(t)
	// Lists off: STUN is blocked all the same (it is a privacy setting, not a list's).
	s := api.Snapshot{VPN: true, ListsOn: false, Selected: "t1", BlockSTUN: true, TLSFingerprint: "safari", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); !c.BlockSTUN || c.TLSFingerprint != "safari" {
		t.Errorf("config = %+v", c)
	}
	s.BlockSTUN, s.TLSFingerprint = false, ""
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); c.BlockSTUN || c.TLSFingerprint != "" {
		t.Errorf("turned off, config = %+v", c)
	}
	s.TLSFingerprint = "netscape"
	if err := a.Apply(s); err == nil {
		t.Error("an unknown fingerprint was accepted")
	}
}

func TestApplyBlockDNSBypassReachesTheEngineAndTheRouteTest(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", BlockDNSBypass: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	for _, on := range []bool{true, false} {
		s.BlockDNSBypass = on
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
		if got := applied(t, a, f).BlockDNSBypass; got != on {
			t.Errorf("the engine has %v, want %v", got, on)
		}
		res, err := a.RouteTest("dns.google")
		if err != nil {
			t.Fatal(err)
		}
		if blocked := res.Kind == "dns_bypass" && res.Action == rules.Block; blocked != on {
			t.Errorf("on %v: dns.google = %+v", on, res)
		}
	}
}

func TestApplyBlockQUICReachesTheEngineOnlyWithListsOn(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", BlockQUIC: true, Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if !applied(t, a, f).BlockQUIC {
		t.Error("BlockQUIC did not reach the engine")
	}
	s.ListsOn = false // lists off: no names to match, so no reason to refuse QUIC
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if applied(t, a, f).BlockQUIC {
		t.Error("BlockQUIC applied with the lists off")
	}
}

// Typed list entries reach the engine, and each is counted.
func TestApplyTypedEntries(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, ListsOn: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Lists: []api.ListSpec{
			{Name: "words", Action: rules.Block, Entries: []string{"keyword:tracker", `regexp:^ads[0-9]+\.`, "port:853", "example.com"}},
			{Name: "apps", Action: rules.Direct, Entries: []string{"app:/Applications/Safari.app", "process:curl"}},
		}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); len(c.Lists) != 2 {
		t.Errorf("lists = %+v", c.Lists)
	}
	counts := map[string]int{}
	for _, l := range a.Status().Lists {
		counts[l.Name] = l.Entries
	}
	if counts["words"] != 4 || counts["apps"] != 2 {
		t.Errorf("entry counts = %v", counts)
	}
	for _, bad := range []string{"keyword:ab", "regexp:.*", "port:99999", "app:relative.app"} {
		s.Lists[0].Entries = []string{bad}
		if err := a.Apply(s); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestCanonEntriesTypedKinds(t *testing.T) {
	a, _ := testApp(t)
	got := a.CanonEntries([]string{"KEYWORD:Google", "port:8000-9000", "app:/Applications/Safari.app/", "regexp:[", "# note"})
	want := []string{"keyword:google", "port:8000-9000", "app:/Applications/Safari.app"}
	for i, w := range want {
		if got[i].Entry != w || got[i].Error != "" {
			t.Errorf("line %d = %+v, want %q", i, got[i], w)
		}
	}
	if got[3].Error == "" || got[4].Entry != "# note" {
		t.Errorf("a bad pattern must be refused and a note kept: %+v %+v", got[3], got[4])
	}
}

// The snapshot's stats flag reaches the engine, and the stats command answers only while recording is on.
func TestApplyStatsReachesTheEngineAndTheLogIsReportedWhileRecording(t *testing.T) {
	a, f := testApp(t)
	if _, ok := a.Traffic(0); ok {
		t.Error("a log although recording was never asked for")
	}
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied2(t, a, f)
	if _, ok := a.Traffic(0); ok {
		t.Error("a log although the snapshot didn't ask for recording")
	}
	s.Stats = true
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	eng := applied2(t, a, f)
	eng.mu.Lock()
	eng.stats = status.Stats{Since: time.UnixMilli(1_700_000_000_000), DirectDown: 10, ProxyDown: 300}
	eng.mu.Unlock()
	if st, ok := a.host.engineStats(); ok {
		a.traffic.add(time.Unix(1_700_000_100, 0), st, time.Time{})
	}
	got, ok := a.Traffic(0)
	if !ok || len(got.Buckets) != 1 || got.Buckets[0].ProxyDown != 300 || got.Buckets[0].DirectDown != 10 {
		t.Errorf("%+v %v", got, ok)
	}
	s.Stats = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied2(t, a, f)
	if _, ok := a.Traffic(0); ok {
		t.Error("a log after recording was turned off")
	}
}

// ConnectedSince is when the VPN switch went on; changing the rules (an engine restart) doesn't reset it, turning it off clears it.
func TestConnectedSinceFollowsTheSwitchNotTheEngine(t *testing.T) {
	a, _ := testApp(t)
	if a.Status().ConnectedSince != 0 {
		t.Error("a connected time before anything was applied")
	}
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	first := a.Status().ConnectedSince
	if first == 0 || time.Since(time.UnixMilli(first)) > time.Minute {
		t.Fatalf("not set when the switch went on: %v", first)
	}
	time.Sleep(5 * time.Millisecond)
	s.BlockSTUN = true // another engine config
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if a.Status().ConnectedSince != first {
		t.Error("a change of config reset the connected time")
	}
	s.VPN = false
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if a.Status().ConnectedSince != 0 {
		t.Error("still connected since a time after the switch went off")
	}
}

func openConnect(id, name string) api.TunnelSpec {
	return api.TunnelSpec{ID: id, Name: name, Protocol: api.ProtocolOpenConnect, NeedsAuth: true,
		Options: json.RawMessage(`{"type":"openconnect","server":"vpn.example.com","flavor":"anyconnect"}`)}
}

// An OpenConnect tunnel is a login of its own: loaded only when selected or named by a list, like OpenVPN, never because it exists.
func TestDesiredTunnelsLoadsASessionOnlyWhenWanted(t *testing.T) {
	ts := []api.TunnelSpec{openConnect("t1", "Office"), openConnect("t2", "Lab"), openConnect("t3", "Spare"), ovpn("t4", "Work"), proxy("t5", "Alpha")}
	got := desiredTunnels(ts, "t1", []api.ListSpec{{Name: "l", Action: rules.Tunnel, Tunnel: "lab"}}, api.FinalSpec{}, false)
	for id, want := range map[string]bool{"t1": true, "t2": true, "t3": false, "t4": false, "t5": true} {
		if got[id] != want {
			t.Errorf("%s: %v, want %v", id, got[id], want)
		}
	}
	if all := desiredTunnels(ts, "", nil, api.FinalSpec{}, true); len(all) != len(ts) {
		t.Errorf("a connectivity test loads every tunnel: %v", all)
	}
}

func TestOpenConnectWaitsForTheSignIn(t *testing.T) {
	oc := openConnect("t1", "Office")
	if !lacksCredentials(oc) {
		t.Error("a tunnel that needs a sign-in and has none must wait")
	}
	oc.Username, oc.Password = "ali", "pw"
	if lacksCredentials(oc) {
		t.Error("a tunnel with a sign-in must not wait")
	}
	oc.Username, oc.Password, oc.NeedsAuth = "", "", false
	if lacksCredentials(oc) {
		t.Error("a tunnel that needs no sign-in (a certificate) must not wait")
	}
}

// The sign-in goes into the engine's options in memory; the saved options never hold it, and a different password is a
// different tunnel to the host (so the host reconnects once with it, and never again with the same one).
func TestOpenConnectOptionsCarryTheSignInOnlyInMemory(t *testing.T) {
	oc := openConnect("t1", "Office")
	oc.Username, oc.Password = "ali", "pw"
	raw, err := options(oc)
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	if err := json.Unmarshal(raw, &o); err != nil || o["username"] != "ali" || o["password"] != "pw" || o["server"] != "vpn.example.com" {
		t.Errorf("options = %s, %v", raw, err)
	}
	if strings.Contains(string(oc.Options), "pw") {
		t.Error("the saved options must not change")
	}
	stored := oc
	stored.Options = json.RawMessage(`{"type":"openconnect","server":"vpn.example.com","password":"saved"}`)
	if _, err := options(stored); err == nil {
		t.Error("saved options holding a password must be refused")
	}
	for name, bad := range map[string]string{
		"helper":  `{"type":"openconnect","server":"vpn.example.com","csd":{"wrapper_path":"/bin/sh"}}`,
		"cookie":  `{"type":"openconnect","server":"vpn.example.com","cookie":"x"}`,
		"browser": `{"type":"openconnect","server":"vpn.example.com","token":{"mode":"oidc"}}`,
	} {
		b := oc
		b.Options = json.RawMessage(bad)
		if _, err := options(b); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	other := oc
	other.Password = "pw2"
	if fingerprint(oc) == fingerprint(other) {
		t.Error("a new password must make a new fingerprint")
	}
}

func TestIKEv2NeedsSomethingToSignInWith(t *testing.T) {
	spec := api.TunnelSpec{ID: "t1", Name: "x", Protocol: api.ProtocolIKEv2, Options: json.RawMessage(`{"type":"ikev2-client","server":"vpn.example.com"}`)}
	if _, err := options(spec); err == nil {
		t.Error("nothing to sign in with must be refused before the engine sees it")
	}
	spec.Username, spec.Password = "ali", "pw"
	if raw, err := options(spec); err != nil || !strings.Contains(string(raw), `"password":"pw"`) {
		t.Errorf("options: %v", err)
	}
	spec.Username, spec.Password, spec.Options = "", "", json.RawMessage(`{"type":"ikev2-client","server":"vpn.example.com","pre_shared_key":"k"}`)
	if _, err := options(spec); err != nil {
		t.Error(err)
	}
}

// The networks the tun leaves out reach both the tun and the kill switch: in only one of them, the other would block or carry them.
func TestApplyTunExcludeReachesTheTunAndTheKillSwitch(t *testing.T) {
	a, f := testApp(t)
	ks := &fakeKS{}
	a.ks = newKillGuard(ks)
	s := api.Snapshot{VPN: true, KillSwitch: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}, Tun: &api.TunSpec{Exclude: []string{"203.0.113.0/24"}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); len(c.TunExclude) != 1 || c.TunExclude[0] != "203.0.113.0/24" {
		t.Errorf("tun: %v", c.TunExclude)
	}
	if !ks.armed || len(ks.exclude) != 1 || ks.exclude[0].String() != "203.0.113.0/24" {
		t.Errorf("kill switch: %+v", ks.exclude)
	}
	s.Tun.Exclude = []string{"0.0.0.0/0"}
	if a.Apply(s) == nil {
		t.Error("everything left out must be refused")
	}
}

// The address in another VPN reaches the kill switch, and the barrier of a restart too: a network there would open it.
func TestApplyOtherVPNReachesTheKillSwitch(t *testing.T) {
	a, _ := testApp(t)
	ks := &fakeKS{}
	a.ks = newKillGuard(ks)
	s := api.Snapshot{VPN: true, KillSwitch: true, KillSwitchFrom: []string{"100.92.0.7"}, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if !ks.armed || len(ks.from) != 1 || ks.from[0].String() != "100.92.0.7" {
		t.Errorf("kill switch: %+v", ks.from)
	}
	ks.from = nil
	a.ks.hold()
	a.ks.release()
	if len(ks.from) != 1 {
		t.Error("a restart must keep it")
	}
	s.KillSwitchFrom = []string{"100.64.0.0/10"}
	if a.Apply(s) == nil {
		t.Error("a network must be refused")
	}
}

// A rule of only route-level fields (sniffed protocol, client, IP version) has no rule-set file: the route rule holds it.
func TestApplyRuleWithOnlyRouteLevelFields(t *testing.T) {
	a, _ := testApp(t)
	s := api.Snapshot{ListsOn: true}
	s.Lists = []api.ListSpec{
		{Name: "no torrents", Action: rules.Block, Format: api.FormatRules, Rules: &config.RuleSpec{Protocol: []string{"bittorrent"}}},
		{Name: "mixed", Action: rules.Direct, Format: api.FormatRules, Rules: &config.RuleSpec{Domain: []string{"example.com"}, Protocol: []string{"tls"}, Mode: "and"}},
	}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	hl := a.host.listsCopy()
	byName := map[string]hostList{}
	for _, l := range hl {
		byName[l.Name] = l
	}
	nt, mixed := byName["no torrents"], byName["mixed"]
	if nt.Match == nil || nt.Binary || len(nt.Match.Protocol) != 1 || nt.Match.HasSet {
		t.Errorf("a protocol-only list = %+v", nt)
	}
	if mixed.Match == nil || !mixed.Binary || !mixed.Match.And || !mixed.Match.HasSet {
		t.Errorf("a mixed list = %+v", mixed)
	}
	dir := ruleset.Dir(a.host.workDir)
	if _, err := os.Stat(filepath.Join(dir, listID("no torrents")+".srs")); err == nil {
		t.Error("a protocol-only list must not have a rule-set file")
	}
	if _, err := os.Stat(filepath.Join(dir, listID("mixed")+".srs")); err != nil {
		t.Errorf("a mixed list keeps its rule-set file: %v", err)
	}
	s.Lists[0].Rules = &config.RuleSpec{Protocol: []string{"gopher"}}
	if err := a.Apply(s); err == nil {
		t.Error("an unknown protocol was accepted")
	}
	if err := a.CheckRules(config.RuleSpec{IPVersion: 6}); err != nil {
		t.Errorf("a route-level rule is valid to check: %v", err)
	}
	if err := a.CheckRules(config.RuleSpec{IPVersion: 7}); err == nil {
		t.Error("ip version 7 was accepted")
	}
}

func TestApplyDNSAndTunReachTheEngineAndAreValidated(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	cfg := applied(t, a, f)
	if cfg.DNS.Type != "" || cfg.DNS.Remote != "" || cfg.Inbound.Stack != "" || cfg.Inbound.MTU != 0 {
		t.Fatalf("the defaults reach the engine as nothing: dns %+v inbound %+v", cfg.DNS, cfg.Inbound)
	}
	s.DNS = &api.DNSSpec{Type: "https", Server: "8.8.8.8"}
	s.Tun = &api.TunSpec{Stack: "mixed", MTU: 1500}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	cfg = applied(t, a, f)
	if cfg.DNS.Type != "https" || cfg.DNS.Remote != "8.8.8.8" || cfg.Inbound.Stack != "mixed" || cfg.Inbound.MTU != 1500 {
		t.Errorf("dns %+v inbound %+v", cfg.DNS, cfg.Inbound)
	}
	for name, mod := range map[string]func(*api.Snapshot){
		"udp spelled out":    func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Type: "udp"} },
		"upper-case type":    func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Type: "TLS"} },
		"unknown type":       func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Type: "doh"} },
		"a name with a port": func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: "dns.example.com:853"} },
		"a zone":             func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: "fe80::1%en0"} },
		"a port":             func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: "1.1.1.1:53"} },
		"spaces":             func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: " 1.1.1.1"} },
		"not canonical":      func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: "2606:4700:4700:0:0:0:0:1111"} },
		"upper-case v6":      func(s *api.Snapshot) { s.DNS = &api.DNSSpec{Server: "2606:4700:4700::ABCD"} },
		"system spelled out": func(s *api.Snapshot) { s.Tun = &api.TunSpec{Stack: "system"} },
		"unknown stack":      func(s *api.Snapshot) { s.Tun = &api.TunSpec{Stack: "lwip"} },
		"mtu too small":      func(s *api.Snapshot) { s.Tun = &api.TunSpec{MTU: 1279} },
		"mtu too large":      func(s *api.Snapshot) { s.Tun = &api.TunSpec{MTU: 65536} },
	} {
		bad := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
		mod(&bad)
		if err := a.Apply(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, ok := range []*api.DNSSpec{{Type: "quic", Server: "2606:4700:4700::1111"}, {Type: "tcp"}, {Server: "9.9.9.9"}, {Type: "https", Server: "dns.example.com", Port: 8443, Path: "/query"}} {
		s.DNS = ok
		if err := a.Apply(s); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	s.Tun = &api.TunSpec{MTU: 9000}
	if err := a.Apply(s); err != nil {
		t.Errorf("the largest MTU: %v", err)
	}
}

func chained(id, name, via string) api.TunnelSpec {
	t := proxy(id, name)
	t.Via = via
	return t
}

func TestSnapshotValidatesChains(t *testing.T) {
	ok := func(ts ...api.TunnelSpec) error { return api.Snapshot{Tunnels: ts}.Validate() }
	if err := ok(chained("a", "A", "b"), proxy("b", "B")); err != nil {
		t.Errorf("a chain: %v", err)
	}
	for name, ts := range map[string][]api.TunnelSpec{
		"itself":       {chained("a", "A", "a")},
		"a loop":       {chained("a", "A", "b"), chained("b", "B", "a")},
		"unknown":      {chained("a", "A", "zz")},
		"too long":     {chained("a", "A", "b"), chained("b", "B", "c"), chained("c", "C", "d"), chained("d", "D", "e"), proxy("e", "E")},
		"through ovpn": {chained("a", "A", "b"), ovpn("b", "B")},
	} {
		if err := ok(ts...); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDesiredTunnelsLoadsEveryHopOfAChain(t *testing.T) {
	ts := []api.TunnelSpec{chained("a", "A", "b"), chained("b", "B", "c"), proxy("c", "C"), ovpn("o", "Work")}
	got := desiredTunnels(ts, "a", nil, api.FinalSpec{}, false)
	for id, want := range map[string]bool{"a": true, "b": true, "c": true, "o": false} {
		if got[id] != want {
			t.Errorf("%s: %v, want %v", id, got[id], want)
		}
	}
}

// The route is part of what a tunnel is: moving a server behind another (or out from behind it) must rebuild it.
func TestAChangeOfViaReachesTheEngineBothWays(t *testing.T) {
	if fingerprint(chained("a", "A", "b")) == fingerprint(chained("a", "A", "")) {
		t.Fatal("via is not part of the fingerprint")
	}
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "a", Tunnels: []api.TunnelSpec{proxy("a", "A"), proxy("b", "B")}}
	via := func() string {
		for _, tn := range applied(t, a, f).Tunnels {
			if tn.ID == "a" {
				return tn.Via
			}
		}
		return "?"
	}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := via(); got != "" {
		t.Fatalf("direct, via = %q", got)
	}
	s.Tunnels[0].Via = "b"
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := via(); got != "b" {
		t.Fatalf("after moving behind b, via = %q: the engine kept the old path", got)
	}
	s.Tunnels[0].Via = ""
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if got := via(); got != "" {
		t.Fatalf("after moving out from behind b, via = %q: the engine kept the chain", got)
	}
}

func TestBadTunnelErrorsNameTheOwnerOfAShadowTLSOutbound(t *testing.T) {
	for in, want := range map[string]string{
		"initialize outbound[t-t12]: boom":      "t12",
		"initialize outbound[stls/t-t12]: boom": "t12",
		"initialize outbound[stls/t-x-stls]: x": "x-stls",
	} {
		if m := badTunnelRE.FindStringSubmatch(in); m == nil || m[1] != want {
			t.Errorf("%q matched %v, want %q", in, m, want)
		}
	}
}

// A failed hop takes the servers that go through it with it, and nothing else: the engine would refuse a config with a missing
// hop for every tunnel, and a server must never fall back to connecting directly.
func TestAServerThatGoesThroughAFailedHopWaitsAndComesBack(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "c", Tunnels: []api.TunnelSpec{chained("a", "A", "b"), proxy("b", "B"), proxy("c", "C")}}
	in := func(cfg config.Config, id string) bool {
		for _, tn := range cfg.Tunnels {
			if tn.ID == id {
				return true
			}
		}
		return false
	}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	cfg := applied(t, a, f)
	if !in(cfg, "a") || !in(cfg, "b") {
		t.Fatalf("a chain loads: %+v", cfg.Tunnels)
	}
	// The hop really fails (say a bootstrap lookup): the server that goes through it waits, and is left out of the engine.
	a.host.markFailed("b", "boom")
	s2 := s
	if err := a.Apply(s2); err != nil {
		t.Fatal(err)
	}
	cfg = applied(t, a, f)
	st := a.Status().Tunnels
	if in(cfg, "a") || in(cfg, "b") || !in(cfg, "c") {
		t.Fatalf("a and b are out, c is in: %+v", cfg.Tunnels)
	}
	if st["b"].State != api.Failed || st["a"].State != api.Failed || !strings.Contains(st["a"].Error, "waiting for B") {
		t.Fatalf("b failed, a waits for it: a=%+v b=%+v", st["a"], st["b"])
	}
	// The hop is retried (the user acted on B only): the server that went through it comes back with no action of its own.
	a.host.retry("b")
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	cfg = applied(t, a, f)
	if !in(cfg, "a") || !in(cfg, "b") {
		t.Fatalf("after the hop is retried both come back: %+v", cfg.Tunnels)
	}
	if st := a.Status().Tunnels; st["a"].State == api.Failed || st["b"].State == api.Failed {
		t.Errorf("neither stays failed: a=%+v b=%+v", st["a"], st["b"])
	}
}

// If the dependent is applied before its hop (the hop comes a moment later, in the same snapshot), it waits and is let in when the
// hop arrives: the order of connect calls and the settle timer decide nothing.
func TestAServerAppliedBeforeItsHopIsLetInWhenTheHopArrives(t *testing.T) {
	a, f := testApp(t)
	a.host.setVPN(true)
	a.host.setSelected("c")
	a.host.connectChain("c", "C", "vless", json.RawMessage(`{"type":"vless","server":"c.example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`), "c", "", "", false, nil)
	a.host.connectChain("a", "A", "vless", json.RawMessage(`{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`), "a", "b", "B", false, nil)
	cfg := applied(t, a, f)
	for _, tn := range cfg.Tunnels {
		if tn.ID == "a" {
			t.Fatal("a was given to the engine before its hop was wanted")
		}
	}
	if a.host.isFailed("a") {
		t.Fatal("waiting for a hop must not be a lasting failure")
	}
	a.host.connectChain("b", "B", "vless", json.RawMessage(`{"type":"vless","server":"b.example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"}`), "b", "", "", false, nil)
	cfg = applied(t, a, f)
	got := map[string]string{}
	for _, tn := range cfg.Tunnels {
		got[tn.ID] = tn.Via
	}
	if got["a"] != "b" || len(got) != 3 {
		t.Errorf("when the hop arrives the server is let in: %v", got)
	}
}

func TestAServerThatGoesThroughAFailedHopFailsWithIt(t *testing.T) {
	a, f := testApp(t)
	bad := chained("b", "B", "")
	bad.Options = json.RawMessage(`{"type":"vless","server":"b.example.com","server_port":443,"uuid":"b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4","detour":"x"}`) // refused by the core
	s := api.Snapshot{VPN: true, Selected: "c", Tunnels: []api.TunnelSpec{chained("a", "A", "b"), bad, proxy("c", "C")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	cfg := applied(t, a, f)
	st := a.Status().Tunnels
	if st["b"].State != api.Failed {
		t.Errorf("b = %+v", st["b"])
	}
	if st["a"].State != api.Failed || !strings.Contains(st["a"].Error, "B") {
		t.Errorf("a goes through b and must fail with it, naming it: %+v", st["a"])
	}
	if st["c"].State == api.Failed {
		t.Errorf("c is unrelated and must not fail: %+v", st["c"])
	}
	for _, tn := range cfg.Tunnels {
		if tn.ID == "a" || tn.ID == "b" {
			t.Errorf("the engine was given %s", tn.ID)
		}
	}
}

// The per-tunnel choice to ignore the server's DNS reaches the engine's config, and changing it is a rebuild of the tunnel (it is
// part of the fingerprint), not a no-op.
func TestNoServerDNSReachesTheEngine(t *testing.T) {
	a, f := testApp(t)
	tn := proxy("c", "C")
	s := api.Snapshot{VPN: true, Selected: "c", Tunnels: []api.TunnelSpec{tn}}
	a.Apply(s)
	if cfg := applied(t, a, f); cfg.Tunnels[0].NoServerDNS {
		t.Fatal("server DNS is the default")
	}
	s.Tunnels[0].NoServerDNS = true
	a.Apply(s)
	if cfg := applied(t, a, f); !cfg.Tunnels[0].NoServerDNS {
		t.Errorf("no_server_dns did not reach the engine: %+v", cfg.Tunnels[0])
	}
	if fingerprint(tn) == fingerprint(s.Tunnels[0]) {
		t.Error("the fingerprint ignores no_server_dns")
	}
}

func TestApplyProxyReachesTheEngineAndIsValidated(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if cfg := applied(t, a, f); cfg.Inbound.Mode == "proxy" {
		t.Fatalf("no proxy asked for, and the engine got %+v", cfg.Inbound)
	}
	s.Proxy = &api.ProxySpec{Port: 7890, User: "u", Pass: "p"}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if in := applied(t, a, f).Inbound; in.Mode != "proxy" || in.Listen != "127.0.0.1" || in.Port != 7890 || in.User != "u" || in.Pass != "p" || in.Stack != "" || in.MTU != 0 {
		t.Fatalf("inbound %+v: want the loopback proxy with its credentials and no tun settings", in)
	}
	s.Proxy = &api.ProxySpec{Port: 7890, LAN: true, User: "u", Pass: "p"}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if in := applied(t, a, f).Inbound; in.Listen != "0.0.0.0" {
		t.Fatalf("a proxy shared with the network listens on every address: %+v", in)
	}
	s.Tun, s.Proxy = &api.TunSpec{Stack: "gvisor"}, &api.ProxySpec{Port: 7890, LAN: true, Tun: true}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if in := applied(t, a, f).Inbound; in.Mode != "tun" || in.Stack != "gvisor" || in.Listen != "0.0.0.0" || in.Port != 7890 {
		t.Fatalf("beside the tun: %+v", in)
	}
	s.Tun = nil
	s.Proxy = nil
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if in := applied(t, a, f).Inbound; in.Mode == "proxy" {
		t.Fatalf("proxy off must bring the tun back: %+v", in)
	}
	for name, mod := range map[string]func(*api.Snapshot){
		"a privileged port":         func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 80} },
		"port 0":                    func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{} },
		"port too big":              func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 70000} },
		"a user with no password":   func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890, User: "u"} },
		"a password with no user":   func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890, Pass: "hunter2xyz"} },
		"a colon in the user name":  func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890, User: "a:b", Pass: "hunter2xyz"} },
		"a control character":       func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890, User: "u\n", Pass: "hunter2xyz"} },
		"a password over 128 bytes": func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890, User: "u", Pass: strings.Repeat("p", 129)} },
		"with the kill switch":      func(s *api.Snapshot) { s.Proxy = &api.ProxySpec{Port: 7890}; s.KillSwitch = true },
	} {
		bad := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
		mod(&bad)
		err := a.Apply(bad)
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if bad.Proxy != nil && bad.Proxy.Pass != "" && strings.Contains(err.Error(), bad.Proxy.Pass) {
			t.Errorf("%s: the error repeats the password: %v", name, err)
		}
	}
}

func TestApplyTLSFragmentReachesTheEngine(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if cfg := applied(t, a, f); cfg.TLSFragment || cfg.TLSRecordFragment {
		t.Fatalf("off by default: %+v", cfg)
	}
	s.TLSFragment, s.TLSRecordFragment = true, true
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if cfg := applied(t, a, f); !cfg.TLSFragment || !cfg.TLSRecordFragment {
		t.Fatalf("the engine did not get them: %+v", cfg)
	}
}

func TestApplyWarpReachesTheEngineAndDropsTheExit(t *testing.T) {
	a, f := testApp(t)
	keys, _ := json.Marshal(warp.Keys{Tunnel: warp.WireGuard, PrivateKey: "QCAtMbFsY0xM0xqWq0dfWlBOvYJxLXmGVkFxXQAAAEA=", PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Reserved: []byte{1, 2, 3}, V4: "172.16.0.2"})
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if applied(t, a, f).Warp != nil {
		t.Fatal("WARP by default")
	}
	a.exit.tunnel, a.exit.res = "t1", &api.ExitStatus{IP: "192.0.2.1", Tunnel: "t1"}
	s.Warp = &api.WarpSpec{Settings: warp.Settings{After: true, Protocol: warp.WireGuard}, Keys: keys}
	for range 2 { // sent again it changes nothing
		if err := a.Apply(s); err != nil {
			t.Fatal(err)
		}
	}
	if w := applied(t, a, f).Warp; w == nil || !w.After || w.Protocol != "wireguard" {
		t.Fatalf("warp = %+v", w)
	}
	if a.exit.status() != nil {
		t.Error("the address from before WARP is still shown")
	}
	s.Warp.Protocol = "h2" // not what the keys are for
	if err := a.Apply(s); err == nil {
		t.Error("accepted")
	}
}

// An engine that can't start with WARP must not cost the servers: switching WARP off brings them back, with nobody asking for a retry.
func TestSwitchingWarpOffRecoversFromAFailedStart(t *testing.T) {
	a, f := testApp(t)
	f.startErr = func(c config.Config) error {
		if c.Warp != nil {
			return errors.New("sing-box did not switch to the mode")
		}
		return nil
	}
	keys, _ := json.Marshal(warp.Keys{Tunnel: warp.WireGuard, PrivateKey: "QCAtMbFsY0xM0xqWq0dfWlBOvYJxLXmGVkFxXQAAAEA=", PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Reserved: []byte{1, 2, 3}, V4: "172.16.0.2"})
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")},
		Warp: &api.WarpSpec{Settings: warp.Settings{After: true, Protocol: warp.WireGuard}, Keys: keys}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	a.host.applyNow()
	if running, _, _, errText := a.host.engineStatus(); running || errText == "" {
		t.Fatalf("running %v, error %q", running, errText)
	}
	s.Warp = nil
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	a.host.applyNow()
	if running, _, _, errText := a.host.engineStatus(); !running || errText != "" {
		t.Errorf("without WARP: running %v, error %q", running, errText)
	}
}
