package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/rules"
	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// fakeEngine stands in for core.Instance: it records the configs it is given and
// reports whatever status the test sets.
type fakeEngine struct {
	mu          sync.Mutex
	cfgs        []config.Config // Start's config, then each Reload's
	startErr    error
	reloadErr   error
	status      status.Status
	events      chan status.Event
	closed      bool
	stats       status.Stats // what Stats reports, when the config Start or Reload last got asks for it
	answered    []string
	testLinks   map[string]string        // tunnel ID → the address its test requested
	testErrs    map[string]error         // tunnel ID → the error its request fails with
	tests       map[string]time.Duration // tunnel ID → how long its request takes; absent: no answer
	fetched     map[string][]byte        // address → the body Fetch returns
	via         map[string][]byte        // id + " " + address → the body FetchVia returns
	timeoutOnce map[string]bool          // tunnel ID → its first test gets no answer (it waits for its deadline); later ones answer from tests
	testCount   map[string]int
	hang        chan struct{}         // a test with no answer waits on this instead of its context (a deaf dial)
	dialFail    func(string)          // what OnDialFail was given
	carriedN    int64                 // what Carried reports
	names       map[string]netip.Addr // what Lookup answers
}

func (e *fakeEngine) Lookup(_ context.Context, name string) ([]netip.Addr, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if a, ok := e.names[name]; ok {
		return []netip.Addr{a}, nil
	}
	return nil, errors.New("no such name")
}

// FetchVia answers from via, keyed by the tunnel's id, a space and the address.
func (e *fakeEngine) FetchVia(_ context.Context, id, link string, _ int64) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b, ok := e.via[id+" "+link]; ok {
		return b, nil
	}
	return nil, errors.New("no answer")
}

// Threats answers with one request for each list it is asked about.
func (e *fakeEngine) Threats(lists []string) []status.Blocked {
	var out []status.Blocked
	for _, id := range lists {
		out = append(out, status.Blocked{ID: id, List: id})
	}
	return out
}

func (e *fakeEngine) OnDialFail(fn func(string)) { e.mu.Lock(); e.dialFail = fn; e.mu.Unlock() }
func (e *fakeEngine) Carried() (int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.carriedN, e.carriedN > 0
}

func (e *fakeEngine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startErr
}
func (e *fakeEngine) Reload(c config.Config) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfgs = append(e.cfgs, c)
	return true, e.reloadErr
}
func (e *fakeEngine) Status() status.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status
}

// Stats reports what the test set, only while the latest config asks for counting (like the real engine).
func (e *fakeEngine) Stats() (status.Stats, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.cfgs) == 0 || !e.cfgs[len(e.cfgs)-1].Stats {
		return status.Stats{}, false
	}
	return e.stats, true
}
func (e *fakeEngine) Test(ctx context.Context, id, link string) (time.Duration, error) {
	e.mu.Lock()
	if e.testLinks == nil {
		e.testLinks = map[string]string{}
	}
	e.testLinks[id] = link
	if e.testCount == nil {
		e.testCount = map[string]int{}
	}
	e.testCount[id]++
	if e.timeoutOnce[id] && e.testCount[id] == 1 {
		e.mu.Unlock()
		<-ctx.Done()
		return 0, ctx.Err()
	}
	err, hasErr := e.testErrs[id]
	d, hasD := e.tests[id]
	e.mu.Unlock() // not held while waiting: another test must be able to answer
	if hasErr {
		return 0, err
	}
	if hasD {
		return d, nil
	}
	if e.hang != nil {
		<-e.hang
		return 0, errors.New("released")
	}
	<-ctx.Done() // no answer: the host's timeout ends it
	return 0, ctx.Err()
}

// Fetch answers with whatever the test set in fetched (keyed by address), or an error.
func (e *fakeEngine) Fetch(ctx context.Context, link string, max int64) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b, ok := e.fetched[link]; ok {
		return b, nil
	}
	return nil, errors.New("no answer")
}

func (e *fakeEngine) Events() <-chan status.Event { return e.events }
func (e *fakeEngine) AnswerChallenge(id string, r status.ChallengeResponse) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.answered = append(e.answered, id+":"+r.Username)
	return nil
}
func (e *fakeEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		close(e.events)
	}
	return nil
}
func (e *fakeEngine) set(s status.Status) {
	e.mu.Lock()
	e.status = s
	e.mu.Unlock()
}
func (e *fakeEngine) cfgCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.cfgs)
}
func (e *fakeEngine) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}
func (e *fakeEngine) last() config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfgs[len(e.cfgs)-1]
}

type fakes struct {
	mu       sync.Mutex
	engines  []*fakeEngine
	startErr func(config.Config) error // decides, per config, whether Start fails
}

func (f *fakes) factory(c config.Config) (Engine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := &fakeEngine{cfgs: []config.Config{c}, events: make(chan status.Event, 8)}
	if f.startErr != nil {
		e.startErr = f.startErr(c)
	}
	f.engines = append(f.engines, e)
	return e, nil
}
func (f *fakes) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.engines)
}
func (f *fakes) latest() *fakeEngine {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.engines[len(f.engines)-1]
}

// testHost is a host whose apply the test calls itself.
func testHost(t *testing.T) (*host, *fakes) {
	t.Helper()
	f := &fakes{}
	h := newHost("/data/work", f.factory, nil)
	h.settle = time.Hour
	h.vpnOn, h.selected = true, "t1" // the VPN is on and t1 is selected, unless a test says otherwise
	t.Cleanup(h.close)
	return h, f
}

func opts(user, pass string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"type": "openvpn-client", "username": user, "password": pass})
	return b
}

func ids(c config.Config) []string {
	var out []string
	for _, t := range c.Tunnels {
		out = append(out, t.ID)
	}
	return out
}

func TestHostAppliesABurstOnce(t *testing.T) {
	f := &fakes{}
	h := newHost("/data/work", f.factory, nil)
	h.settle = 40 * time.Millisecond
	h.vpnOn, h.selected = true, "t1"
	defer h.close()
	h.connect("t1", "Office", opts("a", "pa"))
	h.connect("t2", "Home", opts("b", "pb"))
	h.setLists([]hostList{{ID: "l-1", Name: "Ads", Action: rules.Block}}, false)
	h.setLists([]hostList{{ID: "l-1", Name: "Ads", Action: rules.Direct}}, false)
	time.Sleep(250 * time.Millisecond)
	if f.count() != 1 {
		t.Fatalf("%d engines for one burst of edits", f.count())
	}
	c := f.latest().last()
	if got := ids(c); len(got) != 2 || got[0] != "t1" || c.Default != "t1" || c.Lists[0].Action != rules.Direct {
		t.Errorf("config = tunnels %v default %q lists %+v", got, c.Default, c.Lists)
	}
	// Later changes reload the running engine instead of making another.
	h.connect("t3", "Lab", opts("c", "pc"))
	time.Sleep(250 * time.Millisecond)
	if f.count() != 1 || f.latest().cfgCount() != 2 || len(f.latest().last().Tunnels) != 3 {
		t.Errorf("engines %d, configs %d", f.count(), f.latest().cfgCount())
	}
}

// The selected tunnel is the engine's default, whatever order tunnels were loaded in.
func TestHostDefaultTunnelIsTheSelectedOne(t *testing.T) {
	h, f := testHost(t)
	h.connect("t2", "Home", opts("b", "pb"))
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	if c := f.latest().last(); c.Default != "t1" {
		t.Errorf("default = %q, want the selected tunnel (t1)", c.Default)
	}
	// Choosing another is a reload of the one engine with a new default, not a new engine.
	h.setSelected("t2")
	h.applyNow()
	if c := f.latest().last(); c.Default != "t2" || f.count() != 1 {
		t.Errorf("after selecting t2: default %q, engines %d", c.Default, f.count())
	}
}

// If the selected tunnel can't be loaded, the engine stops: traffic goes direct,
// never through whichever other tunnel happens to be loaded.
func TestHostStopsWhenTheSelectedTunnelIsNotLoaded(t *testing.T) {
	h, f := testHost(t)
	h.connect("t2", "Home", opts("b", "pb")) // t1 (selected) is waiting for credentials
	h.waitForCredentials("t1", "Office")
	h.applyNow()
	if f.count() != 0 {
		t.Fatal("an engine started with another tunnel as the default")
	}
	if v := h.snapshot("t1"); v.state != api.NeedsAuth {
		t.Errorf("selected tunnel = %+v, want it to show it needs sign-in", v)
	}
	// Credentials arrive: now it starts, with t1 the default.
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	if f.count() != 1 || f.latest().last().Default != "t1" {
		t.Errorf("engines %d", f.count())
	}
	// The selected tunnel fails: the engine stops instead of re-pointing.
	f.latest().set(status.Status{Tunnels: []status.TunnelStatus{{ID: "t1", State: status.StateFailed, Error: "auth failed"}, {ID: "t2", State: status.StateReady}}})
	h.snapshot("t1")
	h.applyNow()
	if !f.latest().isClosed() {
		t.Error("the engine kept running with a failed default tunnel")
	}
	if v := h.snapshot("t1"); v.state != api.Failed {
		t.Errorf("t1 = %+v", v)
	}
}

// Off drops every loaded tunnel and its credentials, and stops the engine.
func TestHostVPNOffStopsAndForgetsCredentials(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("alice", "s3cr3t"))
	h.applyNow()
	h.setVPN(false)
	h.applyNow()
	if !f.latest().isClosed() {
		t.Error("the engine kept running with the VPN off")
	}
	h.mu.Lock()
	n := len(h.wanted)
	h.mu.Unlock()
	if n != 0 {
		t.Errorf("%d tunnels still wanted (their credentials with them)", n)
	}
}

// Off and on again before the engine was told is still a new connection: the old engine ends and the clock starts again.
func TestHostOffAndOnAtOnceIsANewConnection(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	first := f.latest()
	h.setVPN(false)
	h.setVPN(true)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	if !first.isClosed() || f.count() != 2 {
		t.Errorf("closed %v, engines %d: the old connection went on", first.isClosed(), f.count())
	}
	if since := h.connectedSince(); time.Since(since) > time.Second {
		t.Errorf("connected since %v", since)
	}
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	if f.count() != 2 {
		t.Errorf("engines %d: a later change is a reload", f.count())
	}
}

// A tunnel the engine reports failed is final: dropped and its credentials
// cleared at once, so the next reload (any edit) can't retry them.
func TestHostAFailedTunnelIsNotRetried(t *testing.T) {
	h, f := testHost(t)
	h.selected = "t2" // a failed default would stop the engine (see TestHostStopsWhenTheSelectedTunnelIsNotLoaded)
	h.connect("t1", "Office", opts("a", "wrong"))
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{
		{ID: "t1", State: status.StateFailed, Error: "authentication failed"},
		{ID: "t2", State: status.StateConnected},
	}})
	if v := h.snapshot("t1"); v.state != api.Failed || !strings.Contains(v.err, "authentication") {
		t.Errorf("t1 = %+v", v)
	}
	h.mu.Lock()
	for _, w := range h.wanted {
		if w.id == "t1" {
			t.Error("the failed tunnel is still wanted")
		}
	}
	h.mu.Unlock()
	// An unrelated edit reloads: the failed tunnel's credentials are not in it.
	h.setLists([]hostList{{ID: "l-1", Name: "Ads", Action: rules.Block}}, false)
	h.applyNow()
	if c := f.latest().last(); len(c.Tunnels) != 1 || c.Tunnels[0].ID != "t2" || strings.Contains(string(c.Tunnels[0].Options), "wrong") {
		t.Errorf("reload after a failure carried %v", ids(c))
	}
	if h.snapshot("t2").state != api.Connected {
		t.Error("the healthy tunnel was affected")
	}
}

// A start that names a tunnel (a bad CA, say) fails that tunnel only.
func TestHostOneBadTunnelDoesNotStopTheOthers(t *testing.T) {
	h, f := testHost(t)
	f.startErr = func(c config.Config) error {
		for _, tn := range c.Tunnels {
			if tn.ID == "bad" {
				return errors.New("sing-box: post-start endpoint: post-start endpoint/openvpn-client[t-bad]: load TLS configuration: invalid certificate authority bundle")
			}
		}
		return nil
	}
	h.selected = "good"
	h.connect("good", "Good", opts("a", "pa"))
	h.connect("bad", "Bad", opts("b", "pb"))
	h.applyNow()
	if f.count() != 2 || !f.engines[0].isClosed() {
		t.Fatalf("engines %d; the first, failed one must be closed", f.count())
	}
	if got := ids(f.latest().last()); len(got) != 1 || got[0] != "good" {
		t.Errorf("started with %v", got)
	}
	if v := h.snapshot("bad"); v.state != api.Failed || !strings.Contains(v.err, "certificate authority") {
		t.Errorf("bad = %+v", v)
	}
	running, _, _, errText := h.engineStatus()
	if !running || errText != "" {
		t.Errorf("running %v, error %q", running, errText)
	}
}

func TestHostAnEngineThatCannotStartFailsEveryTunnel(t *testing.T) {
	h, f := testHost(t)
	f.startErr = func(config.Config) error { return errors.New("sing-box: configure tun: operation not permitted") }
	h.connect("t1", "Office", opts("a", "pa"))
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	for _, id := range []string{"t1", "t2"} {
		if v := h.snapshot(id); v.state != api.Failed || !strings.Contains(v.err, "not permitted") {
			t.Errorf("%s = %+v", id, v)
		}
	}
	running, _, _, errText := h.engineStatus()
	if running || !strings.Contains(errText, "tun") || h.tunnelsRunning() {
		t.Errorf("running %v, error %q, wanted left %v", running, errText, h.tunnelsRunning())
	}
}

// A reload that fails leaves the engine stopped; it must not be reused.
func TestHostAFailedReloadDiscardsTheEngine(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	e := f.latest()
	e.mu.Lock()
	e.reloadErr = errors.New("sing-box: boom")
	e.mu.Unlock()
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	if !f.engines[0].isClosed() {
		t.Error("the engine whose reload failed was kept")
	}
	if running, _, _, _ := h.engineStatus(); running {
		t.Error("reported running after a failed reload")
	}
}

func TestHostListsNamingAnUnconnectedTunnelAreBlocked(t *testing.T) {
	h, f := testHost(t)
	h.setLists([]hostList{
		{ID: "l-1", Name: "Social", Action: rules.Tunnel, Tunnel: "home"}, // by name, any case
		{ID: "l-2", Name: "Work", Action: rules.Tunnel},                   // the default
	}, false)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	c := f.latest().last()
	if c.Lists[0].Action != rules.Block || c.Lists[0].Tunnel != "" || c.Lists[1].Action != rules.Tunnel || c.Lists[1].Tunnel != "" {
		t.Errorf("lists = %+v", c.Lists)
	}
	if _, _, warns, _ := h.engineStatus(); len(warns) != 1 || !strings.Contains(warns[0], "Social") {
		t.Errorf("warnings = %v", warns)
	}
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	c = f.latest().last()
	if c.Lists[0].Action != rules.Tunnel || c.Lists[0].Tunnel != "t2" {
		t.Errorf("once Home is connected: %+v", c.Lists[0])
	}
	if _, _, warns, _ := h.engineStatus(); len(warns) != 0 {
		t.Errorf("warnings = %v", warns)
	}
}

func TestHostFinalRouteNamingAnUnconnectedTunnelIsBlocked(t *testing.T) {
	h, f := testHost(t)
	h.setFinal(api.FinalSpec{Action: rules.Tunnel, Tunnel: "home"})
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	if got := f.latest().last().Final; got.Action != rules.Block || got.Tunnel != "" {
		t.Errorf("final = %+v", got)
	}
	if _, _, warns, _ := h.engineStatus(); len(warns) != 1 || !strings.Contains(warns[0], "default route") {
		t.Errorf("warnings = %v", warns)
	}
	h.connect("t2", "Home", opts("b", "pb"))
	h.applyNow()
	if got := f.latest().last().Final; got.Action != rules.Tunnel || got.Tunnel != "t2" {
		t.Errorf("once Home is connected: %+v", got)
	}
}

func TestHostStopsWhenTheLastTunnelGoes(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	h.disconnect("t1")
	h.applyNow()
	if !f.latest().isClosed() || h.snapshot("t1").state != api.Disconnected {
		t.Error("the engine kept running with no tunnel wanted")
	}
	if running, connected, _, _ := h.engineStatus(); running || connected != 0 {
		t.Errorf("running %v connected %d", running, connected)
	}
}

func TestHostReportsAConnectedTunnel(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{{ID: "t1", State: status.StateConnected,
		Info: &status.TunnelInfo{Server: "203.0.113.5:1194", IPv4: []string{"10.8.0.2/24"}, Since: time.Unix(1700000000, 0)}}}})
	v := h.snapshot("t1")
	if v.state != api.Connected || v.local != "10.8.0.2" || v.remote != "203.0.113.5" || v.since.IsZero() {
		t.Errorf("view = %+v", v)
	}
	// Dropping to connecting after a connect is a reconnect.
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{{ID: "t1", State: status.StateConnecting}}})
	if v := h.snapshot("t1"); v.state != api.Reconnecting {
		t.Errorf("state = %s", v.state)
	}
	// A challenge shows as needing credentials; the answer reaches the engine.
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{{ID: "t1", State: status.StateNeedsAuth}}})
	if v := h.snapshot("t1"); v.state != api.NeedsAuth || v.need != "auth" {
		t.Errorf("view = %+v", v)
	}
	if err := h.answer("t1", status.ChallengeResponse{Username: "u"}); err != nil || f.latest().answered[0] != "t1:u" {
		t.Errorf("answer: %v %v", err, f.latest().answered)
	}
}

// The log keeps its last lines, each with the time it was logged, not the time it was read from the engine.
func TestHostKeepsItsLastLogLinesWithTheirTimes(t *testing.T) {
	h, _ := testHost(t)
	e := &fakeEngine{events: make(chan status.Event, logLines+1)}
	for i := range logLines + 1 {
		e.events <- status.Event{Kind: status.EventLog, Time: time.UnixMilli(int64(i)), Message: "line"}
	}
	close(e.events)
	h.pump(e)
	got := h.logLines()
	if len(got) != logLines || got[0].At.UnixMilli() != 1 || got[logLines-1].At.UnixMilli() != logLines {
		t.Fatalf("%d lines, from %v to %v", len(got), got[0], got[len(got)-1])
	}
	h.note("auto: x")
	if last := h.logLines()[logLines-1]; last.Text != "auto: x" || time.Since(last.At) > time.Minute {
		t.Fatalf("the note is %+v", last)
	}
}

// Credentials are in the wanted set and in the engine's config, nowhere else.
func TestHostKeepsCredentialsToItself(t *testing.T) {
	h, f := testHost(t)
	h.connect("t1", "Office", opts("alice", "s3cr3t-pass"))
	h.applyNow()
	f.latest().set(status.Status{Running: true, Tunnels: []status.TunnelStatus{{ID: "t1", State: status.StateConnected}}})
	_, _, warns, errText := h.engineStatus()
	out, _ := json.Marshal([]any{h.snapshot("t1"), warns, errText, h.logLines()})
	if strings.Contains(string(out), "s3cr3t-pass") || strings.Contains(string(out), "alice") {
		t.Errorf("credentials in what the API shows: %s", out)
	}
	h.disconnect("t1")
	h.mu.Lock()
	n := len(h.wanted)
	h.mu.Unlock()
	if n != 0 {
		t.Error("credentials kept after disconnect")
	}
}

func TestHostDoesNothingAfterClose(t *testing.T) {
	f := &fakes{}
	h := newHost("/data/work", f.factory, nil)
	h.settle = 10 * time.Millisecond
	h.connect("t1", "Office", opts("a", "pa"))
	h.close()
	time.Sleep(100 * time.Millisecond)
	h.applyNow()
	if f.count() != 0 {
		t.Errorf("%d engines started after close", f.count())
	}
}

func TestHostWaitingForCredentials(t *testing.T) {
	h, f := testHost(t)
	h.waitForCredentials("t1", "Office")
	if v := h.snapshot("t1"); v.state != api.NeedsAuth || v.need != "auth" || !h.isWaiting("t1") {
		t.Errorf("view = %+v", v)
	}
	if h.tunnelsRunning() {
		t.Error("a tunnel waiting for credentials counts as running")
	}
	h.connect("t1", "Office", opts("a", "pa"))
	h.applyNow()
	if h.isWaiting("t1") || f.count() != 1 {
		t.Error("credentials didn't start the tunnel")
	}
}

type fakeSysDNS struct {
	mu    sync.Mutex
	calls []string
}

func (s *fakeSysDNS) note(c string) { s.mu.Lock(); s.calls = append(s.calls, c); s.mu.Unlock() }
func (s *fakeSysDNS) Set(a netip.Addr) error {
	s.note("set " + a.String())
	return nil
}
func (s *fakeSysDNS) Clear()   { s.note("clear") }
func (s *fakeSysDNS) Restore() { s.note("restore") }
func (s *fakeSysDNS) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[len(s.calls)-1]
}

func TestHostPointsTheSystemAtTheTunWhileTheEngineRuns(t *testing.T) {
	h, _ := testHost(t)
	sys := &fakeSysDNS{}
	h.sysDNS = sys
	h.connect("t1", "Office", opts("a", "pa"))
	h.mu.Lock()
	h.applyLocked()
	h.mu.Unlock()
	if sys.last() != "set "+config.TunDNSAddr {
		t.Fatalf("after start: %v", sys.calls)
	}
	// The engine stopping clears it first.
	h.setVPN(false)
	h.mu.Lock()
	h.applyLocked()
	h.mu.Unlock()
	if sys.last() != "clear" {
		t.Fatalf("after stop: %v", sys.calls)
	}
}

func TestHostNeverTouchesTheSystemInProxyMode(t *testing.T) {
	h, _ := testHost(t)
	sys := &fakeSysDNS{}
	h.sysDNS = sys
	h.inbound = config.Inbound{Mode: "proxy", Listen: "127.0.0.1", Port: 1080}
	h.connect("t1", "Office", opts("a", "pa"))
	h.mu.Lock()
	h.applyLocked()
	h.mu.Unlock()
	for _, c := range sys.calls {
		if len(c) >= 3 && c[:3] == "set" {
			t.Fatalf("proxy mode set the system's resolver: %v", sys.calls)
		}
	}
}

// A proxy that can not listen (a port taken) is the proxy's failure: the servers stay, so a new port brings them back without a retry
// of each.
func TestProxyListenFailureKeepsTheTunnels(t *testing.T) {
	h, f := testHost(t)
	f.startErr = func(c config.Config) error {
		if c.Inbound.Mode == "proxy" && c.Inbound.Port == 7890 {
			return errors.New("initialize inbound[0]: listen tcp 127.0.0.1:7890: bind: address already in use")
		}
		return nil
	}
	h.connect("t1", "Office", opts("a", "pa"))
	h.setProxy(&api.ProxySpec{Port: 7890})
	h.applyNow()
	if v := h.snapshot("t1"); v.state == api.Failed {
		t.Fatalf("the server was failed for the proxy's port: %+v", v)
	}
	h.setProxy(&api.ProxySpec{Port: 7891})
	h.applyNow()
	if f.latest().last().Inbound.Port != 7891 || len(f.latest().last().Tunnels) != 1 {
		t.Fatalf("the new port did not bring the server back: %+v", f.latest().last())
	}
}

// Beside the tun, a port that is taken costs the sharing and nothing else, and is tried again only when asked.
func TestSharedProxyListenFailureKeepsTheVPN(t *testing.T) {
	h, f := testHost(t)
	f.startErr = func(c config.Config) error {
		if c.Inbound.Port == 7890 {
			return errors.New("start inbound/mixed[proxy-in]: listen tcp 0.0.0.0:7890: bind: address already in use")
		}
		return nil
	}
	h.connect("t1", "Office", opts("a", "pa"))
	h.setProxy(&api.ProxySpec{Port: 7890, LAN: true, Tun: true})
	h.applyNow()
	if v := h.snapshot("t1"); v.state == api.Failed || f.latest().last().Inbound.Port != 0 {
		t.Fatalf("the VPN did not go on without the proxy: %+v, %+v", v, f.latest().last().Inbound)
	}
	if _, _, _, err := h.engineStatus(); err != "" || !strings.Contains(h.proxyError(), "in use") {
		t.Fatalf("error %q, proxy error %q", err, h.proxyError())
	}
	h.setProxy(&api.ProxySpec{Port: 7891, LAN: true, Tun: true})
	h.applyNow()
	if in := f.latest().last().Inbound; in.Port != 7891 || in.Mode != "tun" || h.proxyError() != "" {
		t.Fatalf("another port: %+v, %q", in, h.proxyError())
	}
}

func TestEngineLogsHideCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"inbound/mixed[proxy-in]: http: authentication failed, username=alice, password=hunter2 and more": "inbound/mixed[proxy-in]: http: authentication failed, username=alice, password=[hidden]",
		"http: authentication failed, Proxy-Authorization=Basic YWxpY2U6aHVudGVyMg==":                     "http: authentication failed, Proxy-Authorization=[hidden]",
		"socks5: authentication failed, username=a, PASSWORD=x":                                           "socks5: authentication failed, username=a, PASSWORD=[hidden]",
		"dial tcp 1.2.3.4:443: i/o timeout":                                                               "dial tcp 1.2.3.4:443: i/o timeout",
	} {
		if got := redactLog(in); got != want {
			t.Errorf("redactLog(%q) = %q, want %q", in, got, want)
		}
	}
}

// Servers just added are still settling: a test asked for now gives them to the engine first, instead of failing as not loaded.
func TestHostTestAppliesWhatIsStillSettling(t *testing.T) {
	f := &fakes{}
	h := newHost("/data/work", f.factory, nil)
	h.settle = time.Hour
	h.vpnOn, h.selected = true, "t1"
	defer h.close()
	h.connect("t1", "Office", opts("a", "pa"))
	h.connect("t2", "Home", opts("b", "pb"))
	h.testCtx(context.Background(), []string{"t2"}, api.TestOptions{TimeoutMS: 1000}, nil)
	if f.count() != 1 || len(f.latest().last().Tunnels) != 2 {
		t.Fatalf("engines %d: the servers were not given to the engine", f.count())
	}
}
