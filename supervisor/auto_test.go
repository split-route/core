package supervisor

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

func opts4(strategy string) autoOpts {
	return resolveAuto(api.AutoSpec{Strategy: strategy, Members: []string{"a", "b", "c", "d"}})
}

func TestAutoDecide(t *testing.T) {
	now := time.Now()
	long := now.Add(-time.Hour)
	for _, tc := range []struct {
		name    string
		strat   string
		current string
		alive   map[string]int
		since   time.Time
		recent  int
		want    autoMove
	}{
		{"first pick is the best", api.AutoFastest, "", map[string]int{"b": 80, "c": 50}, time.Time{}, 0, autoMove{"c", "first"}},
		{"nothing answers: stay", api.AutoFastest, "a", map[string]int{}, long, 0, autoMove{}},
		{"current failed: best alive at once, even inside the minimum stay", api.AutoFastest, "a", map[string]int{"b": 90, "c": 70}, now, 0, autoMove{"c", "failed"}},
		{"clearly faster", api.AutoFastest, "a", map[string]int{"a": 200, "b": 100}, long, 0, autoMove{"b", "faster"}},
		{"inside the flat tolerance", api.AutoFastest, "a", map[string]int{"a": 100, "b": 75}, long, 0, autoMove{}},
		{"inside the relative tolerance", api.AutoFastest, "a", map[string]int{"a": 300, "b": 245}, long, 0, autoMove{}},
		{"outside the relative tolerance", api.AutoFastest, "a", map[string]int{"a": 300, "b": 200}, long, 0, autoMove{"b", "faster"}},
		{"minimum stay", api.AutoFastest, "a", map[string]int{"a": 300, "b": 50}, now.Add(-10 * time.Second), 0, autoMove{}},
		{"too many moves", api.AutoFastest, "a", map[string]int{"a": 300, "b": 50}, long, autoDefaultSwitches, autoMove{}},
		{"stable stays while it answers", api.AutoStable, "a", map[string]int{"a": 900, "b": 10}, long, 0, autoMove{}},
		{"stable leaves a failure", api.AutoStable, "a", map[string]int{"b": 90, "c": 20}, long, 0, autoMove{"c", "failed"}},
		{"first alive is the first in order", api.AutoFirstAlive, "", map[string]int{"c": 10, "b": 900}, time.Time{}, 0, autoMove{"b", "first"}},
		{"first alive stays while it answers", api.AutoFirstAlive, "c", map[string]int{"a": 10, "c": 900}, long, 0, autoMove{}},
		{"tie goes to the person's order", api.AutoFastest, "", map[string]int{"c": 50, "b": 50}, time.Time{}, 0, autoMove{"b", "first"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var recent []time.Time
			for range tc.recent {
				recent = append(recent, now.Add(-time.Minute))
			}
			got := autoDecide(opts4(tc.strat), autoView{current: tc.current, alive: tc.alive, now: now, switchedAt: tc.since, recent: recent})
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAutoActiveSetKeepsTheCurrentAndIsBounded(t *testing.T) {
	o := resolveAuto(api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b", "c", "d", "e"}, ActiveCount: 2})
	alive := map[string]int{"a": 300, "b": 10, "c": 20, "d": 30, "e": 40}
	if got := o.activeSet(alive, ""); len(got) != 2 || got[0] != "b" || got[1] != "c" {
		t.Errorf("active = %v", got)
	}
	if got := o.activeSet(alive, "a"); len(got) != 2 || got[0] != "b" || got[1] != "a" {
		t.Errorf("with the current: %v", got)
	}
}

func TestGamingScoreCountsJitter(t *testing.T) {
	o := resolveAuto(api.AutoSpec{Strategy: api.AutoGaming, Members: []string{"a", "b"}})
	steady, wobbly := autoSample{ms: 80, jitter: 2}, autoSample{ms: 50, jitter: 40}
	if o.score(wobbly) <= o.score(steady) {
		t.Errorf("a wobbly 50 ms (score %d) should rank under a steady 80 ms (score %d)", o.score(wobbly), o.score(steady))
	}
	if jitterOf([]int{50, 90, 50}) != 40 || jitterOf([]int{50}) != 0 {
		t.Error("jitterOf")
	}
	if resolveAuto(api.AutoSpec{Strategy: api.AutoGaming, Members: []string{"a", "b"}}).interval != time.Minute {
		t.Error("gaming tests every minute")
	}
}

// fakeAutoHost answers tests from a table and records the moves.
type fakeAutoHost struct {
	mu       sync.Mutex
	off      bool
	ms       map[string]int // 0 or absent: fails
	tested   [][]string
	moved    []string
	refuse   bool
	onTest   func()
	lastURL  string
	bytes    int64
	counting bool
	notes    []string
	pool     *config.Pool
	pools    int // how many times the pool changed hands
}

func (f *fakeAutoHost) ready() bool            { f.mu.Lock(); defer f.mu.Unlock(); return !f.off }
func (f *fakeAutoHost) carried() (int64, bool) { return f.bytes, f.counting }

func (f *fakeAutoHost) note(msg string) { f.notes = append(f.notes, msg) }

func (f *fakeAutoHost) test(ids []string, o api.TestOptions) map[string]api.TestResult {
	if f.onTest != nil {
		f.onTest()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tested = append(f.tested, append([]string(nil), ids...))
	f.lastURL = o.URL
	out := map[string]api.TestResult{}
	for _, id := range ids {
		if ms := f.ms[id]; ms > 0 {
			out[id] = api.TestResult{MS: ms}
		} else {
			out[id] = api.TestResult{Error: "Failed: read tcp: connection reset by peer"}
		}
	}
	return out
}
func (f *fakeAutoHost) switchTo(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse {
		return errors.New("not loaded")
	}
	f.moved = append(f.moved, id)
	return nil
}
func (f *fakeAutoHost) setPool(p *config.Pool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !reflect.DeepEqual(f.pool, p) {
		f.pools++
	}
	f.pool = p
}
func (f *fakeAutoHost) set(id string, ms int) { f.mu.Lock(); f.ms[id] = ms; f.mu.Unlock() }

func newAutoFixture(strategy string) (*autoCtl, *fakeAutoHost, *time.Time) {
	f := &fakeAutoHost{ms: map[string]int{"a": 200, "b": 90, "c": 150}}
	c := newAutoCtl(f)
	c.netSig = nil // the machine's own network says nothing here
	clock := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return clock }
	c.configure(&api.AutoSpec{Strategy: strategy, Members: []string{"a", "b", "c"}}, "a")
	return c, f, &clock
}

func TestAutoFullPassMovesToTheFasterServerAndRepeatedSnapshotsDoNotUndoIt(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	c.tick()
	if len(f.moved) != 1 || f.moved[0] != "b" {
		t.Fatalf("moved %v", f.moved)
	}
	st := c.status()
	if st.Current != "b" || st.SwitchFrom != "a" || st.SwitchReason != "faster" || st.Results["a"] != 200 || len(st.Active) == 0 || st.PassAtMS == 0 {
		t.Fatalf("status %+v", st)
	}
	// The app's snapshot still says Selected is "a": the spec is the same, so the pick stays.
	if got := c.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b", "c"}}, "a"); got != "b" {
		t.Errorf("a repeated snapshot moved the pick to %q", got)
	}
}

func TestAutoFirstMissHoldsAndSecondMovesAtOnce(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	f.set("a", 100) // a is fine, b is 90: inside the tolerance, so the route stays on a
	c.tick()
	if len(f.moved) != 0 {
		t.Fatalf("moved %v", f.moved)
	}
	f.set("a", 0)
	*clock = clock.Add(autoHealthEvery)
	c.tick() // first miss: held
	if len(f.moved) != 0 {
		t.Fatalf("the first miss moved the route: %v", f.moved)
	}
	*clock = clock.Add(autoRecheck)
	c.tick() // second miss: moves to the best of the active set
	if len(f.moved) != 1 || f.moved[0] != "b" || c.status().SwitchReason != "failed" {
		t.Fatalf("moved %v, status %+v", f.moved, c.status())
	}
}

func TestAutoNothingAnswersKeepsTheCurrentServer(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	f.ms = map[string]int{}
	c.tick()
	st := c.status()
	if len(f.moved) != 0 || st.Current != "a" || st.Note != "none_answered" {
		t.Fatalf("moved %v, status %+v", f.moved, st)
	}
}

func TestAutoIdlesWhileTheEngineIsOffAndRefusedMovesAreNotRemembered(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	f.off = true
	c.tick()
	if len(f.tested) != 0 {
		t.Fatal("tested with the engine off")
	}
	f.off, f.refuse = false, true
	c.tick()
	if st := c.status(); st.Current != "a" || st.SwitchReason != "" {
		t.Fatalf("a refused move was recorded: %+v", st)
	}
	f.refuse = false
	*clock = clock.Add(autoHealthEvery)
	c.tick()
	if len(f.moved) != 1 {
		t.Fatalf("the next pass did not try again: %v", f.moved)
	}
}

func TestAutoDropsAPassThatStartedUnderAnotherSpec(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	f.onTest = func() { c.configure(&api.AutoSpec{Strategy: api.AutoStable, Members: []string{"a", "b", "c"}}, "a") }
	c.tick()
	if len(f.moved) != 0 {
		t.Fatalf("a stale pass moved the route: %v", f.moved)
	}
}

func TestAutoObserveTakesOnlyTheSameMeasurement(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	res := map[string]api.TestResult{"a": {MS: 300}, "b": {MS: 40}, "c": {MS: 150}}
	c.observe([]string{"a", "b", "c"}, res, api.TestOptions{Method: api.TestTCP})
	c.observe([]string{"a", "b", "c"}, res, api.TestOptions{URL: "https://other.example/x"})
	if len(f.moved) != 0 || len(c.status().Results) != 0 {
		t.Fatal("another method or address was taken as the same measurement")
	}
	c.observe([]string{"a", "b", "c"}, res, api.TestOptions{})
	if len(f.moved) != 1 || f.moved[0] != "b" {
		t.Fatalf("moved %v", f.moved)
	}
	// "The VPN is off" says nothing about a server.
	c.observe([]string{"a"}, map[string]api.TestResult{"a": {Error: "The VPN is off"}}, api.TestOptions{})
	if c.status().Results["a"] != 300 {
		t.Error("an unanswered test replaced a result")
	}
}

func TestAutoGamingMeasuresJitterOfTheBestFew(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoGaming)
	c.tick()
	// One full test plus two more samples of the servers that answered.
	if len(f.tested) != 3 {
		t.Fatalf("%d test calls: %v", len(f.tested), f.tested)
	}
}

func TestAutoSpecRemovedForgetsEverything(t *testing.T) {
	c, _, _ := newAutoFixture(api.AutoFastest)
	c.tick()
	if got := c.configure(nil, "a"); got != "" || c.status() != nil {
		t.Fatal("a snapshot with no spec must leave Selected alone")
	}
}

func TestAutoRaceConfigureWithTicks(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 20 {
				c.tick()
				c.status()
			}
		}()
		go func() {
			defer wg.Done()
			for j := range 20 {
				strat := api.AutoFastest
				if (i+j)%2 == 0 {
					strat = api.AutoStable
				}
				c.configure(&api.AutoSpec{Strategy: strat, Members: []string{"a", "b", "c"}}, "a")
				f.set("b", 50+j)
			}
		}()
	}
	wg.Wait()
}

// Through the real host and a fake engine: the first full test moves the route without a new engine, and a repeated snapshot that
// still names the old server does not undo it.
func TestApplyAutoMovesTheRouteInPlace(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta"), proxy("t3", "Gamma")},
		Auto: &api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"t1", "t2", "t3"}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); c.Default != "t1" {
		t.Fatalf("starts on the seed, got %q", c.Default)
	}
	e := f.latest()
	e.tests = map[string]time.Duration{"t1": 300 * time.Millisecond, "t2": 40 * time.Millisecond}
	e.testErrs = map[string]error{"t3": errors.New("read tcp: connection reset by peer")}
	a.auto.tick()
	st := a.Status().Auto
	if st == nil || st.Current != "t2" || st.Results["t3"] != 0 || st.Results["t2"] != 40 {
		t.Fatalf("status %+v", st)
	}
	if f.count() != 1 || e.last().Default != "t2" {
		t.Fatalf("engines %d, default %q", f.count(), e.last().Default)
	}
	n := e.cfgCount()
	if err := a.Apply(s); err != nil { // Selected is still t1
		t.Fatal(err)
	}
	if e.last().Default != "t2" || e.cfgCount() != n {
		t.Fatalf("a repeated snapshot undid the pick: default %q, %d reloads (was %d)", e.last().Default, e.cfgCount(), n)
	}
	// Without a spec the snapshot's Selected rules again.
	s.Auto = nil
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); c.Default != "t1" {
		t.Fatalf("auto removed, got %q", c.Default)
	}
}

func TestAutoForgetsAMemberTheHostNoLongerLoads(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	c.tick()
	if len(f.moved) != 1 || f.moved[0] != "b" {
		t.Fatalf("moved %v", f.moved)
	}
	c.observe([]string{"b"}, map[string]api.TestResult{"b": {Error: "Not loaded"}}, api.TestOptions{})
	if _, ok := c.status().Results["b"]; ok {
		t.Error("an unloaded member kept its result")
	}
	_ = clock
}

func TestAutoPooledStrategyPushesTheActiveSetAndKeepsItsAnchor(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoRoundRobin)
	c.tick()
	if f.pool == nil || f.pool.Strategy != api.AutoRoundRobin || len(f.pool.Members) != 3 {
		t.Fatalf("pool %+v", f.pool)
	}
	if st := c.status(); !st.Pooled || st.Current != "a" || len(f.moved) != 0 {
		t.Fatalf("status %+v moved %v", st, f.moved) // the anchor is the seed while it answers
	}
	// A rival that is much faster does not move the anchor: the set spreads the load.
	f.set("c", 20)
	*clock = clock.Add(autoDefaultInterval + time.Minute)
	c.tick()
	if c.status().Current != "a" || len(f.moved) != 0 {
		t.Fatalf("anchor moved for a faster rival: %v / %+v", f.moved, c.status())
	}
	// A member that is not the anchor stops answering: it leaves the pool at the second miss, the anchor stays.
	f.set("b", 0)
	*clock = clock.Add(autoDefaultInterval + time.Minute)
	c.tick()
	if len(f.pool.Members) != 3 || len(c.status().Active) != 3 {
		t.Fatalf("one bad pass changed the set: %v", f.pool.Members) // held, and the pass runs again soon
	}
	*clock = clock.Add(autoRecheck)
	c.tick()
	for _, m := range f.pool.Members {
		if m == "b" {
			t.Fatalf("a failed member stayed in the pool: %v", f.pool.Members)
		}
	}
	if c.status().Current != "a" {
		t.Fatalf("the anchor moved: %+v", c.status())
	}
	// The anchor fails: it leaves at once after two misses, and the best of the rest takes its place.
	f.set("a", 0)
	*clock = clock.Add(autoHealthEvery)
	c.tick()
	*clock = clock.Add(autoRecheck)
	c.tick()
	if st := c.status(); st.Current != "c" || st.SwitchReason != "failed" {
		t.Fatalf("status %+v", st)
	}
	for _, m := range f.pool.Members {
		if m == "a" || m == "b" {
			t.Fatalf("pool %v", f.pool.Members)
		}
	}
}

func TestAutoPooledSpecRemovedOrSwitchedToSingleReleasesThePool(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoSticky)
	c.tick()
	if f.pool == nil {
		t.Fatal("no pool")
	}
	c.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b", "c"}}, "a")
	if f.pool != nil {
		t.Fatalf("a single-server strategy left a pool: %+v", f.pool)
	}
	c2, f2, _ := newAutoFixture(api.AutoSticky)
	c2.tick()
	c2.configure(nil, "a")
	if f2.pool != nil {
		t.Fatalf("removing the spec left a pool: %+v", f2.pool)
	}
}

func TestAutoNonPooledNeverTouchesThePool(t *testing.T) {
	c, f, _ := newAutoFixture(api.AutoFastest)
	c.tick()
	if f.pool != nil || f.pools != 0 {
		t.Fatalf("pool %+v changed %d times", f.pool, f.pools)
	}
}

// A per-connection strategy reaches the engine's config as a pool of the active set, and leaving it takes the pool away again.
func TestApplyAutoPooledSendsThePoolToTheEngine(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta"), proxy("t3", "Gamma")},
		Auto: &api.AutoSpec{Strategy: api.AutoSticky, Members: []string{"t1", "t2", "t3"}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	e := f.latest()
	e.tests = map[string]time.Duration{"t1": 300 * time.Millisecond, "t2": 40 * time.Millisecond, "t3": 90 * time.Millisecond}
	a.auto.tick()
	c := applied(t, a, f)
	// t1 (300 ms) is more than twice the fastest (40 ms, counted as 100): it is left out of the pool, and the anchor moves to the best.
	if c.Pool == nil || len(c.Pool.Members) != 2 || c.Pool.Strategy != api.AutoSticky || c.Default != "t2" {
		t.Fatalf("config %+v pool %+v", c, c.Pool)
	}
	if !a.Status().Auto.Pooled {
		t.Fatal("status does not say pooled")
	}
	s.Auto = nil
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	if c := applied(t, a, f); c.Pool != nil {
		t.Fatalf("pool stayed: %+v", c.Pool)
	}
	_ = e
}

func TestAutoShortFullPassTestsTheFailuresOnceMoreAndKeepsWhatAnswers(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoRoundRobin)
	f.set("b", 0) // a timeout in a busy moment: b answers again at the retest
	var seen int
	f.onTest = func() {
		seen++
		if seen == 2 {
			f.set("b", 90)
		}
	}
	c.tick()
	if got := len(c.status().Active); got != 2 {
		t.Fatalf("after the first pass: %v", c.status().Active)
	}
	*clock = clock.Add(autoRecheck)
	c.tick()
	if got := len(c.status().Active); got != 3 {
		t.Fatalf("the retest did not bring b back: %v", c.status().Active)
	}
}
