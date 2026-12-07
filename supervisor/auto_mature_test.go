package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

func sameSet(got []string, want ...string) bool {
	return slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want)))
}

func TestKeepSetKeepsMembersWhileTheyAnswerAndOnlyReplacesOnAClearGain(t *testing.T) {
	o := resolveAuto(api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b", "c", "d", "e"}, ActiveCount: 2})
	prev := []string{"a", "b"}
	// c is a little faster than a: inside the tolerance, nobody moves.
	if got := o.keepSet(map[string]int{"a": 100, "b": 90, "c": 85, "d": 300, "e": 300}, prev, ""); !sameSet(got, "a", "b") {
		t.Errorf("a close rival took a slot: %v", got)
	}
	// c is far faster than the slower holder: it takes that slot, the other holder stays.
	if got := o.keepSet(map[string]int{"a": 200, "b": 90, "c": 50, "d": 300, "e": 300}, prev, ""); !sameSet(got, "b", "c") {
		t.Errorf("a clearly faster member did not take the slot: %v", got)
	}
	// A holder that stopped answering is replaced by the best outside.
	if got := o.keepSet(map[string]int{"b": 90, "c": 80, "d": 70}, prev, ""); !sameSet(got, "b", "d") {
		t.Errorf("a dead holder: %v", got)
	}
}

func TestPooledSetLeavesOutMembersFarBehindTheFastestButNeverTheFastest(t *testing.T) {
	o := resolveAuto(api.AutoSpec{Strategy: api.AutoSticky, Members: []string{"a", "b", "c", "d"}})
	got := o.keepSet(map[string]int{"a": 40, "b": 90, "c": 199, "d": 260}, nil, "")
	if !sameSet(got, "a", "b", "c") { // the limit is twice max(40, 100) = 200
		t.Errorf("set %v", got)
	}
	if got := o.keepSet(map[string]int{"a": 700}, nil, ""); !sameSet(got, "a") {
		t.Errorf("the only answering member was filtered out: %v", got)
	}
	// Another mode keeps them ready all the same.
	f := resolveAuto(api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b", "c", "d"}})
	if got := f.keepSet(map[string]int{"a": 40, "b": 900}, nil, ""); !sameSet(got, "a", "b") {
		t.Errorf("fastest mode set %v", got)
	}
}

func TestPooledAnchorMovesWhenItFallsFarBehind(t *testing.T) {
	o := resolveAuto(api.AutoSpec{Strategy: api.AutoSticky, Members: []string{"a", "b"}})
	now := time.Unix(1_700_000_000, 0)
	if m := autoDecide(o, autoView{current: "a", alive: map[string]int{"a": 150, "b": 60}, now: now}); m.to != "" {
		t.Errorf("an anchor within reach moved: %+v", m)
	}
	if m := autoDecide(o, autoView{current: "a", alive: map[string]int{"a": 500, "b": 60}, now: now}); m.to != "b" {
		t.Errorf("an anchor far behind stayed: %+v", m)
	}
}

func TestOneMissNeverChangesTheSetEvenFromAManualTest(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoRoundRobin)
	c.tick()
	if len(c.status().Active) != 3 {
		t.Fatalf("active %v", c.status().Active)
	}
	// The person tests b by hand and it times out once.
	c.observe([]string{"b"}, map[string]api.TestResult{"b": {Error: "Timeout"}}, api.TestOptions{Method: api.TestConnect})
	if !sameSet(c.status().Active, "a", "b", "c") || c.status().Results["b"] == 0 {
		t.Fatalf("one failed manual test changed the set: %+v", c.status())
	}
	// Tested again by the controller soon (b answers): the miss is forgotten.
	*clock = clock.Add(autoRecheck)
	c.tick()
	if c.misses["b"] != 0 || !sameSet(c.status().Active, "a", "b", "c") {
		t.Fatalf("misses %v active %v", c.misses, c.status().Active)
	}
	// Two misses in a row, whoever asked, take it out.
	f.set("b", 0)
	c.observe([]string{"b"}, map[string]api.TestResult{"b": {Error: "Timeout"}}, api.TestOptions{Method: api.TestConnect})
	c.observe([]string{"b"}, map[string]api.TestResult{"b": {Error: "Timeout"}}, api.TestOptions{Method: api.TestConnect})
	if sameSet(c.status().Active, "a", "b", "c") || slices.Contains(c.status().Active, "b") {
		t.Fatalf("two misses left it in: %v", c.status().Active)
	}
}

func bigGroup(strategy string, n int) (*autoCtl, *fakeAutoHost, []string) {
	f := &fakeAutoHost{ms: map[string]int{}}
	var members []string
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("m%02d", i)
		members = append(members, id)
		f.ms[id] = 100 + i
	}
	c := newAutoCtl(f)
	c.netSig = nil
	clock := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return clock }
	c.configure(&api.AutoSpec{Strategy: strategy, Members: members}, members[3])
	return c, f, members
}

func TestAFullPassOfALargeGroupTestsTheCurrentAndTheSetFirstAndDecidesOnThem(t *testing.T) {
	c, f, members := bigGroup(api.AutoFastest, 18)
	seen := 0
	f.onTest = func() {
		seen++
		if seen == 2 { // by the time the rest is tested, the first batch has already been decided on
			if len(c.status().Active) == 0 || c.status().Checking != true {
				t.Errorf("no set after the first batch: %+v", c.status())
			}
		}
	}
	c.tick()
	if len(f.tested) != 2 || f.tested[0][0] != members[3] || len(f.tested[0])+len(f.tested[1]) != 18 {
		t.Fatalf("batches %v", f.tested)
	}
	if got := c.status().Active; len(got) != 5 || got[0] != "m00" {
		t.Fatalf("final set %v", got)
	}
}

func TestACachedRunStartsTheFirstPickAndTheFirstTestsButNeverTheSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auto-cache.json")
	c, f, members := bigGroup(api.AutoFastest, 18)
	c.cachePath = path
	f.ms[members[9]] = 20 // the fastest of this run
	c.tick()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no cache written: %v", err)
	}
	// A new run: the pick starts on the cached fastest, and the first batch holds it.
	f2 := &fakeAutoHost{ms: map[string]int{}}
	for id, ms := range f.ms {
		f2.ms[id] = ms
	}
	c2 := newAutoCtl(f2)
	c2.netSig, c2.cachePath = nil, path
	clock := time.Unix(1_700_000_100, 0)
	c2.now = func() time.Time { return clock }
	if got := c2.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: members}, members[3]); got != members[9] {
		t.Fatalf("first pick %q, want %q", got, members[9])
	}
	if len(c2.status().Active) != 0 || len(c2.status().Results) != 0 {
		t.Fatalf("the cache showed as this run's: %+v", c2.status())
	}
	// Stale entries are not read.
	c3 := newAutoCtl(f2)
	c3.netSig, c3.cachePath = nil, path
	c3.now = func() time.Time { return clock.Add(2 * autoCacheMaxAge) }
	if got := c3.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: members}, members[3]); got != members[3] {
		t.Fatalf("an old cache was used: %q", got)
	}
	// A damaged file is no cache.
	os.WriteFile(path, []byte("{nope"), 0o600)
	c4 := newAutoCtl(f2)
	c4.netSig, c4.cachePath = nil, path
	if got := c4.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: members}, members[3]); got != members[3] {
		t.Fatalf("a damaged cache was used: %q", got)
	}
}

func TestAFailedConnectionThroughAMemberTestsItAgainAtOnce(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoRoundRobin)
	c.tick()
	n := len(f.tested)
	*clock = clock.Add(autoFailGap + time.Second) // nothing is due: not the health pass (30 s), not the full one
	c.memberFailed("b")
	c.memberFailed("zzz") // not a member of the set: ignored
	c.tick()
	if len(f.tested) != n+1 || !slices.Contains(f.tested[n], "b") {
		t.Fatalf("tests %v", f.tested[n:])
	}
	// Told again while it was tested a moment ago: not again.
	c.memberFailed("b")
	c.tick()
	if len(f.tested) != n+1 {
		t.Fatalf("tested again at once: %v", f.tested[n:])
	}
}

func TestNoTestsWhileIdleAndAFullPassWhenTrafficReturns(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	f.counting = true
	c.tick()
	n := len(f.tested)
	*clock = clock.Add(autoIdleAfter + time.Minute)
	c.tick() // nothing carried for ten minutes: it goes idle, and the pass that was due is not run
	if len(f.tested) != n || !c.idle {
		t.Fatalf("tests while idle: %v idle %v", f.tested[n:], c.idle)
	}
	*clock = clock.Add(time.Hour)
	c.tick()
	if len(f.tested) != n {
		t.Fatal("tests while idle, an hour on")
	}
	f.bytes = 5 // traffic again
	c.tick()
	if c.idle || len(f.tested) != n+1 || len(f.tested[n]) != 3 {
		t.Fatalf("after traffic: idle %v tests %v", c.idle, f.tested[n:])
	}
	// An engine that does not count bytes never looks idle.
	c2, f2, clock2 := newAutoFixture(api.AutoFastest)
	c2.tick()
	*clock2 = clock2.Add(autoIdleAfter + time.Hour)
	c2.tick()
	if c2.idle || len(f2.tested) < 2 {
		t.Fatalf("idle with no counters: %v", f2.tested)
	}
}

func TestANetworkChangeStartsAFullPassOnceItHasSettled(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	sig := "wifi=10.0.0.2/24"
	c.netSig = func() string { return sig }
	c.tick()
	n := len(f.tested)
	sig = "cell=100.64.3.9/10"
	c.tick() // seen: not yet settled
	if len(f.tested) != n {
		t.Fatalf("tested at once: %v", f.tested[n:])
	}
	*clock = clock.Add(autoNetSettle)
	c.tick()
	if len(f.tested) != n+1 || len(f.tested[n]) != 3 {
		t.Fatalf("tests %v", f.tested[n:])
	}
	// A signature that cannot be read is not a change.
	sig = ""
	*clock = clock.Add(time.Second)
	c.tick()
	if len(f.tested) != n+1 {
		t.Fatalf("tests %v", f.tested[n:])
	}
}

func TestWhenNothingAnswersTheNextAddressIsTriedAndKeptOnceItWorks(t *testing.T) {
	c, f, clock := newAutoFixture(api.AutoFastest)
	spec := c.spec.URL
	f.ms = map[string]int{} // nothing answers
	c.tick()
	if c.urlAlt != 0 { // one pass is not enough to blame the address
		t.Fatalf("alt %d after one pass", c.urlAlt)
	}
	*clock = clock.Add(autoRecheck)
	c.tick()
	if c.urlAlt != 1 || f.lastURL != spec {
		t.Fatalf("alt %d last %q", c.urlAlt, f.lastURL)
	}
	f.ms = map[string]int{"a": 100, "b": 90, "c": 80}
	*clock = clock.Add(autoRecheck)
	c.tick()
	if f.lastURL != autoFallbackURLs[0] || len(c.status().Active) != 3 {
		t.Fatalf("last %q active %v", f.lastURL, c.status().Active)
	}
	// A manual test with either address is taken; one with another is not.
	if c.urlLocked() != autoFallbackURLs[0] {
		t.Fatal("the address that worked was not kept")
	}
	c.configure(&api.AutoSpec{Strategy: api.AutoFastest, Members: []string{"a", "b"}}, "a") // the spec changed
	if c.urlAlt != 0 {
		t.Fatalf("alt %d after a new spec", c.urlAlt)
	}
}

// The engine's hooks reach auto select through the host: a failed connection through a pool member, and the bytes carried.
func TestTheHostWiresTheEnginesHooksToAutoSelect(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta"), proxy("t3", "Gamma")},
		Auto: &api.AutoSpec{Strategy: api.AutoSticky, Members: []string{"t1", "t2", "t3"}}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	e := f.latest()
	if e.poolFail == nil {
		t.Fatal("the engine was not given the failure hook")
	}
	e.poolFail("t2")
	if len(a.auto.failed) != 1 {
		t.Fatalf("the failure did not reach auto select: %d queued", len(a.auto.failed))
	}
	if _, ok := a.host.carried(); ok {
		t.Fatal("carried with nothing carried")
	}
	e.mu.Lock()
	e.carriedN = 42
	e.mu.Unlock()
	if n, ok := a.host.carried(); !ok || n != 42 {
		t.Fatalf("carried %d %v", n, ok)
	}
}
