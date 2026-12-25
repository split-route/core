package supervisor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// Auto select: the service tests the members of the snapshot's AutoSpec, keeps the best few as the active set, and moves the default
// route to the best one. The app owns which servers and which options; the service owns the testing and the switching, so it goes on
// with no app running. The service keeps no list of its own: every snapshot restates the spec, and Selected is only where it starts.
//
// The pass kinds:
//   - full: every member is tested (a few at a time), the active set is kept or refilled from the best of them, and the route moves
//     if the rules say so. At the start, when the spec changes, every interval, after a network change, and when traffic starts again
//     after a long idle time. The current server, the active set and the best of the last run's results are tested first, and
//     decided on, so a large group has a set at once and the rest only improves it.
//   - health: only the current server and the active set, every 30 seconds.
//   - retest: a member of the set a connection failed through is tested again at once. A test is already tried twice by the host
//     (a failure is repeated once), so a miss is a miss: the member has no answer until a test gets one.

const (
	autoTick         = 2 * time.Second
	autoHealthEvery  = 30 * time.Second
	autoRecheck      = 5 * time.Second // after a full pass in which nothing answered, once more
	autoMissesToFail = 2               // misses in a row that make a member dead
	autoIdleAfter    = 10 * time.Minute
	autoNetSettle    = 2 * time.Second
	autoFailGap      = 15 * time.Second // a member tested this lately is not tested again for a failed connection
	autoCacheMaxAge  = 24 * time.Hour

	// The speed strategy downloads this from the best few by delay, one at a time so they don't share the line, for at most
	// autoSpeedLong each, and not again within autoSpeedGap whatever starts a full pass (a phone that changes networks would spend
	// the person's data): at most 48 MB a run.
	autoSpeedURL  = "https://speed.cloudflare.com/__down?bytes=8000000"
	autoSpeedTop  = 5
	autoSpeedLong = 4 * time.Second
	autoSpeedGap  = 10 * time.Minute
)

// autoHost is what the controller needs of the host; the tests give it a fake.
type autoHost interface {
	// ready is whether the engine runs, so servers can be tested and the route moved.
	ready() bool
	// test measures the tunnels, a few at a time.
	test(ids []string, o api.TestOptions) map[string]api.TestResult
	// speed downloads through id and returns kbit/s, 0 when it could not.
	speed(id string) int
	// switchTo makes id the default tunnel without restarting the engine where it can be avoided. It refuses one not wanted.
	switchTo(id string) error
	// setPool shares the default route over p's tunnels, one connection at a time; nil goes back to the one default tunnel.
	setPool(p *config.Pool)
	// carried is the bytes the engine has carried, and false while it does not count (auto select then never sees an idle time).
	carried() (int64, bool)
	// note adds a line to the service's log.
	note(msg string)
}

// eachTester is a host that can hand each result of a test over as it is ready (loggedHost); the tests' fake need not.
type eachTester interface {
	testEach(ids []string, o api.TestOptions, each func(string, api.TestResult)) map[string]api.TestResult
}

type autoCtl struct {
	host autoHost
	now  func() time.Time
	// emit, when set, is given each member's result of auto select's own test as it is ready (the Watch stream). It must not block.
	emit func(id string, r api.TestResult, at time.Time)

	mu         sync.Mutex
	spec       *api.AutoSpec
	opts       autoOpts
	gen        uint64 // changes with the spec: a pass that started under another one drops its result
	current    string
	samples    map[string]autoSample
	active     []string
	passAt     time.Time
	switchedAt time.Time
	recent     []time.Time
	nextFull   time.Time
	nextHealth time.Time
	misses     map[string]int  // misses in a row of each member
	retry      map[string]bool // members to test again soon (a first miss, a failed connection)
	retryAt    time.Time
	cached     map[string]autoSample // what the last run measured: orders the first tests and the first pick, never makes a member alive
	cachePath  string                // "": nothing is kept
	allFail    int                   // full passes in a row in which nothing answered
	failed     chan string
	lastBytes  int64
	lastActive time.Time
	idle       bool
	netSig     func() string // what the network looks like now ("" when it cannot be told); a change starts a full pass
	lastSig    string
	netAt      time.Time
	checking   bool
	none       bool // the last pass found nothing that answers
	from       string
	reason     string
	switchAt   time.Time
	speedAt    time.Time // when the speeds were last measured
	speedOwed  bool      // the last full pass came too soon after that to measure them again
}

var errNotWanted = errors.New("the tunnel is not loaded")

func newAutoCtl(h autoHost) *autoCtl {
	return &autoCtl{
		host: h, now: time.Now, samples: map[string]autoSample{}, misses: map[string]int{}, retry: map[string]bool{},
		cached: map[string]autoSample{}, failed: make(chan string, 32), netSig: networkSignature,
	}
}

// configure takes the snapshot's spec and returns the tunnel the default route belongs on: the one auto select chose, or seed (the
// snapshot's Selected) where it has none yet. A spec that did not change keeps everything, so a repeated snapshot never moves a pick.
// With no spec it forgets all and returns "": the snapshot's own Selected rules.
func (c *autoCtl) configure(spec *api.AutoSpec, seed string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if spec == nil {
		if c.spec != nil {
			// Field by field: the lock is held, and a struct assigned over it would unlock a lock that is gone.
			c.spec, c.opts, c.gen = nil, autoOpts{}, c.gen+1
			c.current, c.samples, c.active = "", map[string]autoSample{}, nil
			c.passAt, c.switchedAt, c.recent, c.nextFull, c.nextHealth = time.Time{}, time.Time{}, nil, time.Time{}, time.Time{}
			c.misses, c.retry = map[string]int{}, map[string]bool{}
			c.none, c.from, c.reason, c.switchAt, c.speedAt = false, "", "", time.Time{}, time.Time{}
			c.pushPoolLocked()
		}
		return ""
	}
	if c.spec != nil && reflect.DeepEqual(*c.spec, *spec) {
		return c.current
	}
	cp := *spec
	cp.Members = slices.Clone(spec.Members)
	c.spec, c.opts = &cp, resolveAuto(cp)
	c.speedAt, c.speedOwed = time.Time{}, false
	c.gen++
	for id := range c.samples {
		if !slices.Contains(c.opts.members, id) {
			delete(c.samples, id)
		}
	}
	for _, m := range []map[string]int{c.misses} {
		for id := range m {
			if !slices.Contains(c.opts.members, id) {
				delete(m, id)
			}
		}
	}
	for id := range c.retry {
		if !slices.Contains(c.opts.members, id) {
			delete(c.retry, id)
		}
	}
	c.loadCacheLocked()
	c.active = slices.DeleteFunc(c.active, func(id string) bool { return !slices.Contains(c.opts.members, id) })
	if !slices.Contains(c.opts.members, c.current) {
		// The fastest of the last run, if it was measured lately; else where the app was; else the first.
		c.current = c.bestCachedLocked()
		if c.current == "" {
			if slices.Contains(c.opts.members, seed) {
				c.current = seed
			} else {
				c.current = c.opts.members[0]
			}
		}
	}
	c.nextFull, c.nextHealth = time.Time{}, time.Time{} // a full pass at the next tick
	c.pushPoolLocked()
	return c.current
}

// memberFailed is told, from the engine's goroutines, that a connection through the default tunnel or a member of the pool failed. It only queues the
// member (never blocks, never takes mu): the next tick tests it.
func (c *autoCtl) memberFailed(id string) {
	select {
	case c.failed <- id:
	default:
	}
}

// watchLocked looks at what can call for a pass or stop passes: connections that failed through a member, a change of the network,
// and an idle connection. The caller holds mu.
func (c *autoCtl) watchLocked(now time.Time, sig string) {
	for drained := false; !drained; {
		select {
		case id := <-c.failed:
			if (id == c.current || slices.Contains(c.active, id)) && now.Sub(c.samples[id].at) >= autoFailGap {
				c.retry[id] = true
				c.retryAt = now
				c.note("auto: a connection failed through %s: testing it again", id)
			}
		default:
			drained = true
		}
	}
	if sig != "" {
		if c.lastSig != "" && sig != c.lastSig {
			c.netAt = now
		}
		c.lastSig = sig
	}
	if !c.netAt.IsZero() && now.Sub(c.netAt) >= autoNetSettle {
		c.netAt = time.Time{}
		c.nextFull = now
		c.allFail = 0
		c.note("auto: the network changed: testing every server")
	}
	if n, ok := c.host.carried(); ok {
		if c.lastActive.IsZero() || n != c.lastBytes {
			c.lastBytes, c.lastActive = n, now
			if c.idle {
				c.idle = false
				c.allFail = 0
				c.nextFull = now // what the set was is as old as the pause
				c.note("auto: traffic again after an idle time: testing every server")
			}
		} else if !c.idle && now.Sub(c.lastActive) >= autoIdleAfter {
			c.idle = true
			c.note("auto: nothing carried for %s: no tests until there is traffic", autoIdleAfter)
		}
	} else {
		c.idle, c.lastActive = false, now
	}
}

// tick runs the pass that is due, if any. The caller is one goroutine, so passes never overlap.
func (c *autoCtl) tick() {
	// The network is looked at before the lock is taken: reading it asks the system, and status() must not wait for that.
	sig := ""
	if c.netSig != nil {
		sig = c.netSig()
	}
	c.mu.Lock()
	if c.spec == nil || !c.host.ready() {
		c.mu.Unlock()
		return
	}
	now := c.now()
	c.watchLocked(now, sig)
	if c.idle {
		c.mu.Unlock()
		return
	}
	full := !now.Before(c.nextFull)
	retry := !full && len(c.retry) > 0 && !now.Before(c.retryAt)
	if !full && !retry && now.Before(c.nextHealth) {
		c.mu.Unlock()
		return
	}
	o, gen, url := c.opts, c.gen, c.opts.url
	var first, rest []string
	switch {
	case full:
		first, rest = c.fullOrderLocked()
		clear(c.retry) // every member is tested anyway
	case retry:
		// The members to test again and, with them, the health pass that is due.
		first = c.healthIDs()
		for _, id := range slices.Sorted(maps.Keys(c.retry)) {
			if !slices.Contains(first, id) {
				first = append(first, id)
			}
		}
		clear(c.retry)
	default:
		first = c.healthIDs()
	}
	c.checking = true
	c.mu.Unlock()

	to := api.TestOptions{URL: url, TimeoutMS: int(o.timeout / time.Millisecond)}
	res := c.runTest(first, to)
	ids := first
	if len(rest) > 0 {
		// A large group: what matters most is decided on at once, the rest only improves it.
		c.partial(gen, first, res)
		more := c.runTest(rest, to)
		ids = rest
		all := maps.Clone(res)
		maps.Copy(all, more)
		res = more
		var jit map[string]int
		if o.strategy == api.AutoGaming {
			jit = c.jitterOf(c.topOf(all, o), all, to)
		}
		if o.strategy == api.AutoSpeed {
			c.partial(gen, rest, more) // a dead server is left before the downloads, which take a while
			c.measureSpeeds(gen, o, all)
			ids = nil
		}
		c.finish(gen, full, ids, res, jit, all)()
		return
	}
	var jit map[string]int
	if full && o.strategy == api.AutoGaming {
		jit = c.jitterOf(c.topOf(res, o), res, to)
	}
	if full && o.strategy == api.AutoSpeed {
		c.partial(gen, ids, res)
		c.measureSpeeds(gen, o, res)
		ids = nil
	}
	c.finish(gen, full, ids, res, jit, res)()
}

// runTest is host.test with each result passed to emit as it is ready.
func (c *autoCtl) runTest(ids []string, to api.TestOptions) map[string]api.TestResult {
	if c.emit == nil {
		return c.host.test(ids, to)
	}
	each := func(id string, r api.TestResult) { c.emit(id, r, c.now()) }
	if h, ok := c.host.(eachTester); ok {
		return h.testEach(ids, to, each)
	}
	res := c.host.test(ids, to)
	for _, id := range ids {
		if r, ok := res[id]; ok {
			each(id, r)
		}
	}
	return res
}

// measureSpeeds downloads through the members of the lowest delay and the current one (it is the one to beat), unless that was done a
// moment ago, and keeps the speeds in the samples. A member that was not measured now has none: an old speed of another hour or
// network would win against fresh ones.
func (c *autoCtl) measureSpeeds(gen uint64, o autoOpts, res map[string]api.TestResult) {
	c.mu.Lock()
	recent := !c.speedAt.IsZero() && c.now().Sub(c.speedAt) < autoSpeedGap
	c.speedOwed = recent
	current := c.current
	c.mu.Unlock()
	o.active = autoSpeedTop
	top := c.topOf(res, o)
	if recent || len(top) == 0 {
		return
	}
	if r := res[current]; r.Error == "" && r.MS > 0 && !slices.Contains(top, current) {
		top = append(top, current)
	}
	speeds := map[string]int{}
	for _, id := range top {
		c.mu.Lock()
		stale := gen != c.gen
		c.mu.Unlock()
		if stale || !c.host.ready() {
			return
		}
		if kbps := c.host.speed(id); kbps > 0 {
			speeds[id] = kbps
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen || c.spec == nil {
		return
	}
	c.speedAt = c.now()
	c.opts.speedless = len(speeds) == 0
	for id, s := range c.samples {
		s.kbps = speeds[id]
		c.samples[id] = s
	}
	if c.opts.speedless {
		c.note("auto: no speed could be measured: choosing by delay")
	}
}

// jitterOf is two more samples of the best few, for their jitter (gaming).
func (c *autoCtl) jitterOf(top []string, res map[string]api.TestResult, to api.TestOptions) map[string]int {
	series := map[string][]int{}
	for _, id := range top {
		series[id] = []int{res[id].MS}
	}
	for range 2 {
		again := c.host.test(top, to)
		for _, id := range top {
			if r := again[id]; r.Error == "" && r.MS > 0 {
				series[id] = append(series[id], r.MS)
			}
		}
	}
	jit := map[string]int{}
	for id, s := range series {
		jit[id] = jitterOf(s)
	}
	return jit
}

// fullOrderLocked is the members of a full pass in two batches: the current server, the active set and the best of the last run
// first, then the others, those that answered last time ahead of those never tested, and those that failed last. Where the whole
// group is as small as the first batch, there is no second one.
func (c *autoCtl) fullOrderLocked() (first, rest []string) {
	seen := map[string]bool{}
	add := func(to *[]string, id string) {
		if id != "" && !seen[id] && slices.Contains(c.opts.members, id) {
			seen[id] = true
			*to = append(*to, id)
		}
	}
	if len(c.opts.members) <= testParallelism { // one batch: nothing to gain from two
		return slices.Clone(c.opts.members), nil
	}
	add(&first, c.current)
	for _, id := range c.active {
		add(&first, id)
	}
	known := c.rankedKnownLocked()
	for _, id := range known {
		if len(first) >= c.opts.active+1 {
			break
		}
		add(&first, id)
	}
	for _, id := range known {
		add(&rest, id)
	}
	var failed []string
	for _, m := range c.opts.members {
		if seen[m] {
			continue
		}
		if c.misses[m] > 0 {
			failed = append(failed, m)
		} else {
			add(&rest, m)
		}
	}
	for _, id := range failed {
		add(&rest, id)
	}
	return first, rest
}

// rankedKnownLocked is the members with an answer, from this run or the last one, fastest first.
func (c *autoCtl) rankedKnownLocked() []string {
	ms := map[string]int{}
	for id, s := range c.cached {
		if s.ms > 0 {
			ms[id] = s.ms
		}
	}
	for id, s := range c.samples {
		if s.ms > 0 {
			ms[id] = s.ms
		} else {
			delete(ms, id)
		}
	}
	var ids []string
	for _, m := range c.opts.members {
		if _, ok := ms[m]; ok {
			ids = append(ids, m)
		}
	}
	slices.SortStableFunc(ids, func(a, b string) int { return ms[a] - ms[b] })
	return ids
}

// bestCachedLocked is the member the last run measured fastest, if it is still a member and was measured lately.
func (c *autoCtl) bestCachedLocked() string {
	best := ""
	for _, m := range c.opts.members {
		if s, ok := c.cached[m]; ok && s.ms > 0 && (best == "" || s.ms < c.cached[best].ms) {
			best = m
		}
	}
	return best
}

// topOf is the members that answered, best first, as many as the active set holds.
func (c *autoCtl) topOf(res map[string]api.TestResult, o autoOpts) []string {
	var ids []string
	for _, m := range o.members {
		if r := res[m]; r.Error == "" && r.MS > 0 {
			ids = append(ids, m)
		}
	}
	slices.SortStableFunc(ids, func(a, b string) int { return res[a].MS - res[b].MS })
	if len(ids) > o.active {
		ids = ids[:o.active]
	}
	return ids
}

// healthIDs is the current server and the active set. The caller holds mu.
func (c *autoCtl) healthIDs() []string {
	ids := slices.Clone(c.active)
	if c.current != "" && !slices.Contains(ids, c.current) {
		ids = append(ids, c.current)
	}
	return ids
}

// notAnAnswer is a result that says nothing about the server: the engine was off, or the server was not loaded.
func notAnAnswer(r api.TestResult) bool {
	return r.Error == "The VPN is off" || r.Error == "Not loaded"
}

// record stores the results of ids. A miss is a miss: the host already tried the test twice, so the member has no answer until a test
// gets one (and a member that answered before is not kept on its last answer). The caller holds mu.
func (c *autoCtl) record(ids []string, res map[string]api.TestResult, at time.Time) {
	for _, id := range ids {
		r, ok := res[id]
		if !ok || !slices.Contains(c.opts.members, id) {
			continue
		}
		if r.Error == "Not loaded" { // failed or waiting for a hop: an old result must not keep it a candidate the host refuses
			delete(c.samples, id)
			delete(c.misses, id)
			continue
		}
		if notAnAnswer(r) {
			continue
		}
		if r.Error == "" && r.MS > 0 {
			c.samples[id] = autoSample{ms: r.MS, jitter: c.samples[id].jitter, kbps: c.samples[id].kbps, at: at}
			delete(c.misses, id)
			continue
		}
		c.misses[id]++
		c.samples[id] = autoSample{at: at}
	}
}

// partial applies the results of the first batch of a full pass: decided on at once, the pass itself still running.
func (c *autoCtl) partial(gen uint64, ids []string, res map[string]api.TestResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen || c.spec == nil {
		return
	}
	now := c.now()
	c.record(ids, res, now)
	c.decideLocked(now)
}

// finish applies the results of a pass (those of ids; all is every result of the pass, for what looks at the whole of it), unless
// the spec changed while it ran.
//
// It returns what is left to do outside the lock: writing the cache file (nil when there is nothing to write).
func (c *autoCtl) finish(gen uint64, full bool, ids []string, res map[string]api.TestResult, jitter map[string]int, all map[string]api.TestResult) (save func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checking = false
	if gen != c.gen || c.spec == nil {
		return func() {}
	}
	now := c.now()
	c.record(ids, res, now)
	for id, j := range jitter {
		s := c.samples[id]
		s.jitter = j
		c.samples[id] = s
	}
	c.nextHealth = now.Add(autoHealthEvery)
	answered := len(c.opts.aliveScores(c.samples))
	if full {
		c.passAt = now
		c.nextFull = now.Add(jittered(c.opts.interval))
		// Nothing answered, with the engine up: once more soon, in case it was a bad moment. The test address is never changed: it is
		// the one every test of the app uses, so what Auto sees is what the person sees.
		unanswered := len(all) > 0
		for _, r := range all {
			if r.Error == "" && r.MS > 0 || notAnAnswer(r) {
				unanswered = false
			}
		}
		if !unanswered {
			c.allFail = 0
		} else if c.allFail++; c.allFail < autoMissesToFail {
			c.nextFull = now.Add(autoRecheck)
		}
		// A pass inside the gap measured no speeds: once more when the gap is over, for the network or the servers it started for.
		if again := c.speedAt.Add(autoSpeedGap); c.speedOwed && again.Before(c.nextFull) {
			c.nextFull = again
		}
	}
	c.decideLocked(now)
	if full && answered > 0 {
		return c.cacheWriterLocked()
	}
	return func() {}
}

// decideLocked works out the active set and moves the route if the rules say so.
func (c *autoCtl) decideLocked(now time.Time) {
	defer c.pushPoolLocked()
	alive := c.opts.aliveScores(c.samples)
	c.none = len(alive) == 0
	before := slices.Clone(c.active)
	c.active = c.opts.keepSet(alive, c.active, c.current)
	if !slices.Equal(before, c.active) {
		c.note("auto: the set is now %v", c.active)
	}
	m := autoDecide(c.opts, autoView{current: c.current, alive: alive, now: now, switchedAt: c.switchedAt, recent: c.recent})
	if m.to == "" || m.to == c.current {
		return
	}
	if err := c.host.switchTo(m.to); err != nil {
		return // not wanted now: the next pass looks again
	}
	c.note("auto: %s -> %s (%s)", c.current, m.to, m.reason)
	c.from, c.reason, c.switchAt = c.current, m.reason, now
	c.current, c.switchedAt = m.to, now
	delete(c.misses, m.to)
	if m.reason == "faster" {
		c.recent = append(slices.DeleteFunc(c.recent, func(t time.Time) bool { return now.Sub(t) >= autoSwitchWindow }), now)
	}
	c.active = c.opts.keepSet(alive, c.active, c.current)
}

// note adds a line to the log.
func (c *autoCtl) note(format string, args ...any) { c.host.note(fmt.Sprintf(format, args...)) }

// pushPoolLocked tells the host which servers share the default route: with a per-connection strategy, the active set (the anchor
// at least), else none. The host ignores a repeat.
func (c *autoCtl) pushPoolLocked() {
	if c.spec == nil || !c.opts.pooled() {
		c.host.setPool(nil)
		return
	}
	members := slices.Clone(c.active)
	if len(members) == 0 && c.current != "" {
		members = []string{c.current}
	}
	if len(members) == 0 {
		c.host.setPool(nil)
		return
	}
	c.host.setPool(&config.Pool{Strategy: c.opts.strategy, Members: members, TTLSec: int(c.opts.stickyTTL / time.Second)})
}

// observe takes the results of a manual connect test of members, made with the address auto select uses: the same measurement, so the
// active set and the pick follow what the person just measured (a miss counts like any other: the first one changes nothing). Other
// methods or addresses measure something else and are ignored.
func (c *autoCtl) observe(ids []string, res map[string]api.TestResult, o api.TestOptions) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spec == nil || c.checking || o.URL != c.spec.URL || !c.host.ready() {
		return
	}
	if o.Method != "" && o.Method != api.TestConnect {
		return
	}
	now := c.now()
	c.record(ids, res, now)
	c.decideLocked(now)
}

// status is what the app shows; nil with no spec.
func (c *autoCtl) status() *api.AutoStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spec == nil {
		return nil
	}
	s := &api.AutoStatus{Current: c.current, Active: slices.Clone(c.active), Results: map[string]int{}, Checking: c.checking, Pooled: c.opts.pooled()}
	if s.Active == nil {
		s.Active = []string{}
	}
	for id, smp := range c.samples {
		s.Results[id] = smp.ms
		if smp.kbps > 0 {
			if s.Speeds == nil {
				s.Speeds = map[string]int{}
			}
			s.Speeds[id] = smp.kbps
		}
	}
	if !c.passAt.IsZero() {
		s.PassAtMS = c.passAt.UnixMilli()
	}
	if c.none {
		s.Note = "none_answered"
	}
	if c.reason != "" {
		s.SwitchFrom, s.SwitchReason, s.SwitchAtMS = c.from, c.reason, c.switchAt.UnixMilli()
	}
	return s
}

// run ticks until ctx ends.
func (c *autoCtl) run(ctx context.Context) {
	t := time.NewTicker(autoTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.tick()
		}
	}
}

// jittered spreads the next full pass by up to a tenth either way, so many devices don't test a provider together.
func jittered(d time.Duration) time.Duration {
	return d + time.Duration((rand.Float64()-0.5)*0.2*float64(d))
}

// ---- the host's side ----

func (h *host) ready() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.vpnOn && h.eng != nil
}

// speedMeter is an engine that can measure a download (core's Instance does).
type speedMeter interface {
	Speed(ctx context.Context, id, link string, long time.Duration) (int, error)
}

// speed downloads through id. The connection and the answer have the test timeout; the VPN turning off ends it.
func (h *host) speed(id string) int {
	h.mu.Lock()
	eng, stop := h.eng, h.testStop
	h.mu.Unlock()
	m, ok := eng.(speedMeter)
	if !ok {
		return 0
	}
	ctx, cancel := context.WithTimeout(stop, h.testTimeout+autoSpeedLong)
	defer cancel()
	kbps, err := m.Speed(ctx, id, autoSpeedURL, autoSpeedLong)
	if err != nil {
		return 0
	}
	return kbps
}

// switchTo moves the default tunnel to id now, with no settle delay. A tunnel that is not wanted is refused.
func (h *host) switchTo(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.wantedIndex(id) < 0 {
		return errNotWanted
	}
	if h.selected == id {
		return nil
	}
	h.selected = id
	h.applyLocked()
	return nil
}
