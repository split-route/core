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
//   - retest: a member that missed once is tested again after a few seconds, with the health pass that is due; so is a member of
//     the set a connection failed through. A member leaves only on its second miss in a row; until then its last answer stands.

const (
	autoTick         = 2 * time.Second
	autoHealthEvery  = 30 * time.Second
	autoRecheck      = 5 * time.Second // after the first miss of a member
	autoMissesToFail = 2               // misses in a row that make a member dead
	autoIdleAfter    = 10 * time.Minute
	autoNetSettle    = 2 * time.Second
	autoFailGap      = 15 * time.Second // a member tested this lately is not tested again for a failed connection
	autoCacheMaxAge  = 24 * time.Hour
)

// autoFallbackURLs are tried, in order, when a whole full pass finds nothing that answers with the address in use.
var autoFallbackURLs = []string{"http://www.gstatic.com/generate_204", "http://captive.apple.com/hotspot-detect.html"}

// autoHost is what the controller needs of the host; the tests give it a fake.
type autoHost interface {
	// ready is whether the engine runs, so servers can be tested and the route moved.
	ready() bool
	// test measures the tunnels, a few at a time.
	test(ids []string, o api.TestOptions) map[string]api.TestResult
	// switchTo makes id the default tunnel without restarting the engine where it can be avoided. It refuses one not wanted.
	switchTo(id string) error
	// setPool shares the default route over p's tunnels, one connection at a time; nil goes back to the one default tunnel.
	setPool(p *config.Pool)
	// carried is the bytes the engine has carried, and false while it does not count (auto select then never sees an idle time).
	carried() (int64, bool)
	// note adds a line to the service's log.
	note(msg string)
}

type autoCtl struct {
	host autoHost
	now  func() time.Time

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
	urlAlt     int                   // 0: the spec's address; n: autoFallbackURLs[n-1]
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
			c.misses, c.retry, c.urlAlt = map[string]int{}, map[string]bool{}, 0
			c.none, c.from, c.reason, c.switchAt = false, "", "", time.Time{}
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
	c.urlAlt = 0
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

// urlLocked is the address the tests use now: the spec's, or a fallback after a pass in which nothing answered.
func (c *autoCtl) urlLocked() string {
	if c.urlAlt > 0 && c.urlAlt <= len(autoFallbackURLs) {
		return autoFallbackURLs[c.urlAlt-1]
	}
	return c.opts.url
}

// memberFailed is told, from the engine's goroutines, that a connection through a member of the set failed. It only queues the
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
		c.urlAlt, c.allFail = 0, 0 // another network: the spec's address may work there
		c.note("auto: the network changed: testing every server")
	}
	if n, ok := c.host.carried(); ok {
		if c.lastActive.IsZero() || n != c.lastBytes {
			c.lastBytes, c.lastActive = n, now
			if c.idle {
				c.idle = false
				c.urlAlt, c.allFail = 0, 0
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
	o, gen, url := c.opts, c.gen, c.urlLocked()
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
	res := c.host.test(first, to)
	ids := first
	if len(rest) > 0 {
		// A large group: what matters most is decided on at once, the rest only improves it.
		c.partial(gen, first, res)
		more := c.host.test(rest, to)
		ids = rest
		all := maps.Clone(res)
		maps.Copy(all, more)
		res = more
		var jit map[string]int
		if o.strategy == api.AutoGaming {
			jit = c.jitterOf(c.topOf(all, o), all, to)
		}
		c.finish(gen, full, ids, res, jit, all)()
		return
	}
	var jit map[string]int
	if full && o.strategy == api.AutoGaming {
		jit = c.jitterOf(c.topOf(res, o), res, to)
	}
	c.finish(gen, full, ids, res, jit, res)()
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

// missed is a member that failed a test for the first time in a row.
type missed struct {
	id       string
	wasAlive bool
}

// record stores the results of ids. A member that answered before keeps its last answer through its first miss (the test is
// repeated soon, and only a second miss in a row makes it dead), so one timeout never changes the set. The caller holds mu.
func (c *autoCtl) record(ids []string, res map[string]api.TestResult, at time.Time) (first []missed) {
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
		prev := c.samples[id]
		if r.Error == "" && r.MS > 0 {
			c.samples[id] = autoSample{ms: r.MS, jitter: prev.jitter, at: at}
			delete(c.misses, id)
			continue
		}
		c.misses[id]++
		n := c.misses[id]
		if prev.ms > 0 && n < autoMissesToFail {
			first = append(first, missed{id, true})
			continue
		}
		c.samples[id] = autoSample{at: at}
		if n == 1 {
			first = append(first, missed{id, false})
		}
	}
	return first
}

// retryLocked queues the first misses for a second test: those that had an answer, and, with wantAll, the others too (a pass that left
// the set short may only have met a busy moment).
func (c *autoCtl) retryLocked(now time.Time, first []missed, wantAll bool) {
	n := 0
	for _, m := range first {
		if m.wasAlive || wantAll {
			c.retry[m.id] = true
			n++
		}
	}
	if n > 0 {
		c.retryAt = now.Add(autoRecheck)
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
	c.retryLocked(now, c.record(ids, res, now), false)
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
	first := c.record(ids, res, now)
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
		// Nothing answered twice in a row, with the engine up: the address itself may be what is blocked. The next one is tried soon.
		unanswered := len(all) > 0
		for _, r := range all {
			if r.Error == "" && r.MS > 0 || notAnAnswer(r) {
				unanswered = false
			}
		}
		if !unanswered {
			c.allFail = 0
		} else {
			c.allFail++
			switch {
			case c.allFail >= autoMissesToFail && c.urlAlt < len(autoFallbackURLs):
				c.urlAlt, c.allFail = c.urlAlt+1, 0
				c.nextFull = now.Add(autoRecheck)
				c.note("auto: nothing answered: testing with %s", c.urlLocked())
			case c.allFail < autoMissesToFail:
				c.nextFull = now.Add(autoRecheck) // once more, before blaming the address
			}
		}
	}
	c.retryLocked(now, first, full && answered < c.opts.active)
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
	if c.spec == nil || c.checking || (o.URL != c.spec.URL && o.URL != c.urlLocked()) || !c.host.ready() {
		return
	}
	if o.Method != "" && o.Method != api.TestConnect {
		return
	}
	now := c.now()
	c.retryLocked(now, c.record(ids, res, now), false)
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
