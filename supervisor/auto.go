package supervisor

import (
	"context"
	"errors"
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
//   - full: every member is tested (a few at a time), the active set is the best of them, and the route moves if the rules say so.
//     At the start, when the spec changes, and every interval.
//   - health: only the current server and the active set, every 30 seconds. A current server that misses twice in a row is treated
//     as failed, and the route moves to the best of the active set at once.

const (
	autoTick         = 2 * time.Second
	autoHealthEvery  = 30 * time.Second
	autoRecheck      = 5 * time.Second // after the first miss of the current server
	autoMissesToFail = 2
)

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
	misses     int
	checking   bool
	none       bool // the last pass found nothing that answers
	from       string
	reason     string
	switchAt   time.Time
}

var errNotWanted = errors.New("the tunnel is not loaded")

func newAutoCtl(h autoHost) *autoCtl {
	return &autoCtl{host: h, now: time.Now, samples: map[string]autoSample{}}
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
			c.misses, c.none, c.from, c.reason, c.switchAt = 0, false, "", "", time.Time{}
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
	c.active = slices.DeleteFunc(c.active, func(id string) bool { return !slices.Contains(c.opts.members, id) })
	if !slices.Contains(c.opts.members, c.current) {
		c.current = ""
		if slices.Contains(c.opts.members, seed) {
			c.current = seed
		} else {
			c.current = c.opts.members[0]
		}
	}
	c.misses = 0
	c.nextFull, c.nextHealth = time.Time{}, time.Time{} // a full pass at the next tick
	c.pushPoolLocked()
	return c.current
}

// tick runs the pass that is due, if any. The caller is one goroutine, so passes never overlap.
func (c *autoCtl) tick() {
	c.mu.Lock()
	if c.spec == nil || !c.host.ready() {
		c.mu.Unlock()
		return
	}
	now := c.now()
	full := !now.Before(c.nextFull)
	if !full && now.Before(c.nextHealth) {
		c.mu.Unlock()
		return
	}
	o, gen := c.opts, c.gen
	ids := slices.Clone(o.members)
	if !full {
		ids = c.healthIDs()
	}
	c.checking = true
	c.mu.Unlock()

	to := api.TestOptions{URL: o.url, TimeoutMS: int(o.timeout / time.Millisecond)}
	res := c.host.test(ids, to)
	var jit map[string]int // gaming: two more samples of the best few, for their jitter
	if full && o.strategy == api.AutoGaming {
		top := c.topOf(res, o)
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
		jit = map[string]int{}
		for id, ms := range series {
			jit[id] = jitterOf(ms)
		}
	}
	c.finish(gen, full, ids, res, jit)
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

// record stores the results of ids. The caller holds mu.
func (c *autoCtl) record(ids []string, res map[string]api.TestResult, at time.Time) {
	for _, id := range ids {
		r, ok := res[id]
		if !ok || !slices.Contains(c.opts.members, id) {
			continue
		}
		if r.Error == "Not loaded" { // failed or waiting for a hop: an old result must not keep it a candidate the host refuses
			delete(c.samples, id)
			continue
		}
		if notAnAnswer(r) {
			continue
		}
		s := c.samples[id]
		if r.Error == "" && r.MS > 0 {
			c.samples[id] = autoSample{ms: r.MS, jitter: s.jitter, at: at}
		} else {
			c.samples[id] = autoSample{at: at}
		}
	}
}

// finish applies the results of a pass, unless the spec changed while it ran.
func (c *autoCtl) finish(gen uint64, full bool, ids []string, res map[string]api.TestResult, jitter map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checking = false
	if gen != c.gen || c.spec == nil {
		return
	}
	now := c.now()
	firstPass := c.passAt.IsZero()
	c.record(ids, res, now)
	for id, j := range jitter {
		s := c.samples[id]
		s.jitter = j
		c.samples[id] = s
	}
	c.nextHealth = now.Add(autoHealthEvery)
	if full {
		c.passAt = now
		c.nextFull = now.Add(jittered(c.opts.interval))
	}
	// The current server missing a test is not a failure yet: it is looked at again soon, and leaves on the second miss in a row. A
	// seed that never answered (the first pass) has nothing to hold for.
	hold := false
	if r, tested := res[c.current]; tested && slices.Contains(ids, c.current) && !notAnAnswer(r) {
		if r.Error == "" && r.MS > 0 {
			c.misses = 0
		} else {
			c.misses++
			if c.misses < autoMissesToFail && !firstPass {
				hold = true
				c.nextHealth = now.Add(autoRecheck)
			}
		}
	}
	c.decideLocked(now, hold)
}

// decideLocked works out the active set and moves the route if the rules say so. With hold the current server keeps its place for
// now (its first miss): the active set is worked out without it and nothing moves.
func (c *autoCtl) decideLocked(now time.Time, hold bool) {
	defer c.pushPoolLocked()
	alive := c.opts.aliveScores(c.samples)
	if hold {
		delete(alive, c.current)
		c.active = c.opts.activeSet(alive, "")
		return
	}
	c.none = len(alive) == 0
	c.active = c.opts.activeSet(alive, c.current)
	m := autoDecide(c.opts, autoView{current: c.current, alive: alive, now: now, switchedAt: c.switchedAt, recent: c.recent})
	if m.to == "" || m.to == c.current {
		return
	}
	if err := c.host.switchTo(m.to); err != nil {
		return // not wanted now: the next pass looks again
	}
	c.from, c.reason, c.switchAt = c.current, m.reason, now
	c.current, c.switchedAt = m.to, now
	c.misses = 0
	if m.reason == "faster" {
		c.recent = append(slices.DeleteFunc(c.recent, func(t time.Time) bool { return now.Sub(t) >= autoSwitchWindow }), now)
	}
	c.active = c.opts.activeSet(alive, c.current)
}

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
// active set and the pick follow what the person just measured. Other methods or addresses measure something else and are ignored.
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
	c.decideLocked(now, false)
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
