package supervisor

import (
	"slices"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The decisions of auto select, with no engine, clock or goroutine in them: autoDecide says where the default route should be,
// from what the tests measured. The controller (auto.go) measures and moves.

const (
	autoDefaultActive   = 5
	autoDefaultTolMS    = 30
	autoDefaultTolPct   = 20
	autoDefaultMinStay  = 60 * time.Second
	autoDefaultInterval = 5 * time.Minute
	autoGamingInterval  = time.Minute
	autoSpeedInterval   = time.Hour
	autoDefaultJitterW  = 2
	autoDefaultSwitches = 6
	autoSwitchWindow    = 30 * time.Minute
)

// autoOpts is an api.AutoSpec with its defaults filled in.
type autoOpts struct {
	strategy    string
	members     []string
	active      int
	tolMS       int
	tolPct      int
	minStay     time.Duration
	interval    time.Duration
	jitterW     int
	maxSwitches int
	url         string
	timeout     time.Duration // 0: the host's own
	stickyTTL   time.Duration
	speedless   bool // speed: downloads were tried and none worked, so the delay ranks alone until one does
}

// pooled is whether the active set shares the default route, one connection at a time.
func (o autoOpts) pooled() bool {
	return o.strategy == api.AutoRoundRobin || o.strategy == api.AutoSticky
}

func resolveAuto(a api.AutoSpec) autoOpts {
	o := autoOpts{
		strategy: a.Strategy, members: slices.Clone(a.Members), active: a.ActiveCount, tolMS: a.ToleranceMS, tolPct: a.TolerancePct,
		minStay: time.Duration(a.MinStaySec) * time.Second, interval: time.Duration(a.IntervalSec) * time.Second,
		jitterW: a.JitterWeight, maxSwitches: a.MaxSwitches, url: a.URL, timeout: time.Duration(a.TimeoutSec) * time.Second, stickyTTL: time.Duration(a.StickyTTLSec) * time.Second,
	}
	if o.active == 0 {
		o.active = autoDefaultActive
	}
	if o.tolMS == 0 {
		o.tolMS = autoDefaultTolMS
	}
	if o.tolPct == 0 {
		o.tolPct = autoDefaultTolPct
	}
	if o.minStay == 0 {
		o.minStay = autoDefaultMinStay
	}
	if o.interval == 0 {
		o.interval = autoDefaultInterval
		switch o.strategy {
		case api.AutoGaming:
			o.interval = autoGamingInterval
		case api.AutoSpeed:
			o.interval = autoSpeedInterval
		}
	}
	if o.jitterW == 0 {
		o.jitterW = autoDefaultJitterW
	}
	if o.maxSwitches == 0 {
		o.maxSwitches = autoDefaultSwitches
	}
	return o
}

// autoSample is the last measurement of a member: ms is 0 when it failed.
type autoSample struct {
	ms     int
	jitter int
	kbps   int // download speed; 0 when it was not measured
	at     time.Time
}

// speedUnmeasured is the score of a member with no speed: worse than any that has one (1 kbit/s is 80 million).
const speedUnmeasured = 100_000_000

// score is what a strategy ranks by, lower is better: the delay, plus the jitter weighted for gaming. For speed it
// is the time in ms a 10 MB download would take, so the same tolerances apply.
func (o autoOpts) score(s autoSample) int {
	if o.strategy == api.AutoGaming {
		return s.ms + o.jitterW*s.jitter
	}
	if o.strategy == api.AutoSpeed && !o.speedless {
		if s.kbps > 0 {
			return speedUnmeasured * 4 / 5 / s.kbps
		}
		return speedUnmeasured + s.ms
	}
	return s.ms
}

// aliveScores is the score of each member that answered its last test.
func (o autoOpts) aliveScores(samples map[string]autoSample) map[string]int {
	out := map[string]int{}
	for _, m := range o.members {
		if s, ok := samples[m]; ok && s.ms > 0 {
			out[m] = o.score(s)
		}
	}
	return out
}

// best is the member to prefer: the lowest score (the first in the person's order on a tie), or for first_alive the first that answers.
func (o autoOpts) best(alive map[string]int) string {
	best := ""
	for _, m := range o.members {
		sc, ok := alive[m]
		if !ok {
			continue
		}
		if best == "" {
			best = m
			if o.strategy == api.AutoFirstAlive {
				return best
			}
			continue
		}
		if sc < alive[best] {
			best = m
		}
	}
	return best
}

const (
	// A pooled mode spreads over the members within this ratio of the fastest one's delay (the fastest counted as at least the floor):
	// a server several times slower than the best one is kept ready by the other modes, but never given a share of the connections.
	autoAcceptRatio = 2
	autoAcceptFloor = 100
	// A member outside the set takes a slot of a pooled mode only when it is this much faster than the slot's holder: a slot that
	// moves takes the sites on it along.
	autoPooledSwapPct = 50
)

// acceptable is alive with, for a pooled mode, the members that are too slow left out. The fastest always stays.
func (o autoOpts) acceptable(alive map[string]int) map[string]int {
	if !o.pooled() || len(alive) == 0 {
		return alive
	}
	best := -1
	for _, sc := range alive {
		if best < 0 || sc < best {
			best = sc
		}
	}
	limit := autoAcceptRatio * max(best, autoAcceptFloor)
	out := make(map[string]int, len(alive))
	for m, sc := range alive {
		if sc <= limit {
			out[m] = sc
		}
	}
	return out
}

// activeSet is the best few members that answered, best first, with the current one always in it (it is the one to beat).
func (o autoOpts) activeSet(alive map[string]int, current string) []string {
	return o.keepSet(alive, nil, current)
}

// keepSet works out the active set from the one before it (prev): a member keeps its slot while it answers, an empty slot goes to the
// best member outside, and a member outside takes the slot of a live one only when it is faster by more than the tolerance. So the set
// does not reshuffle with every pass's noise, and a pooled mode does not move the sites it has placed. The current server is always
// in (it is the one to beat), and the slots are at most o.active.
func (o autoOpts) keepSet(alive map[string]int, prev []string, current string) []string {
	alive = o.acceptable(alive)
	index := func(m string) int { return slices.Index(o.members, m) }
	// better is the order of preference: by score, or by the person's order for first-alive.
	better := func(a, b string) int {
		if o.strategy == api.AutoFirstAlive {
			return index(a) - index(b)
		}
		if d := alive[a] - alive[b]; d != 0 {
			return d
		}
		return index(a) - index(b)
	}
	var set []string
	for _, m := range prev {
		if _, ok := alive[m]; ok && !slices.Contains(set, m) {
			set = append(set, m)
		}
	}
	var rest []string
	for _, m := range o.members {
		if _, ok := alive[m]; ok && !slices.Contains(set, m) {
			rest = append(rest, m)
		}
	}
	slices.SortStableFunc(rest, better)
	// A smaller set than before (the person lowered the count): the best of what was kept stay.
	if len(set) > o.active {
		slices.SortStableFunc(set, better)
		set = set[:o.active]
	}
	for len(set) < o.active && len(rest) > 0 {
		set, rest = append(set, rest[0]), rest[1:]
	}
	worst := func() int { // the slot to give up: the worst, never the current
		w := -1
		for i, m := range set {
			if m != current && (w < 0 || better(m, set[w]) > 0) {
				w = i
			}
		}
		return w
	}
	if o.strategy != api.AutoFirstAlive {
		pct := o.tolPct
		if o.pooled() {
			pct = autoPooledSwapPct
		}
		for len(rest) > 0 {
			w := worst()
			if w < 0 {
				break
			}
			held := alive[set[w]]
			if alive[rest[0]]+max(o.tolMS, held*pct/100) >= held {
				break
			}
			set[w], rest = rest[0], rest[1:]
		}
	}
	if _, ok := alive[current]; ok && current != "" && !slices.Contains(set, current) {
		if len(set) < o.active {
			set = append(set, current)
		} else if w := worst(); w >= 0 {
			set[w] = current
		}
	}
	slices.SortStableFunc(set, better)
	return set
}

// autoView is what autoDecide looks at.
type autoView struct {
	current    string
	alive      map[string]int // score of each member that answered
	now        time.Time
	switchedAt time.Time   // when the route last moved
	recent     []time.Time // the moves to a faster server in the last half hour (a move for a failure is not counted)
}

// autoMove is a decision: the tunnel to move to (empty: stay) and why (first, faster, failed).
type autoMove struct{ to, reason string }

// autoDecide says where the route should be. It leaves the current server only when it failed, or, for fastest, gaming and speed, when
// another scores better by more than the larger of tolMS and tolPct of the current score, after the minimum stay and within the
// limit on moves. With nothing answering it stays: the route never falls back to nothing.
func autoDecide(o autoOpts, v autoView) autoMove {
	// A pooled mode only prefers members within reach of the fastest (see acceptable), its anchor included.
	alive, anchorFits := v.alive, true
	if o.pooled() {
		alive = o.acceptable(v.alive)
		_, anchorFits = alive[v.current]
	}
	best := o.best(alive)
	if best == "" {
		return autoMove{}
	}
	cur, curAlive := v.alive[v.current]
	if v.current == "" {
		return autoMove{to: best, reason: "first"}
	}
	if !curAlive {
		return autoMove{to: best, reason: "failed"}
	}
	// A pooled strategy keeps its anchor like stable does: the set is what spreads the load, and the anchor only has to be alive and
	// not far behind the fastest.
	if o.strategy == api.AutoStable || o.strategy == api.AutoFirstAlive || (o.pooled() && anchorFits) || best == v.current {
		return autoMove{}
	}
	threshold := max(o.tolMS, cur*o.tolPct/100)
	if alive[best]+threshold >= cur {
		return autoMove{}
	}
	if !v.switchedAt.IsZero() && v.now.Sub(v.switchedAt) < o.minStay {
		return autoMove{}
	}
	n := 0
	for _, t := range v.recent {
		if v.now.Sub(t) < autoSwitchWindow {
			n++
		}
	}
	if n >= o.maxSwitches {
		return autoMove{}
	}
	return autoMove{to: best, reason: "faster"}
}

// jitterOf is the mean difference between successive samples of one member, in ms.
func jitterOf(ms []int) int {
	if len(ms) < 2 {
		return 0
	}
	sum := 0
	for i := 1; i < len(ms); i++ {
		d := ms[i] - ms[i-1]
		if d < 0 {
			d = -d
		}
		sum += d
	}
	return sum / (len(ms) - 1)
}
