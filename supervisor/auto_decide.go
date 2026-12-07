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
	autoDefaultInterval = 10 * time.Minute
	autoGamingInterval  = time.Minute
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
}

// pooled is whether the active set shares the default route, one connection at a time.
func (o autoOpts) pooled() bool {
	return o.strategy == api.AutoRoundRobin || o.strategy == api.AutoConsistentHash || o.strategy == api.AutoSticky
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
		if o.strategy == api.AutoGaming {
			o.interval = autoGamingInterval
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
	at     time.Time
}

// score is what a strategy ranks by, lower is better: the delay, plus the jitter weighted for gaming.
func (o autoOpts) score(s autoSample) int {
	if o.strategy == api.AutoGaming {
		return s.ms + o.jitterW*s.jitter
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

// activeSet is the best few members that answered, best first, with the current one always in it (it is the one to beat).
func (o autoOpts) activeSet(alive map[string]int, current string) []string {
	var ranked []string
	for _, m := range o.members {
		if _, ok := alive[m]; ok {
			ranked = append(ranked, m)
		}
	}
	if o.strategy != api.AutoFirstAlive {
		slices.SortStableFunc(ranked, func(a, b string) int { return alive[a] - alive[b] })
	}
	if len(ranked) > o.active {
		ranked = ranked[:o.active]
	}
	if _, ok := alive[current]; ok && current != "" && !slices.Contains(ranked, current) {
		ranked = append(ranked[:len(ranked)-1], current) // a full set loses its worst, never the current
	}
	return ranked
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

// autoDecide says where the route should be. It leaves the current server only when it failed, or, for fastest and gaming, when
// another answers faster by more than the larger of tolMS and tolPct of the current delay, after the minimum stay and within the
// limit on moves. With nothing answering it stays: the route never falls back to nothing.
func autoDecide(o autoOpts, v autoView) autoMove {
	best := o.best(v.alive)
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
	// A pooled strategy keeps its anchor like stable does: the set is what spreads the load, and the anchor only has to be alive.
	if o.strategy == api.AutoStable || o.strategy == api.AutoFirstAlive || o.pooled() || best == v.current {
		return autoMove{}
	}
	threshold := max(o.tolMS, cur*o.tolPct/100)
	if v.alive[best]+threshold >= cur {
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
