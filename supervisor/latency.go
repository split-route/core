package supervisor

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The latency of the default tunnel, measured by the service so the app shows the last result whenever it opens: ten requests one
// after another, summed up as the app's card shows them (ping is the median of the answers, jitter the mean difference between
// consecutive answers, loss the share without one; the first three all failing stops the run). A run starts when the connection comes
// up, when the default tunnel changes (the person chose another, or auto select moved), every interval, and when the app asks.

const (
	latencyRuns     = 10
	latencySettle   = 3 * time.Second // after the connection comes up or the tunnel changes, so a burst of changes is one run
	latencyInterval = 10 * time.Minute
)

// latencyHost is what the runner needs of the supervisor; the tests give it a fake.
type latencyHost interface {
	ready() bool
	// defaultTunnel is the tunnel the default route is on now ("" for none).
	defaultTunnel() string
	// measure makes one request (or connect, or ping) through id.
	measure(id string, o api.TestOptions) api.TestResult
}

type latencyCtl struct {
	host latencyHost
	now  func() time.Time

	mu       sync.Mutex
	spec     api.LatencySpec
	result   *api.LatencyStatus
	running  bool
	watched  string    // the tunnel the next run is for
	wasReady bool      // the last tick found the engine running
	dueAt    time.Time // the next run
	manual   bool
}

func newLatencyCtl(h latencyHost) *latencyCtl { return &latencyCtl{host: h, now: time.Now} }

// configure takes the snapshot's measuring options. A change of them measures again soon.
func (c *latencyCtl) configure(s *api.LatencySpec) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var n api.LatencySpec
	if s != nil {
		n = *s
	}
	if n != c.spec {
		c.spec = n
		c.dueAt = c.now().Add(latencySettle)
	}
}

// request asks for a run now.
func (c *latencyCtl) request() {
	c.mu.Lock()
	c.manual = true
	c.mu.Unlock()
}

func (c *latencyCtl) status() *api.LatencyStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.result == nil {
		return nil
	}
	r := *c.result
	r.Running = c.running
	return &r
}

// tick starts a run when one is due. Called by one goroutine, so runs never overlap.
func (c *latencyCtl) tick() {
	c.mu.Lock()
	if !c.host.ready() {
		c.wasReady = false
		c.mu.Unlock()
		return
	}
	now := c.now()
	cur := c.host.defaultTunnel()
	if cur == "" {
		c.mu.Unlock()
		return
	}
	if !c.wasReady || cur != c.watched { // the connection came up, or the default tunnel changed
		c.wasReady, c.watched = true, cur
		c.dueAt = now.Add(latencySettle)
	}
	if c.manual {
		c.manual, c.dueAt = false, now
	}
	if now.Before(c.dueAt) {
		c.mu.Unlock()
		return
	}
	spec := c.spec
	interval := latencyInterval
	if spec.IntervalSec > 0 {
		interval = time.Duration(spec.IntervalSec) * time.Second
	}
	c.running = true
	c.mu.Unlock()

	c.run(cur, spec, interval)
}

func (c *latencyCtl) run(id string, spec api.LatencySpec, interval time.Duration) {
	o := api.TestOptions{Method: spec.Method, URL: spec.URL, TimeoutMS: spec.TimeoutMS}
	var times []int // 0: no answer
	for range latencyRuns {
		r := c.host.measure(id, o)
		ms := 0
		if r.Error == "" && r.MS > 0 {
			ms = r.MS
		}
		times = append(times, ms)
		stop := len(times) == 3 && !slices.ContainsFunc(times, func(t int) bool { return t > 0 })
		c.mu.Lock()
		if c.host.defaultTunnel() != id { // the default moved while it ran: these numbers are another tunnel's
			c.running = false
			c.mu.Unlock()
			return
		}
		sum := summarize(times)
		sum.Tunnel, sum.AtMS = id, c.now().UnixMilli()
		c.result = &sum
		if len(times) == latencyRuns || stop {
			c.running = false
			c.dueAt = c.now().Add(interval)
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

// summarize is the card's numbers for the requests so far (0 is no answer).
func summarize(times []int) api.LatencyStatus {
	var ok []int
	for _, t := range times {
		if t > 0 {
			ok = append(ok, t)
		}
	}
	s := api.LatencyStatus{Sent: len(times), LossPct: 100 * (len(times) - len(ok)) / len(times)}
	if len(ok) == 0 {
		return s
	}
	jitter := 0
	for i := 1; i < len(ok); i++ {
		d := ok[i] - ok[i-1]
		if d < 0 {
			d = -d
		}
		jitter += d
	}
	if len(ok) > 1 {
		s.JitterMS = (2*jitter + (len(ok) - 1)) / (2 * (len(ok) - 1)) // rounded
	}
	sorted := slices.Clone(ok)
	sort.Ints(sorted)
	if len(sorted)%2 == 1 {
		s.PingMS = sorted[len(sorted)/2]
	} else {
		s.PingMS = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2] + 1) / 2
	}
	return s
}

// run ticks until ctx ends.
func (c *latencyCtl) loop(ctx context.Context) {
	t := time.NewTicker(time.Second)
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

// ---- the supervisor's side ----

func (h *host) defaultTunnel() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.selected
}

// latencyMeasurer adapts the supervisor to latencyHost: a request goes through the engine, a TCP connect or a ping to the server
// (probe.go). It does not tell auto select: a ten-request run is not the single measurement auto select ranks by.
type latencyMeasurer struct{ a *Supervisor }

func (m latencyMeasurer) ready() bool           { return m.a.host.ready() }
func (m latencyMeasurer) defaultTunnel() string { return m.a.host.defaultTunnel() }
func (m latencyMeasurer) measure(id string, o api.TestOptions) api.TestResult {
	var res map[string]api.TestResult
	if o.Method == api.TestTCP || o.Method == api.TestICMP {
		res = m.a.probe([]string{id}, o)
	} else {
		res = m.a.host.test([]string{id}, o)
	}
	return res[id]
}
