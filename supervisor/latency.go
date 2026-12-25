package supervisor

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// The latency of the default tunnel, measured by the service so the app shows the last result whenever it opens: three requests one
// after another, as many as auto select's jitter sample (ping is the median of the answers, jitter the mean difference between
// consecutive answers, loss the share without one). A run starts when the connection comes
// up, when the default tunnel changes (the person chose another, or auto select moved), every interval, and when the app asks.

const (
	latencyRuns     = 3                   // the samples auto select takes of a member for its jitter
	latencySettle   = 3 * time.Second     // after the connection comes up or the tunnel changes, so a burst of changes is one run
	latencyInterval = autoDefaultInterval // auto select's full pass
	latencyFailGap  = 30 * time.Second    // a tunnel measured this lately is not measured again for a failed connection
	onlineTimeout   = 4 * time.Second
)

// latencyHost is what the runner needs of the supervisor; the tests give it a fake.
type latencyHost interface {
	ready() bool
	// defaultTunnel is the tunnel the default route is on now ("" for none).
	defaultTunnel() string
	// measure makes one request (or connect, or ping) through id.
	measure(id string, o api.TestOptions) api.TestResult
	// online is whether the network itself works, outside every tunnel: with it down, no answer says nothing about the server.
	online(id string) bool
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
	fails    chan string // tunnels a connection failed through
}

func newLatencyCtl(h latencyHost) *latencyCtl {
	return &latencyCtl{host: h, now: time.Now, fails: make(chan string, 8)}
}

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

// failed is told, from the engine's goroutines, that a connection through id failed: it is measured at the next tick. Never blocks.
func (c *latencyCtl) failed(id string) {
	select {
	case c.fails <- id:
	default:
	}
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
	for drained := false; !drained; {
		select {
		case id := <-c.fails:
			if id == cur && (c.result == nil || c.result.Tunnel != id || now.Sub(time.UnixMilli(c.result.AtMS)) >= latencyFailGap) {
				c.dueAt = now
			}
		default:
			drained = true
		}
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
	loaded := true  // false: a request was never made (the engine went down)
	for range latencyRuns {
		r := c.host.measure(id, o)
		ms := 0
		if r.Error == "" && r.MS > 0 {
			ms = r.MS
		}
		times = append(times, ms)
		loaded = loaded && !notAnAnswer(r)
		sum := summarize(times)
		sum.Tunnel = id
		last := len(times) == latencyRuns
		down := last && loaded && sum.PingMS == 0 && c.down(id, o)
		c.mu.Lock()
		if c.host.defaultTunnel() != id { // the default moved while it ran: these numbers are another tunnel's
			c.running = false
			c.mu.Unlock()
			return
		}
		sum.AtMS = c.now().UnixMilli()
		// Until this run knows, what the last one found stands.
		sum.Down = down || !last && sum.PingMS == 0 && c.result != nil && c.result.Tunnel == id && c.result.Down
		c.result = &sum
		if last {
			c.running = false
			c.dueAt = c.now().Add(interval)
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

// down is whether the server of a run that got no answer is the one to blame. A TCP connect or a ping may go unanswered by a server
// that works (UDP only, no echo), so after those a request through the tunnel decides.
func (c *latencyCtl) down(id string, o api.TestOptions) bool {
	if o.Method == api.TestTCP || o.Method == api.TestICMP {
		if r := c.host.measure(id, api.TestOptions{}); r.Error == "" || notAnAnswer(r) {
			return false
		}
	}
	return c.host.online(id)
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
// (probe.go). It does not tell auto select: a three-request run is not the single measurement auto select ranks by.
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

// onlineProbes are addresses that answer on nearly every network, asked for a bare TCP connect: nothing is sent.
var onlineProbes = []config.Endpoint{{Host: "1.1.1.1", Port: 443}, {Host: "8.8.8.8", Port: 443}, {Host: "9.9.9.9", Port: 443}, {Host: "223.5.5.5", Port: 443}}

// online is true once one of them, or the server itself, takes a connection from the physical interface.
func (m latencyMeasurer) online(id string) bool {
	bound, err := m.a.net.PhysicalInterface()
	if err != nil {
		return false
	}
	ask := onlineProbes
	m.a.mu.Lock()
	if ep, ok := m.a.endpoints[id]; ok && !ep.UDP {
		ask = append(slices.Clone(ask), ep)
	}
	m.a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), onlineTimeout)
	defer cancel()
	ok := make(chan bool, len(ask))
	for _, ep := range ask {
		go func() {
			ip, err := resolveServer(ctx, m.a.net, ep.Host, bound)
			if err == nil {
				_, err = tcpConnect(ctx, m.a.net, ip, ep.Port, bound)
			}
			ok <- err == nil
		}()
	}
	for range ask {
		if <-ok {
			return true
		}
	}
	return false
}
