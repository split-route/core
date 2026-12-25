package supervisor

import (
	"context"
	"sync"
	"time"

	"github.com/split-route/core/supervisor/api"
)

// The address the internet sees through the default tunnel, looked up by the service so the app shows it the moment it opens. It is
// looked up when the connection comes up and when the default tunnel changes (settled for a few seconds), and again every half hour.
// It is cleared with the tunnel, and never held for a pool, whose connections leave through several servers.

const (
	exitSettle   = 3 * time.Second
	exitRefresh  = 30 * time.Minute
	exitRetry    = 20 * time.Second
	exitRetryMax = 5 * time.Minute
)

type exitHost interface {
	ready() bool
	defaultTunnel() string
	pooled() bool
	lookup() (api.ExitIP, error)
}

type exitCtl struct {
	host exitHost
	now  func() time.Time

	mu     sync.Mutex
	tunnel string // the tunnel the result and the next lookup are for
	res    *api.ExitStatus
	dueAt  time.Time
	fails  int
}

func newExitCtl(h exitHost) *exitCtl { return &exitCtl{host: h, now: time.Now} }

func (c *exitCtl) status() *api.ExitStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.res == nil {
		return nil
	}
	r := *c.res
	return &r
}

// note keeps an answer the app asked for itself, when it is for the tunnel the cache is watching.
func (c *exitCtl) note(tunnel string, e api.ExitIP) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tunnel == "" || tunnel != c.tunnel || e.IP == "" {
		return
	}
	c.res = &api.ExitStatus{IP: e.IP, Country: e.Country, Provider: e.Provider, Tunnel: tunnel, AtMS: c.now().UnixMilli()}
	c.fails, c.dueAt = 0, c.now().Add(exitRefresh)
}

// forget drops the answer, and one being looked up now: WARP was put in the route, or taken out, and the address is another one.
func (c *exitCtl) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tunnel, c.res = "", nil
}

// tick looks the address up when one is due. One goroutine calls it, so lookups never overlap.
func (c *exitCtl) tick() {
	c.mu.Lock()
	now := c.now()
	cur := ""
	if c.host.ready() && !c.host.pooled() {
		cur = c.host.defaultTunnel()
	}
	if cur != c.tunnel { // the connection went off, the tunnel changed, or the route became a pool
		c.tunnel, c.res, c.fails = cur, nil, 0
		c.dueAt = now.Add(exitSettle)
	}
	if cur == "" || now.Before(c.dueAt) {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	e, err := c.host.lookup()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tunnel != cur || !c.host.ready() || c.host.defaultTunnel() != cur { // it moved while the lookup ran: not this tunnel's
		return
	}
	if err != nil || e.IP == "" {
		c.fails++
		c.dueAt = c.now().Add(min(exitRetryMax, exitRetry<<min(c.fails-1, 4)))
		return
	}
	c.res = &api.ExitStatus{IP: e.IP, Country: e.Country, Provider: e.Provider, Tunnel: cur, AtMS: c.now().UnixMilli()}
	c.fails, c.dueAt = 0, c.now().Add(exitRefresh)
}

func (c *exitCtl) loop(ctx context.Context) {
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

// exitMeasurer adapts the supervisor to exitHost.
type exitMeasurer struct{ a *Supervisor }

func (m exitMeasurer) ready() bool           { return m.a.host.ready() }
func (m exitMeasurer) defaultTunnel() string { return m.a.host.defaultTunnel() }
func (m exitMeasurer) pooled() bool {
	s := m.a.auto.status()
	return s != nil && s.Pooled
}
func (m exitMeasurer) lookup() (api.ExitIP, error) { return m.a.lookupExit() }
