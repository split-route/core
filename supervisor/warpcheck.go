package supervisor

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// Whether Cloudflare WARP carries traffic. The engine runs, and the servers answer their tests, with WARP dead: only a connection through it
// tells (WireGuard never fails, it just gets no answer).

const (
	warpCheckAddr    = "1.1.1.1:443" // Cloudflare's own, as an address: a name would be asked through WARP
	warpCheckTimeout = 10 * time.Second
	warpCheckUp      = time.Minute // between checks of a WARP that works
	warpCheckAgain   = 3 * time.Second
	warpCheckDown    = 10 * time.Second
)

const (
	warpConnecting = "connecting"
	warpUp         = "up"
	warpDown       = "down"
	warpUnknown    = "unknown" // nothing gets through, but it isn't WARP that fails
)

type warpDialer interface {
	DialWarp(ctx context.Context, network, addr string) (net.Conn, error)
}

type warpCheck struct {
	now func() time.Time
	// current is the WARP the engine runs with, nil for none (or while the engine is down).
	current func() *config.Warp
	// try makes a connection through WARP; blame is whether a failure is WARP's own, rather than the server's or the network's.
	try   func(ctx context.Context) error
	blame func(ctx context.Context) bool

	mu    sync.Mutex
	of    *config.Warp // what st is about
	st    api.WarpStatus
	fails int
	dueAt time.Time
}

// status is nil without WARP. One that has not been tried yet is connecting.
func (c *warpCheck) status(wanted *config.Warp) *api.WarpStatus {
	if wanted == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.of != wanted {
		return &api.WarpStatus{State: warpConnecting}
	}
	st := c.st
	return &st
}

func (c *warpCheck) tick(ctx context.Context) {
	w := c.current()
	c.mu.Lock()
	if w != c.of {
		c.of, c.st, c.fails, c.dueAt = w, api.WarpStatus{State: warpConnecting}, 0, time.Time{}
	}
	if w == nil || c.now().Before(c.dueAt) {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	tctx, cancel := context.WithTimeout(ctx, warpCheckTimeout)
	err := c.try(tctx)
	cancel()
	blamed := err == nil || c.blame(ctx)
	if c.current() != w { // another one runs now
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case err == nil:
		c.st, c.fails, c.dueAt = api.WarpStatus{State: warpUp}, 0, c.now().Add(warpCheckUp)
	case !blamed:
		c.st, c.fails, c.dueAt = api.WarpStatus{State: warpUnknown}, 0, c.now().Add(warpCheckDown)
	default:
		// One lost connection says little: the second one in a row does.
		if c.fails++; c.fails < 2 {
			c.dueAt = c.now().Add(warpCheckAgain)
			return
		}
		c.st, c.dueAt = api.WarpStatus{State: warpDown, Error: err.Error()}, c.now().Add(warpCheckDown)
	}
}

func (c *warpCheck) loop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.tick(ctx)
		}
	}
}

// ---- the supervisor's side ----

func newWarpCheck(a *Supervisor) *warpCheck {
	h := a.host
	through := func(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) error {
		conn, err := dial(ctx, "tcp", warpCheckAddr)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	return &warpCheck{
		now: time.Now,
		current: func() *config.Warp {
			h.mu.Lock()
			defer h.mu.Unlock()
			if _, ok := h.eng.(warpDialer); !ok || !h.vpnOn {
				return nil
			}
			return h.warp
		},
		try: func(ctx context.Context) error {
			h.mu.Lock()
			d, ok := h.eng.(warpDialer)
			h.mu.Unlock()
			if !ok {
				return net.ErrClosed
			}
			return through(ctx, d.DialWarp)
		},
		blame: func(ctx context.Context) bool {
			h.mu.Lock()
			d, ok := h.eng.(dialer)
			after, id := h.warp != nil && h.warp.After, h.selected
			h.mu.Unlock()
			if !after { // the first thing on the way out
				return latencyMeasurer{a}.online(id)
			}
			if !ok || id == "" {
				return false
			}
			ctx, cancel := context.WithTimeout(ctx, warpCheckTimeout)
			defer cancel()
			return through(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(ctx, id, network, addr)
			}) == nil
		},
	}
}
