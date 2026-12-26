package supervisor

import (
	"context"
	"net"
	"reflect"
	"sync"
	"time"

	"github.com/split-route/core/config"
	"github.com/split-route/core/supervisor/api"
)

// Whether Cloudflare WARP carries traffic. The engine runs, and the servers answer their tests, with WARP dead: only a connection through it
// tells (WireGuard never fails, it just gets no answer).

const (
	warpCheckAddr    = "1.1.1.1:443" // Cloudflare's own, as an address: a name would be asked through WARP
	warpCheckTimeout = 6 * time.Second
	warpCheckUp      = 20 * time.Second // between checks of a WARP that works
	warpCheckAgain   = 3 * time.Second
	warpCheckDown    = 10 * time.Second
	warpCheckRedial  = 20 * time.Second // between restarts of a WARP that is down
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
	// online is whether the network itself works; reconnect makes WARP connect again.
	online    func() bool
	reconnect func()

	mu       sync.Mutex
	of       *config.Warp // what st is about
	st       api.WarpStatus
	fails    int
	dueAt    time.Time
	redialAt time.Time
}

// status is nil without WARP. One that has not been tried yet is connecting.
func (c *warpCheck) status(wanted *config.Warp) *api.WarpStatus {
	if wanted == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !reflect.DeepEqual(c.of, wanted) {
		return &api.WarpStatus{State: warpConnecting}
	}
	st := c.st
	return &st
}

func (c *warpCheck) tick(ctx context.Context) {
	w := c.current()
	c.mu.Lock()
	if !reflect.DeepEqual(w, c.of) {
		c.of, c.st, c.fails, c.dueAt = w, api.WarpStatus{State: warpConnecting}, 0, time.Time{}
		c.redialAt = time.Time{}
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
	online := blamed || c.online()
	if !reflect.DeepEqual(c.current(), w) { // another one runs now
		return
	}
	c.mu.Lock()
	if err == nil {
		c.st, c.fails, c.dueAt = api.WarpStatus{State: warpUp}, 0, c.now().Add(warpCheckUp)
		c.mu.Unlock()
		return
	}
	// One lost connection says little: the second one in a row does.
	if c.fails++; c.fails < 2 {
		c.dueAt = c.now().Add(warpCheckAgain)
		c.mu.Unlock()
		return
	}
	was := c.st
	c.dueAt = c.now().Add(warpCheckDown)
	switch {
	case blamed:
		c.st = api.WarpStatus{State: warpDown, Error: err.Error()}
	case online:
		c.st = api.WarpStatus{State: warpUnknown, Error: reasonNoAnswer}
	default:
		c.st = api.WarpStatus{State: warpUnknown, Error: reasonNoInternet}
		c.dueAt = c.now().Add(warpCheckAgain) // the internet is back at any moment
	}
	redial := online && (was.Error == reasonNoInternet || !c.now().Before(c.redialAt))
	if redial {
		c.redialAt = c.now().Add(warpCheckRedial)
		c.dueAt = c.now().Add(warpCheckAgain)
	}
	c.mu.Unlock()
	if redial {
		c.reconnect()
	}
}

// kick checks again at the next tick: the network changed.
func (c *warpCheck) kick() {
	c.mu.Lock()
	c.dueAt = time.Time{}
	c.mu.Unlock()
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
		online: func() bool {
			h.mu.Lock()
			id := h.selected
			h.mu.Unlock()
			return latencyMeasurer{a}.online(id)
		},
		reconnect: func() {
			h.mu.Lock()
			r, ok := h.eng.(reconnecter)
			h.mu.Unlock()
			if ok {
				r.ReconnectWarp()
			}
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
