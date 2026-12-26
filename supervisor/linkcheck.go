package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// Whether the default tunnel still carries traffic, for the protocols that are a real connection: the ones with a session (OpenVPN,
// OpenConnect, SSTP, IKEv2), WireGuard, and WARP as a server. A session notices a server that is gone only when its own timeout ends (two
// minutes with many OpenVPN servers, never with some), and WireGuard says nothing at all. The proxies are left out: each of their
// connections stands alone.
//
// A finished handshake proves a session's server, so a session that connects is up at once; WireGuard is up once something got through.
// What was up is down after two failures in a row. It is then made to connect again, and waits without trying while there is no internet:
// a session's own retries grow a minute apart, and it would still be waiting when the internet is back.

const (
	linkUp       = 20 * time.Second // between checks of a link that works
	linkTimeout  = 5 * time.Second
	linkAgain    = time.Second      // after the first failure
	linkKickGap  = 5 * time.Second  // a link checked this lately is not checked again for a failed connection
	linkSlow     = 15 * time.Second // a session that connects for longer than this is said not to answer
	linkRestart  = 20 * time.Second // between restarts: a server's next address is tried after this, not after the session's own minute
	linkRestarts = 3                // of a session that does not connect; a slow server then gets the session's own time
)

// The reasons in a tunnel's error while it reconnects; the app words them.
const (
	reasonNoAnswer   = "no_answer"
	reasonNoInternet = "no_internet"
)

// linkProbes are asked for a TCP connection through the tunnel; one answer, even a refusal, proves it.
var linkProbes = []string{"1.1.1.1:443", "8.8.8.8:443"}

// linkTarget is the tunnel to watch.
type linkTarget struct {
	key     string // changes when it is another connection
	id      string
	session bool // it has a state of its own
	up      bool // that state is connected; always true without a session
}

type linkHost interface {
	linkTarget() (linkTarget, bool)
	probe(ctx context.Context, id string) error
	online(id string) bool
	network() int // the index of the network in use, 0 for none
	reconnect(id string)
	pause(id string, paused bool)
	lost(id string) // told once when the server stops answering
}

type linkCheck struct {
	host linkHost
	now  func() time.Time
	// moved is told that the network changed, so what else is checked is checked again.
	moved func()

	mu       sync.Mutex
	of       linkTarget
	proven   bool   // something got through since the session connected
	waiting  bool   // WireGuard that nothing got through yet
	reason   string // why it is down; "" while it is not
	fails    int
	restarts int
	paused   bool
	since    time.Time // when the session began to connect
	checked  time.Time
	restart  time.Time // the last one
	dueAt    time.Time
	net      int
	kicks    chan string
}

func newLinkCheck(h linkHost) *linkCheck {
	return &linkCheck{host: h, now: time.Now, moved: func() {}, kicks: make(chan string, 8)}
}

// failed is told, from the engine's goroutines, that a connection through id failed. Never blocks.
func (c *linkCheck) failed(id string) {
	select {
	case c.kicks <- id:
	default:
	}
}

// apply puts what was found into the statuses of the tunnels.
func (c *linkCheck) apply(ts map[string]api.TunnelStatus) {
	t, ok := c.host.linkTarget()
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, there := ts[t.id]
	if !there || s.State != api.Connected && s.State != api.Ready && s.State != api.Connecting && s.State != api.Reconnecting {
		return
	}
	if t.key != c.of.key { // not looked at yet
		if !t.session {
			s.State = api.Connecting
			ts[t.id] = s
		}
		return
	}
	switch {
	case c.reason != "":
		if s.State != api.Connecting {
			s.State = api.Reconnecting
		}
		s.Error = c.reason
	case c.waiting:
		s.State = api.Connecting
	default:
		return
	}
	ts[t.id] = s
}

func (c *linkCheck) tick(ctx context.Context) {
	t, ok := c.host.linkTarget()
	now := c.now()
	kicked := false
	for drained := false; !drained; {
		select {
		case id := <-c.kicks:
			kicked = kicked || id == t.id
		default:
			drained = true
		}
	}
	index := c.host.network()
	c.mu.Lock()
	if left := c.of.id; c.paused && (!ok || t.key != c.of.key) { // never leave one paused that nothing watches
		c.paused = false
		c.mu.Unlock()
		c.host.pause(left, false)
		c.mu.Lock()
	}
	moved := index != c.net
	c.net = index
	if !ok {
		c.of = linkTarget{}
		c.mu.Unlock()
		if moved {
			c.moved()
		}
		return
	}
	switch {
	case t.key != c.of.key:
		c.proven, c.waiting, c.reason, c.fails, c.restarts, c.paused = false, !t.session, "", 0, 0, false
		c.since, c.checked, c.restart, c.dueAt = now, time.Time{}, time.Time{}, now
	case t.session && t.up && !c.of.up: // its handshake proved the server
		c.proven, c.reason, c.fails, c.restarts, c.dueAt = false, "", 0, 0, now
	case t.session && !t.up && c.of.up:
		c.since, c.dueAt = now, now.Add(linkSlow)
		if c.reason != "" { // it reconnects because of what was found
			c.dueAt = now.Add(2 * time.Second)
		}
	}
	c.of = t
	if moved {
		c.dueAt = now
	} else if soon := c.checked.Add(linkKickGap); kicked && soon.Before(c.dueAt) {
		c.dueAt = soon
	}
	due := !now.Before(c.dueAt)
	c.mu.Unlock()
	if moved {
		c.moved()
	}
	if !due {
		return
	}
	if t.up {
		c.check(ctx, t)
	} else {
		c.wait(t)
	}
}

// same is whether t is still what is watched. The caller holds mu.
func (c *linkCheck) same(t linkTarget) bool {
	n, ok := c.host.linkTarget()
	return ok && n.key == t.key && n.up == t.up
}

// check asks for a connection through a tunnel that says it is up.
func (c *linkCheck) check(ctx context.Context, t linkTarget) {
	tctx, cancel := context.WithTimeout(ctx, linkTimeout)
	err := c.host.probe(tctx, t.id)
	cancel()
	online := err == nil
	c.mu.Lock()
	first := c.fails == 0
	c.mu.Unlock()
	if err != nil && !first {
		online = c.host.online(t.id)
	}
	if !c.same(t) {
		return
	}
	now := c.now()
	c.mu.Lock()
	c.checked = now
	if err == nil {
		resume := c.paused
		c.proven, c.waiting, c.reason, c.fails, c.restarts, c.paused, c.dueAt = true, false, "", 0, 0, false, now.Add(linkUp)
		c.mu.Unlock()
		if resume {
			c.host.pause(t.id, false)
		}
		return
	}
	c.fails++
	if first { // one lost connection says little
		c.dueAt = now.Add(linkAgain)
		c.mu.Unlock()
		return
	}
	if t.session && !c.proven && online {
		// Nothing ever got through and yet its server answered the handshake: a VPN with no way to the internet (a company's).
		c.reason, c.fails, c.dueAt = "", 0, now.Add(linkUp)
		c.mu.Unlock()
		return
	}
	was := c.reason
	c.reason = reasonNoAnswer
	if !online {
		c.reason = reasonNoInternet
	}
	c.dueAt = now.Add(retryAfter(c.fails))
	lost := online && was != reasonNoAnswer
	again := online && (was == reasonNoInternet || now.Sub(c.restart) >= linkRestart)
	if again {
		c.restart = now
	}
	pause := !online && t.session && !c.paused
	c.paused = c.paused || pause
	c.mu.Unlock()
	if pause {
		c.host.pause(t.id, true)
	}
	if again {
		c.host.reconnect(t.id)
	}
	if lost {
		c.host.lost(t.id)
	}
}

// wait looks after a session that is connecting: why it takes long, and its next try.
func (c *linkCheck) wait(t linkTarget) {
	online := c.host.online(t.id)
	if !c.same(t) {
		return
	}
	now := c.now()
	c.mu.Lock()
	c.checked, c.dueAt = now, now.Add(2*time.Second)
	resume, pause, again := false, false, false
	switch {
	case !online:
		c.reason = reasonNoInternet
		pause, c.paused = !c.paused, true
	case c.paused:
		resume, c.paused = true, false
		c.reason, c.since, c.restart, c.restarts = "", now, now, 0
	default:
		if c.reason = ""; now.Sub(c.since) >= linkSlow {
			c.reason = reasonNoAnswer
		}
		if c.restarts < linkRestarts && now.Sub(c.since) >= linkRestart && now.Sub(c.restart) >= linkRestart {
			again, c.restart = true, now
			c.restarts++
		}
	}
	c.mu.Unlock()
	switch {
	case pause:
		c.host.pause(t.id, true)
	case resume:
		c.host.pause(t.id, false)
	case again:
		c.host.reconnect(t.id)
	}
}

// retryAfter is the wait after the n-th failure in a row.
func retryAfter(n int) time.Duration {
	switch {
	case n <= 2:
		return 2 * time.Second
	case n == 3:
		return 5 * time.Second
	}
	return 10 * time.Second
}

func (c *linkCheck) loop(ctx context.Context) {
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

// reconnecter is an engine that can make a tunnel connect again (core's Instance).
type reconnecter interface {
	Reconnect(id string)
	Pause(id string, paused bool)
	ReconnectWarp()
}

type linkMeasurer struct{ latencyMeasurer }

func (m linkMeasurer) linkTarget() (linkTarget, bool) {
	h := m.a.host
	h.mu.Lock()
	defer h.mu.Unlock()
	i := h.wantedIndex(h.selected)
	if _, ok := h.eng.(dialer); !ok || !h.vpnOn || h.pool != nil || i < 0 {
		return linkTarget{}, false
	}
	w := h.wanted[i]
	t := linkTarget{id: w.id, key: w.id + "|" + w.sig + "|" + h.vpnSince.String(), up: true}
	for _, s := range h.eng.Status().Tunnels {
		if s.ID != w.id {
			continue
		}
		switch s.State {
		case status.StateConnected:
			t.session = true
			return t, true
		case status.StateConnecting:
			t.session, t.up = true, false
			return t, true
		case status.StateReady:
			return t, w.id == h.warpID || w.protocol == "wireguard" && carriesAll(w.options)
		}
	}
	return linkTarget{}, false // it asks for a sign-in, or failed
}

// carriesAll is whether a WireGuard tunnel takes every IPv4 address, the probes' included.
func carriesAll(options json.RawMessage) bool {
	var o struct {
		Peers []struct {
			AllowedIPs json.RawMessage `json:"allowed_ips"`
		} `json:"peers"`
	}
	return json.Unmarshal(options, &o) == nil && slices.ContainsFunc(o.Peers, func(p struct {
		AllowedIPs json.RawMessage `json:"allowed_ips"`
	}) bool {
		return bytes.Contains(p.AllowedIPs, []byte(`"0.0.0.0/0"`))
	})
}

// probe is nil once an address answers through id.
func (m linkMeasurer) probe(ctx context.Context, id string) error {
	m.a.host.mu.Lock()
	d, ok := m.a.host.eng.(dialer)
	m.a.host.mu.Unlock()
	if !ok {
		return net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	res := make(chan error, len(linkProbes))
	for _, addr := range linkProbes {
		go func() {
			conn, err := d.Dial(ctx, id, "tcp", addr)
			if err == nil {
				_ = conn.Close()
			}
			if errors.Is(err, syscall.ECONNREFUSED) {
				err = nil
			}
			res <- err
		}()
	}
	var err error
	for range linkProbes {
		if err = <-res; err == nil {
			return nil
		}
	}
	return err
}

func (m linkMeasurer) network() int {
	i, err := m.a.net.PhysicalInterface()
	if err != nil {
		return 0
	}
	return i
}

func (m linkMeasurer) engine() reconnecter {
	m.a.host.mu.Lock()
	defer m.a.host.mu.Unlock()
	r, _ := m.a.host.eng.(reconnecter)
	return r
}

func (m linkMeasurer) reconnect(id string) {
	if r := m.engine(); r != nil {
		r.Reconnect(id)
	}
}

func (m linkMeasurer) pause(id string, paused bool) {
	if r := m.engine(); r != nil {
		r.Pause(id, paused)
	}
}

// lost has auto select move away, and the latency measured, which tells the person.
func (m linkMeasurer) lost(id string) {
	m.a.auto.memberFailed(id)
	m.a.latency.failed(id)
}

var _ linkHost = linkMeasurer{}
