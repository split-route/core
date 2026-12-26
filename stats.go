package core

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/split-route/core/status"
)

// directTag is the tag of the outbound that sends traffic straight out (see Build). Traffic through anything else (the selector
// and the tunnels behind it) counts as carried by a server.
const directTag = "direct"

// statsTracker counts the bytes of every routed connection. It is attached to the router before the engine starts, so it sees
// each connection, datagram flow and tun flow; a connection that was rejected by a rule never reaches it.
type statsTracker struct {
	enabled              atomic.Bool // false: connections pass through unwrapped and nothing is sampled
	mu                   sync.Mutex  // guards cancel
	cancel               context.CancelFunc
	since                time.Time
	directDown, directUp atomic.Int64
	proxyDown, proxyUp   atomic.Int64
	peakDown, peakUp     atomic.Int64
	lastDown, lastUp     int64 // the totals at the previous sample (the sampler's own)
	testMu               sync.Mutex
	tests                map[testKey]*testCount // speed tests, which go around the router; kept apart so they are neither a peak nor activity (see Carried)
}

// testKey is the server a speed test went through ("" for a pool) and the host it measured with.
type testKey struct{ tunnel, host string }

type testCount struct {
	started  time.Time
	up, down atomic.Int64
}

var _ adapter.ConnectionTracker = (*statsTracker)(nil)

func newStatsTracker() *statsTracker { return &statsTracker{since: time.Now()} }

// setEnabled turns counting on (and the once-a-second sampler with it) or off. Off, the tracker stays attached to the router
// (sing-box can't remove one) but only costs a flag check for each new connection; a connection opened while it was on keeps
// counting until it closes.
func (t *statsTracker) setEnabled(on bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if on == t.enabled.Load() {
		return
	}
	if !on {
		t.enabled.Store(false)
		t.cancel()
		return
	}
	t.lastDown, t.lastUp = t.directDown.Load()+t.proxyDown.Load(), t.directUp.Load()+t.proxyUp.Load()
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.enabled.Store(true)
	go t.run(ctx)
}

// counters are the upload and download counters for traffic through the outbound with this tag.
func (t *statsTracker) counters(outbound adapter.Outbound) (up, down *atomic.Int64) {
	if outbound != nil && outbound.Tag() == directTag {
		return &t.directUp, &t.directDown
	}
	return &t.proxyUp, &t.proxyDown
}

func (t *statsTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) net.Conn {
	if !t.enabled.Load() {
		return conn
	}
	up, down := t.counters(out)
	return bufio.NewInt64CounterConn(conn, []*atomic.Int64{up}, []*atomic.Int64{down})
}

func (t *statsTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) N.PacketConn {
	if !t.enabled.Load() {
		return conn
	}
	up, down := t.counters(out)
	return bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{up}, nil, []*atomic.Int64{down}, nil)
}

func (t *statsTracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, out adapter.Outbound) tun.FlowTracker {
	if !t.enabled.Load() {
		return nil
	}
	up, down := t.counters(out)
	return &statsFlow{up: up, down: down}
}

type statsFlow struct{ up, down *atomic.Int64 }

func (f *statsFlow) AttachFlow(tun.FlowHandle)     {}
func (f *statsFlow) CountForward(n int)            { f.up.Add(int64(n)) }
func (f *statsFlow) CountReverse(n int)            { f.down.Add(int64(n)) }
func (f *statsFlow) FlowEstablished()              {}
func (f *statsFlow) CloseFlow(tun.FlowCloseReason) {}

// countTest counts what a speed test's own connection to addr, opened through tunnel, carries.
func (t *statsTracker) countTest(conn net.Conn, tunnel, addr string) net.Conn {
	if !t.enabled.Load() {
		return conn
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	t.testMu.Lock()
	defer t.testMu.Unlock()
	k := testKey{tunnel, host}
	n := t.tests[k]
	if n == nil {
		if t.tests == nil {
			t.tests = map[testKey]*testCount{}
		}
		n = &testCount{started: time.Now()}
		t.tests[k] = n
	}
	return bufio.NewInt64CounterConn(conn, []*atomic.Int64{&n.down}, []*atomic.Int64{&n.up})
}

// speedTests are the counters of countTest, each as one connection that never closes.
func (t *statsTracker) speedTests() []status.Connection {
	t.testMu.Lock()
	defer t.testMu.Unlock()
	out := make([]status.Connection, 0, len(t.tests))
	for k, n := range t.tests {
		out = append(out, status.Connection{
			ID:  fmt.Sprintf("%s %d %s %s", status.SpeedTests, t.since.UnixNano(), k.tunnel, k.host), // a restarted engine counts from zero
			App: status.SpeedTests, Host: k.host, Tunnel: k.tunnel, Pooled: k.tunnel == "", Started: n.started, Up: n.up.Load(), Down: n.down.Load(),
		})
	}
	return out
}

// sample compares the totals with the previous call's, so the most bytes in one second is kept. It runs once a second.
func (t *statsTracker) sample() {
	down := t.directDown.Load() + t.proxyDown.Load()
	up := t.directUp.Load() + t.proxyUp.Load()
	raise(&t.peakDown, down-t.lastDown)
	raise(&t.peakUp, up-t.lastUp)
	t.lastDown, t.lastUp = down, up
}

func raise(peak *atomic.Int64, v int64) {
	for {
		old := peak.Load()
		if v <= old || peak.CompareAndSwap(old, v) {
			return
		}
	}
}

// run samples every second until ctx ends.
func (t *statsTracker) run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.sample()
		}
	}
}

func (t *statsTracker) snapshot() status.Stats {
	var testDown, testUp int64
	for _, c := range t.speedTests() {
		testDown, testUp = testDown+c.Down, testUp+c.Up
	}
	return status.Stats{
		Since:      t.since,
		DirectDown: t.directDown.Load(), DirectUp: t.directUp.Load(), ProxyDown: t.proxyDown.Load() + testDown, ProxyUp: t.proxyUp.Load() + testUp,
		PeakDown: t.peakDown.Swap(0), PeakUp: t.peakUp.Swap(0),
	}
}
