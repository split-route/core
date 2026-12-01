package core

import (
	"context"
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
	return status.Stats{
		Since:      t.since,
		DirectDown: t.directDown.Load(), DirectUp: t.directUp.Load(), ProxyDown: t.proxyDown.Load(), ProxyUp: t.proxyUp.Load(),
		PeakDown: t.peakDown.Swap(0), PeakUp: t.peakUp.Swap(0),
	}
}
