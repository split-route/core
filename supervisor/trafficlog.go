package supervisor

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/split-route/core/status"
	"github.com/split-route/core/supervisor/api"
)

// The traffic log: while recording is on, the service adds what the engine carries to 5-minute buckets, with the time they
// happened, and keeps the last 92 days in memory only (nothing is written to disk). The app asks for the buckets after the last
// one it stored, so a period the app was closed arrives as the buckets it was, not as one lump. A service restart empties the log.

const (
	trafficBucketSeconds = 300
	trafficKeep          = 92 * 24 * time.Hour
)

// speedKeep is how many one-second samples are kept (two minutes).
const speedKeep = 120

type trafficLog struct {
	mu      sync.Mutex
	buckets map[int64]*api.TrafficBucket
	speeds  []api.SpeedSample // the last two minutes, a sample a second
	lastAt  time.Time
	last    status.Stats // the counters at the last sample: the delta is what came since (same engine start), or all of it (a new one)
	// The current connection's totals: reset when the VPN switch goes on (connected_since changes), so a reconnect starts from
	// zero instead of carrying a shared 5-minute bucket's earlier bytes.
	session      api.TrafficSession
	sessionSince time.Time
}

func newTrafficLog() *trafficLog { return &trafficLog{buckets: map[int64]*api.TrafficBucket{}} }

func bucketOf(t time.Time) int64 { return t.Unix() / trafficBucketSeconds }

// add puts what came since the last sample into the bucket of `now`, and into the session of `connected` (when the VPN switch went
// on; zero: none). The counters begin at zero when the engine starts, so a new start time means all of `st` is new. A counter never
// goes back within one start; a smaller number adds nothing.
func (l *trafficLog) add(now time.Time, st status.Stats, connected time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.last
	if !prev.Since.Equal(st.Since) {
		prev = status.Stats{Since: st.Since}
	}
	d := func(a, b int64) int64 { return max(a-b, 0) }
	b := l.buckets[bucketOf(now)]
	if b == nil {
		b = &api.TrafficBucket{Bucket: bucketOf(now)}
		l.buckets[b.Bucket] = b
	}
	b.DirectDown += d(st.DirectDown, prev.DirectDown)
	b.DirectUp += d(st.DirectUp, prev.DirectUp)
	b.ProxyDown += d(st.ProxyDown, prev.ProxyDown)
	b.ProxyUp += d(st.ProxyUp, prev.ProxyUp)
	b.PeakDown = max(b.PeakDown, st.PeakDown)
	b.PeakUp = max(b.PeakUp, st.PeakUp)
	if !connected.Equal(l.sessionSince) {
		l.session, l.sessionSince = api.TrafficSession{Since: connected.UnixMilli()}, connected
	}
	if !connected.IsZero() {
		s := &l.session
		s.Down += d(st.DirectDown, prev.DirectDown) + d(st.ProxyDown, prev.ProxyDown)
		s.Up += d(st.DirectUp, prev.DirectUp) + d(st.ProxyUp, prev.ProxyUp)
		s.PeakDown = max(s.PeakDown, st.PeakDown)
		s.PeakUp = max(s.PeakUp, st.PeakUp)
	}
	// The rate over the time since the last sample (a restart counts from nothing: its first sample has no earlier one to measure from).
	if dt := now.Sub(l.lastAt).Seconds(); l.last.Since.Equal(st.Since) && !l.lastAt.IsZero() && dt > 0 && dt < 5 {
		down := d(st.DirectDown, prev.DirectDown) + d(st.ProxyDown, prev.ProxyDown)
		up := d(st.DirectUp, prev.DirectUp) + d(st.ProxyUp, prev.ProxyUp)
		l.speeds = append(l.speeds, api.SpeedSample{T: now.UnixMilli(), Down: int64(float64(down) / dt), Up: int64(float64(up) / dt)})
		if len(l.speeds) > speedKeep {
			l.speeds = l.speeds[len(l.speeds)-speedKeep:]
		}
	}
	l.last, l.lastAt = st, now
}

// currentSession is the totals of the connection that started at `connected`; nil when there is none or nothing was sampled in it
// yet (the app then shows zero).
func (l *trafficLog) currentSession(connected time.Time) *api.TrafficSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	if connected.IsZero() || !connected.Equal(l.sessionSince) {
		return nil
	}
	s := l.session
	return &s
}

// speedsSince is the per-second rates after `ms`, oldest first.
func (l *trafficLog) speedsSince(ms int64) []api.SpeedSample {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []api.SpeedSample{}
	for _, s := range l.speeds {
		if s.T > ms {
			out = append(out, s)
		}
	}
	return out
}

// since is the buckets from `bucket` on, oldest first.
func (l *trafficLog) since(bucket int64) []api.TrafficBucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []api.TrafficBucket{}
	for n, b := range l.buckets {
		if n >= bucket {
			out = append(out, *b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bucket < out[j].Bucket })
	return out
}

// prune forgets what is older than the 92 days.
func (l *trafficLog) prune(now time.Time) {
	cutoff := bucketOf(now.Add(-trafficKeep))
	l.mu.Lock()
	defer l.mu.Unlock()
	for n := range l.buckets {
		if n < cutoff {
			delete(l.buckets, n)
		}
	}
}

// recordTraffic samples the engine once a second until ctx ends (and drops old buckets every hour). With recording off or the
// engine stopped there is nothing to sample; the last counters are kept, so the same engine start carries on from where it was.
func (a *Supervisor) recordTraffic(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	pruned := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if st, ok := a.host.engineStats(); ok {
				a.traffic.add(now, st, a.host.connectedSince())
			}
			if now.Sub(pruned) > time.Hour {
				a.traffic.prune(now)
				pruned = now
			}
		}
	}
}
