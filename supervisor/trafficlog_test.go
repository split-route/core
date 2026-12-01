package supervisor

import (
	"testing"
	"time"

	"github.com/split-route/core/status"
)

func at(sec int64) time.Time { return time.Unix(sec, 0) }

// What came in is put in the bucket of the time it came, with the delta since the last sample of the same engine start.
func TestTrafficLogBucketsByTimeAndAddsOnlyWhatIsNew(t *testing.T) {
	l := newTrafficLog()
	start := time.UnixMilli(1_000)
	base := int64(3000) // bucket 10 starts at second 3000
	l.add(at(base+10), status.Stats{Since: start, DirectDown: 100, ProxyDown: 1000, ProxyUp: 50, PeakDown: 400}, time.Time{})
	l.add(at(base+11), status.Stats{Since: start, DirectDown: 130, ProxyDown: 1600, ProxyUp: 50, PeakDown: 700, PeakUp: 9}, time.Time{})
	l.add(at(base+301), status.Stats{Since: start, DirectDown: 130, ProxyDown: 1700, ProxyUp: 80, PeakDown: 100}, time.Time{}) // the next bucket
	got := l.since(0)
	if len(got) != 2 || got[0].Bucket != 10 || got[1].Bucket != 11 {
		t.Fatalf("%+v", got)
	}
	if b := got[0]; b.DirectDown != 130 || b.ProxyDown != 1600 || b.ProxyUp != 50 || b.PeakDown != 700 || b.PeakUp != 9 {
		t.Errorf("first bucket: %+v (the totals add up to the counters; the peak is the highest)", b)
	}
	if b := got[1]; b.DirectDown != 0 || b.ProxyDown != 100 || b.ProxyUp != 30 || b.PeakDown != 100 {
		t.Errorf("second bucket: %+v (only what came after the first)", b)
	}
	if n := len(l.since(11)); n != 1 {
		t.Errorf("from bucket 11: %d buckets", n)
	}
}

// A new engine start counts from zero; a counter below the last (it can't happen in one start) adds nothing, never a negative.
func TestTrafficLogHandlesAnEngineRestartAndNeverGoesNegative(t *testing.T) {
	l := newTrafficLog()
	l.add(at(3000), status.Stats{Since: time.UnixMilli(1), ProxyDown: 9_000}, time.Time{})
	l.add(at(3001), status.Stats{Since: time.UnixMilli(2), ProxyDown: 40}, time.Time{}) // restarted: 40 is new
	l.add(at(3002), status.Stats{Since: time.UnixMilli(2), ProxyDown: 10}, time.Time{}) // below the last: nothing
	if b := l.since(0)[0]; b.ProxyDown != 9_040 {
		t.Errorf("%d, want 9040", b.ProxyDown)
	}
}

// A period with no samples (the engine off, recording off) leaves no buckets; the same start carries on from where it was.
func TestTrafficLogHasNoBucketsForTimeWithoutSamples(t *testing.T) {
	l := newTrafficLog()
	start := time.UnixMilli(5)
	l.add(at(3000), status.Stats{Since: start, ProxyDown: 100}, time.Time{})
	l.add(at(3000+3*300), status.Stats{Since: start, ProxyDown: 150}, time.Time{}) // 15 minutes later: only 50 more
	got := l.since(0)
	if len(got) != 2 || got[0].Bucket != 10 || got[1].Bucket != 13 || got[1].ProxyDown != 50 {
		t.Errorf("%+v", got)
	}
}

func TestTrafficLogForgetsWhatIsOlderThan92Days(t *testing.T) {
	l := newTrafficLog()
	now := at(1_800_000_000)
	l.add(now.Add(-93*24*time.Hour), status.Stats{Since: time.UnixMilli(1), ProxyDown: 1}, time.Time{})
	l.add(now.Add(-91*24*time.Hour), status.Stats{Since: time.UnixMilli(1), ProxyDown: 3}, time.Time{})
	l.prune(now)
	got := l.since(0)
	if len(got) != 1 || got[0].ProxyDown != 2 {
		t.Errorf("%+v", got)
	}
}

// The speeds are the engine's own bytes over the time between samples, both classes together; the first sample of an engine start
// has nothing to measure from, and a long gap (the service was stuck) is not turned into one huge second.
func TestTrafficLogSpeeds(t *testing.T) {
	l := newTrafficLog()
	start := time.UnixMilli(1_000)
	l.add(at(100), status.Stats{Since: start, ProxyDown: 1000}, time.Time{})
	l.add(at(101), status.Stats{Since: start, ProxyDown: 3000, DirectDown: 500, ProxyUp: 40}, time.Time{})
	l.add(at(102), status.Stats{Since: start, ProxyDown: 3000, DirectDown: 500, ProxyUp: 40}, time.Time{})
	l.add(at(120), status.Stats{Since: start, ProxyDown: 9_000_000}, time.Time{})          // 18 s without a sample
	l.add(at(121), status.Stats{Since: time.UnixMilli(2_000), ProxyDown: 10}, time.Time{}) // a new engine start
	got := l.speedsSince(0)
	if len(got) != 2 || got[0].Down != 2500 || got[0].Up != 40 || got[1].Down != 0 {
		t.Fatalf("%+v", got)
	}
	if n := len(l.speedsSince(101_000)); n != 1 {
		t.Errorf("after the first sample: %d", n)
	}
}

// The session counts from the moment the switch went on: a reconnect inside the same 5-minute bucket starts from zero, and an engine
// restart within the connection (a rule change) carries on.
func TestTrafficLogSessionStartsAtTheConnection(t *testing.T) {
	l := newTrafficLog()
	at := func(s int64) time.Time { return time.Unix(1_700_000_000+s, 0) }
	first, second := at(0), at(60)
	l.add(at(10), status.Stats{Since: at(1), ProxyDown: 500, PeakDown: 300}, first)
	if s := l.currentSession(first); s == nil || s.Down != 500 || s.PeakDown != 300 {
		t.Fatalf("first connection: %+v", s)
	}
	if l.currentSession(time.Time{}) != nil {
		t.Error("no connection, no session")
	}
	// Reconnected in the same bucket: a new engine start, a new session.
	l.add(at(70), status.Stats{Since: at(61), ProxyDown: 40, ProxyUp: 7, PeakDown: 40}, second)
	s := l.currentSession(second)
	if s == nil || s.Down != 40 || s.Up != 7 || s.PeakDown != 40 || s.Since != second.UnixMilli() {
		t.Fatalf("reconnect counts only its own bytes: %+v", s)
	}
	if l.currentSession(first) != nil {
		t.Error("the old connection's session is gone")
	}
	// An engine restart (rules changed) inside the connection: its counters start from zero and add on.
	l.add(at(80), status.Stats{Since: at(79), ProxyDown: 10}, second)
	if s := l.currentSession(second); s.Down != 50 {
		t.Errorf("an engine restart carries on: %+v", s)
	}
	if got := l.since(0); got[0].ProxyDown != 550 {
		t.Errorf("the buckets still hold everything: %+v", got)
	}
}
