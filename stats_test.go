package core

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/split-route/core/config"
	"github.com/split-route/core/status"
)

// tagged is an outbound that only knows its tag, which is all the tracker asks of it.
type tagged struct {
	adapter.Outbound
	tag string
}

func (o tagged) Tag() string { return o.tag }

func TestTrackerCountsBytesByClassAndDirection(t *testing.T) {
	tr := newStatsTracker()
	tr.setEnabled(true)
	defer tr.setEnabled(false)
	for _, tc := range []struct {
		name, tag string
		up, down  int
		want      func(status.Stats) [4]int64 // direct up, direct down, proxy up, proxy down
		expect    [4]int64
	}{
		{"direct", "direct", 100, 40, func(s status.Stats) [4]int64 { return [4]int64{s.DirectUp, s.DirectDown, s.ProxyUp, s.ProxyDown} }, [4]int64{100, 40, 0, 0}},
		{"a server", config.SelectorTag, 10, 5000, func(s status.Stats) [4]int64 { return [4]int64{s.DirectUp, s.DirectDown, s.ProxyUp, s.ProxyDown} }, [4]int64{100, 40, 10, 5000}},
		{"a tunnel's own tag", "t1", 1, 2, func(s status.Stats) [4]int64 { return [4]int64{s.DirectUp, s.DirectDown, s.ProxyUp, s.ProxyDown} }, [4]int64{100, 40, 11, 5002}},
	} {
		client, app := net.Pipe()
		counted := tr.RoutedConnection(context.Background(), client, adapter.InboundContext{}, nil, tagged{tag: tc.tag})
		go func() { // the app sends `up` bytes and reads `down` bytes through the counted side
			buf := make([]byte, tc.up)
			app.Write(buf)
			rd := make([]byte, tc.down)
			for n := 0; n < tc.down; {
				m, err := app.Read(rd[n:])
				if err != nil {
					return
				}
				n += m
			}
		}()
		got := make([]byte, tc.up)
		for n := 0; n < tc.up; {
			m, err := counted.Read(got[n:])
			if err != nil {
				t.Fatal(err)
			}
			n += m
		}
		if _, err := counted.Write(make([]byte, tc.down)); err != nil {
			t.Fatal(err)
		}
		counted.Close()
		app.Close()
		if g := tc.want(tr.snapshot()); g != tc.expect {
			t.Errorf("%s: direct up/down, proxy up/down = %v, want %v", tc.name, g, tc.expect)
		}
	}
}

func TestTrackerFlowsAreCounted(t *testing.T) {
	tr := newStatsTracker()
	tr.setEnabled(true)
	defer tr.setEnabled(false)
	f := tr.RoutedFlow(context.Background(), adapter.InboundContext{}, nil, tagged{tag: "direct"})
	f.CountForward(70)
	f.CountReverse(900)
	s := tr.snapshot()
	if s.DirectUp != 70 || s.DirectDown != 900 || s.ProxyUp != 0 || s.ProxyDown != 0 {
		t.Errorf("%+v", s)
	}
}

// The peak is the biggest difference between two samples, over both classes, and a read starts it again.
func TestPeakIsTheFastestSecondAndResetsOnRead(t *testing.T) {
	tr := newStatsTracker()
	tr.sample() // baseline
	tr.directDown.Add(1000)
	tr.sample()
	tr.proxyDown.Add(300)
	tr.proxyUp.Add(50)
	tr.sample()
	tr.sample() // nothing moved
	s := tr.snapshot()
	if s.PeakDown != 1000 || s.PeakUp != 50 {
		t.Errorf("peaks %d down, %d up; want 1000 and 50", s.PeakDown, s.PeakUp)
	}
	if s2 := tr.snapshot(); s2.PeakDown != 0 || s2.PeakUp != 0 || s2.DirectDown != 1000 {
		t.Errorf("after a read the peaks start again and the totals stay: %+v", s2)
	}
}

func TestSamplerStopsWithItsContext(t *testing.T) {
	tr := newStatsTracker()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tr.run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the sampler kept running")
	}
}

func TestStatsIsUnavailableWhileTheEngineIsStopped(t *testing.T) {
	e := &Instance{}
	if _, ok := e.Stats(); ok {
		t.Error("a stopped engine has no stats")
	}
}

// Off, a tracker wraps and counts nothing and starts no sampler; on again, it counts from where the totals were.
func TestADisabledTrackerCostsNothing(t *testing.T) {
	tr := newStatsTracker()
	client, app := net.Pipe()
	defer app.Close()
	if got := tr.RoutedConnection(context.Background(), client, adapter.InboundContext{}, nil, tagged{tag: "direct"}); got != client {
		t.Error("a disabled tracker wrapped the connection")
	}
	if f := tr.RoutedFlow(context.Background(), adapter.InboundContext{}, nil, tagged{tag: "direct"}); f != nil {
		t.Error("a disabled tracker tracked a flow")
	}
	tr.setEnabled(true)
	tr.directDown.Add(500)
	tr.setEnabled(false)
	tr.setEnabled(true) // the sampler's baseline is the totals now, so the 500 bytes aren't a burst
	tr.sample()
	if s := tr.snapshot(); s.PeakDown != 0 || s.DirectDown != 500 {
		t.Errorf("%+v", s)
	}
	tr.setEnabled(false)
}

// A speed test's data is real use, but not the line's peak, nor a sign that somebody uses it (auto select's own tests would keep it awake).
func TestASpeedTestCountsInTheTotalsButIsNoPeakAndNoActivity(t *testing.T) {
	tr := newStatsTracker()
	e := &Instance{stats: tr}
	far, near := net.Pipe()
	defer far.Close()
	if e.CountTest(near, "t1", "speed.example.com:443") != near {
		t.Error("counted while nothing is recorded")
	}
	tr.setEnabled(true)
	defer tr.setEnabled(false)
	c := e.CountTest(near, "t1", "speed.example.com:443")
	go func() {
		_, _ = far.Write(make([]byte, 4000))
		_, _ = io.CopyN(io.Discard, far, 30)
	}()
	if _, err := io.ReadFull(c, make([]byte, 4000)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, 30)); err != nil {
		t.Fatal(err)
	}
	tr.sample()
	if s, _ := e.Stats(); s.ProxyDown != 4000 || s.ProxyUp != 30 || s.DirectDown != 0 || s.PeakDown != 0 || s.PeakUp != 0 {
		t.Errorf("%+v", s)
	}
	if n, ok := e.Carried(); !ok || n != 0 {
		t.Errorf("carried %d %v", n, ok)
	}
	l := e.SpeedTests()
	if len(l) != 1 || l[0].App != status.SpeedTests || l[0].Host != "speed.example.com" || l[0].Tunnel != "t1" || l[0].Pooled || l[0].Down != 4000 || l[0].Up != 30 {
		t.Errorf("%+v", l)
	}
}
