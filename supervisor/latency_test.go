package supervisor

import (
	"sync"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

type fakeLatencyHost struct {
	mu      sync.Mutex
	off     bool
	cur     string
	answers map[string][]int // per tunnel: the ms of each request in turn (0: no answer)
	calls   map[string]int
	onCall  func(id string)
	lastOpt api.TestOptions
}

func (f *fakeLatencyHost) ready() bool { f.mu.Lock(); defer f.mu.Unlock(); return !f.off }
func (f *fakeLatencyHost) defaultTunnel() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur
}
func (f *fakeLatencyHost) measure(id string, o api.TestOptions) api.TestResult {
	if f.onCall != nil {
		f.onCall(id)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastOpt = o
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	i := f.calls[id]
	f.calls[id]++
	a := f.answers[id]
	if i < len(a) && a[i] > 0 {
		return api.TestResult{MS: a[i]}
	}
	return api.TestResult{Error: "Failed: reset"}
}

func latencyFixture(answers ...int) (*latencyCtl, *fakeLatencyHost, *time.Time) {
	f := &fakeLatencyHost{cur: "t1", answers: map[string][]int{"t1": answers}}
	c := newLatencyCtl(f)
	clock := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return clock }
	return c, f, &clock
}

func TestSummarizeMatchesTheCard(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		times                      []int
		ping, jitter, loss, sentOf int
	}{
		{"odd median", []int{100, 300, 200}, 200, 150, 0, 3},
		{"even median rounds", []int{100, 201}, 151, 101, 0, 2},
		{"loss", []int{100, 0, 100, 0}, 100, 0, 50, 4},
		{"nothing answered", []int{0, 0, 0}, 0, 0, 100, 3},
		{"one answer", []int{80}, 80, 0, 0, 1},
	} {
		s := summarize(tc.times)
		if s.PingMS != tc.ping || s.JitterMS != tc.jitter || s.LossPct != tc.loss || s.Sent != tc.sentOf {
			t.Errorf("%s: got %+v", tc.name, s)
		}
	}
}

func TestLatencyRunsAfterTheConnectionComesUpAndAgainEveryInterval(t *testing.T) {
	c, f, clock := latencyFixture(100, 120, 110, 130, 90, 100, 100, 100, 100, 100, 100, 120, 110, 130, 90, 100, 100, 100, 100, 100)
	c.tick()
	if c.status() != nil {
		t.Fatal("measured before the settle time")
	}
	*clock = clock.Add(latencySettle)
	c.tick()
	st := c.status()
	if st == nil || st.Tunnel != "t1" || st.Sent != 10 || st.PingMS != 100 || st.Running || st.AtMS == 0 {
		t.Fatalf("status %+v", st)
	}
	calls := f.calls["t1"]
	*clock = clock.Add(latencyInterval - time.Second)
	c.tick()
	if f.calls["t1"] != calls {
		t.Fatal("measured again before the interval")
	}
	*clock = clock.Add(time.Second)
	c.tick()
	if f.calls["t1"] != calls+10 {
		t.Fatalf("calls %d, want %d", f.calls["t1"], calls+10)
	}
}

func TestLatencyFirstThreeFailuresStopTheRun(t *testing.T) {
	c, f, clock := latencyFixture()
	c.tick()
	*clock = clock.Add(latencySettle)
	c.tick()
	st := c.status()
	if f.calls["t1"] != 3 || st.Sent != 3 || st.PingMS != 0 || st.LossPct != 100 {
		t.Fatalf("calls %d, status %+v", f.calls["t1"], st)
	}
}

func TestLatencyFollowsTheDefaultTunnel(t *testing.T) {
	c, f, clock := latencyFixture(50, 50, 50, 50, 50, 50, 50, 50, 50, 50)
	f.answers["t2"] = []int{200, 200, 200, 200, 200, 200, 200, 200, 200, 200}
	c.tick()
	*clock = clock.Add(latencySettle)
	c.tick()
	// Auto select or the person moved the default: measured again for the new tunnel, after the settle time.
	f.mu.Lock()
	f.cur = "t2"
	f.mu.Unlock()
	c.tick()
	if st := c.status(); st.Tunnel != "t1" {
		t.Fatalf("measured the new tunnel at once: %+v", st)
	}
	*clock = clock.Add(latencySettle)
	c.tick()
	if st := c.status(); st.Tunnel != "t2" || st.PingMS != 200 {
		t.Fatalf("status %+v", st)
	}
}

func TestLatencyDropsNumbersOfAnotherTunnelWhenTheDefaultMovesMidRun(t *testing.T) {
	c, f, clock := latencyFixture(50, 50, 50, 50, 50, 50, 50, 50, 50, 50)
	n := 0
	f.onCall = func(string) {
		if n++; n == 4 {
			f.mu.Lock()
			f.cur = "t2"
			f.mu.Unlock()
		}
	}
	c.tick()
	*clock = clock.Add(latencySettle)
	c.tick()
	if st := c.status(); st == nil || st.Sent != 3 || st.Running {
		t.Fatalf("a run for the old tunnel went on or was stored: %+v", st)
	}
}

func TestLatencyManualRequestRunsNowAndStayedQuietWhileOff(t *testing.T) {
	c, f, clock := latencyFixture(70, 70, 70, 70, 70, 70, 70, 70, 70, 70, 80, 80, 80, 80, 80, 80, 80, 80, 80, 80)
	f.off = true
	c.request()
	c.tick()
	if len(f.calls) != 0 {
		t.Fatal("measured with the engine off")
	}
	f.off = false
	c.tick() // up now: the manual request runs at once, with no settle time
	if st := c.status(); st == nil || st.PingMS != 70 {
		t.Fatalf("status %+v", st)
	}
	c.request()
	c.tick()
	if st := c.status(); st.PingMS != 80 {
		t.Fatalf("status %+v", st)
	}
	_ = clock
}

func TestLatencyUsesTheSnapshotsOptions(t *testing.T) {
	c, f, clock := latencyFixture(60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60, 60)
	c.configure(&api.LatencySpec{Method: "tcp", URL: "http://cp.cloudflare.com/generate_204", TimeoutMS: 3000, IntervalSec: 120})
	c.tick()
	*clock = clock.Add(latencySettle)
	c.tick()
	if f.lastOpt.Method != "tcp" || f.lastOpt.TimeoutMS != 3000 || f.lastOpt.URL == "" {
		t.Fatalf("options %+v", f.lastOpt)
	}
	calls := f.calls["t1"]
	*clock = clock.Add(2 * time.Minute)
	c.tick()
	if f.calls["t1"] == calls {
		t.Fatal("the snapshot's interval was not used")
	}
}

// Through the supervisor and a fake engine.
func TestSupervisorMeasuresTheDefaultTunnelOnItsOwn(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	f.latest().tests = map[string]time.Duration{"t1": 80 * time.Millisecond}
	clock := time.Now()
	a.latency.now = func() time.Time { return clock }
	a.latency.tick()
	clock = clock.Add(latencySettle)
	a.latency.tick()
	st := a.Status().Latency
	if st == nil || st.Tunnel != "t1" || st.PingMS != 80 || st.Sent != 10 {
		t.Fatalf("status %+v", st)
	}
	a.RunLatency()
}
