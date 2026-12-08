package supervisor

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

type exitProbe struct {
	calls atomic.Int32
	gate  chan struct{} // when set, a lookup waits on it
	err   error
}

func (p *exitProbe) lookup(_ context.Context, id string) (api.ExitInfo, error) {
	p.calls.Add(1)
	if p.gate != nil {
		<-p.gate
	}
	if p.err != nil {
		return api.ExitInfo{}, p.err
	}
	return api.ExitInfo{IP: "203.0.113.7", Country: "NL", Provider: "hetzner"}, nil
}

func TestExitsAreLookedUpOnceAndNotAgainWithinTheTTL(t *testing.T) {
	p := &exitProbe{}
	c := newExitsCtl(p.lookup)
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	c.enqueue("t1")
	c.wg.Wait()
	if p.calls.Load() != 1 || c.snapshot()["t1"].Country != "NL" {
		t.Fatalf("calls %d, %+v", p.calls.Load(), c.snapshot())
	}
	for range 5 { // every auto pass tests the member again
		c.enqueue("t1")
	}
	c.wg.Wait()
	if p.calls.Load() != 1 {
		t.Fatalf("%d lookups: a fresh result must not be looked up again", p.calls.Load())
	}
	now = now.Add(exitsTTL + time.Minute)
	c.enqueue("t1")
	c.wg.Wait()
	if p.calls.Load() != 2 {
		t.Fatalf("%d lookups after the TTL, want 2", p.calls.Load())
	}
}

func TestAFailedLookupKeepsTheOldResultAndWaitsBeforeAgain(t *testing.T) {
	p := &exitProbe{}
	c := newExitsCtl(p.lookup)
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	c.enqueue("t1")
	c.wg.Wait()
	now = now.Add(exitsTTL + time.Minute)
	p.err = errors.New("rate limited")
	c.enqueue("t1")
	c.wg.Wait()
	if c.snapshot()["t1"].Country != "NL" {
		t.Fatal("a failed lookup replaced the result")
	}
	c.enqueue("t1")
	c.wg.Wait()
	if p.calls.Load() != 2 {
		t.Fatalf("%d lookups: a failure must wait before the next", p.calls.Load())
	}
	now = now.Add(exitsRetry + time.Second)
	p.err = nil
	c.enqueue("t1")
	c.wg.Wait()
	if p.calls.Load() != 3 {
		t.Fatalf("%d lookups, want 3", p.calls.Load())
	}
}

func TestExitsSurviveARestartAndForgetRemovedServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w", "exits.json")
	c := newExitsCtl((&exitProbe{}).lookup)
	c.load(path)
	c.enqueue("t1")
	c.enqueue("t2")
	c.wg.Wait()
	again := newExitsCtl((&exitProbe{}).lookup)
	again.load(path)
	if len(again.snapshot()) != 2 {
		t.Fatalf("after restart: %+v", again.snapshot())
	}
	again.keep(map[string]string{"t2": "a"})
	third := newExitsCtl((&exitProbe{}).lookup)
	third.load(path)
	if s := third.snapshot(); len(s) != 1 || s["t2"].IP == "" {
		t.Fatalf("after keep: %+v", s)
	}
}

func TestExitsForgetAServerWhoseSettingsChanged(t *testing.T) {
	c := newExitsCtl((&exitProbe{}).lookup)
	c.enqueue("t1")
	c.enqueue("t2")
	c.wg.Wait()
	c.keep(map[string]string{"t1": "a", "t2": "b"}) // the first keep only records
	if len(c.snapshot()) != 2 {
		t.Fatalf("first keep dropped: %+v", c.snapshot())
	}
	c.keep(map[string]string{"t1": "a", "t2": "changed"})
	if s := c.snapshot(); len(s) != 1 || s["t1"].IP == "" {
		t.Fatalf("after a change: %+v", s)
	}
	c.enqueue("t2") // its next test looks again at once, not after exitsTTL
	c.wg.Wait()
	if len(c.snapshot()) != 2 {
		t.Fatalf("not looked up again: %+v", c.snapshot())
	}
}

func TestParseTraceReadsTheAddressAndCountryOnly(t *testing.T) {
	x, err := parseTrace([]byte("fl=29f\nh=www.cloudflare.com\nip=2001:db8::1\nloc=DE\ncolo=FRA\n"))
	if err != nil || x.IP != "2001:db8::1" || x.Country != "DE" || x.Provider != "" {
		t.Fatalf("%+v %v", x, err)
	}
	if _, err := parseTrace([]byte("ip=not-an-address\nloc=DE")); err == nil {
		t.Fatal("a bad address was taken")
	}
	if x, _ := parseTrace([]byte("ip=1.1.1.1\nloc=<script>")); x.Country != "" {
		t.Fatal("a country that isn't two letters was taken")
	}
}

// The test result is never held up by the lookup, only a successful test queues one, and the status carries the result.
func TestATestQueuesOneLookupAfterItsResultAndOnlyOnSuccess(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}, LoadAll: true}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	e := applied2(t, a, f)
	gate := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(gate) })
	e.mu.Lock()
	e.tests = map[string]time.Duration{"t1": 5 * time.Millisecond, "t2": 0}
	e.testErrs = map[string]error{"t2": errors.New("refused")}
	e.via = map[string][]byte{"t1 " + exitInfoURL: []byte(`{"ip":"203.0.113.9","country_code":"FI","connection":{"org":"Hetzner Online GmbH"}}`)}
	e.mu.Unlock()
	got := make(chan string, 4)
	a.TestStream(context.Background(), []string{"t1", "t2"}, api.TestOptions{}, func(id string, _ api.TestResult) { got <- id })
	if len(got) != 2 {
		t.Fatalf("the results did not arrive before anything else: %d", len(got))
	}
	a.exits.wg.Wait()
	x, ok := a.Status().Exits["t1"]
	if !ok || x.Country != "FI" || x.Provider != "hetzner" {
		t.Fatalf("exits %+v", a.Status().Exits)
	}
	if _, ok := a.Status().Exits["t2"]; ok {
		t.Fatal("a failed test queued a lookup")
	}
}
