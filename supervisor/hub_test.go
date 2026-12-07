package supervisor

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/split-route/core/supervisor/api"
)

func TestHubClosesASlowSubscriberAndNeverBlocks(t *testing.T) {
	h := newHub()
	slow, _ := h.subscribe()
	fast, cancel := h.subscribe()
	defer cancel()
	for range hubBuffer + 1 {
		h.publish(api.Event{})
		select { // the fast one keeps up
		case <-fast:
		default:
			t.Fatal("the fast subscriber got nothing")
		}
	}
	for range hubBuffer {
		<-slow
	}
	if _, ok := <-slow; ok {
		t.Fatal("the subscriber that fell behind was not closed")
	}
	if h.count() != 1 {
		t.Fatalf("%d subscribers left, want 1", h.count())
	}
}

func TestHubCancelLeavesNoSubscribers(t *testing.T) {
	h := newHub()
	var wg sync.WaitGroup
	for range 50 {
		_, cancel := h.subscribe()
		wg.Add(2)
		go func() { defer wg.Done(); cancel() }()
		go func() { defer wg.Done(); h.publish(api.Event{}); cancel() }() // twice, with a publish racing it
	}
	wg.Wait()
	if h.count() != 0 {
		t.Fatalf("%d subscribers left", h.count())
	}
}

func TestWatchSendsOnlyChanges(t *testing.T) {
	a, f := testApp(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go a.watch(ctx)
	ch, cancel := a.Subscribe()
	defer cancel()
	// An idle service says nothing: a field that changed every second would make this a poll.
	select {
	case e := <-ch:
		if e.Status == nil || e.Speed != nil {
			t.Fatalf("unexpected event %+v", e)
		}
		// The first tick may carry one status (nothing was sent before it); after it, silence.
		select {
		case e := <-ch:
			t.Fatalf("an idle service sent %+v", e)
		case <-time.After(2500 * time.Millisecond):
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("no first status")
	}
	if err := a.Apply(api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha")}}); err != nil {
		t.Fatal(err)
	}
	applied(t, a, f)
	select {
	case e := <-ch:
		if e.Status == nil || !e.Status.Running {
			t.Fatalf("the change was not sent: %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a change sent nothing")
	}
}

func TestTestStreamSendsEachResultAndDropsWhatWasCancelled(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}, LoadAll: true}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	e := applied2(t, a, f)
	e.mu.Lock()
	e.tests = map[string]time.Duration{"t1": 20 * time.Millisecond} // t2 never answers: it waits for its deadline
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		a.TestStream(ctx, []string{"t1", "t2"}, api.TestOptions{}, func(id string, r api.TestResult) { got <- id })
		close(done)
	}()
	select {
	case id := <-got:
		if id != "t1" {
			t.Fatalf("first result %s", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no result came as it was ready")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancelling did not stop the run")
	}
	select {
	case id := <-got:
		t.Fatalf("a cancelled test was sent: %s", id)
	default:
	}
	snap := a.tests.snapshot()
	if _, ok := snap["t1"]; !ok {
		t.Error("the finished test was not recorded")
	}
	if r, ok := snap["t2"]; ok {
		t.Errorf("a cancelled test was recorded as %+v", r)
	}
}

// An engine that ignores its deadline must not hold a run for good.
func TestATestThatIgnoresItsDeadlineCountsAsFailedAndTheRunGoesOn(t *testing.T) {
	a, f := testApp(t)
	s := api.Snapshot{VPN: true, Selected: "t1", Tunnels: []api.TunnelSpec{proxy("t1", "Alpha"), proxy("t2", "Beta")}, LoadAll: true}
	if err := a.Apply(s); err != nil {
		t.Fatal(err)
	}
	e := applied2(t, a, f)
	stuck := make(chan struct{})
	defer close(stuck)
	e.mu.Lock()
	e.tests = map[string]time.Duration{"t1": 5 * time.Millisecond}
	e.hang = stuck // t2 blocks on this, deaf to its context
	e.mu.Unlock()
	start := time.Now()
	res := a.host.test([]string{"t1", "t2"}, api.TestOptions{TimeoutMS: 100})
	if res["t1"].MS != 5 || res["t2"].Error != "Timeout" {
		t.Fatalf("results %+v", res)
	}
	if d := time.Since(start); d > 7*time.Second {
		t.Fatalf("the run took %v", d)
	}
}
